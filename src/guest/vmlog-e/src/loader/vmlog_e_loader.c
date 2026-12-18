// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_e_loader.c — brings the two halves up in the one order that works.
 *
 *   1. open and load the object          maps exist, programs are verified
 *   2. hand the scratch map to the module
 *   3. fill the tail-call table
 *   4. only then attach
 *
 * Attaching first would let a program run before the module holds the scratch,
 * and every one of those events would be refused rather than recorded.  The
 * module takes its own reference, so this process may exit afterwards without
 * stopping the recording.
 *
 * Step 3 has the same character: on_sys_enter hands an exec record's argument
 * vectors to ve_sa_tail through the table, and a table filled after the attach
 * would lose the arguments of every exec in between.  Filling it first is what
 * makes that failure path unreachable rather than merely rare.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "vmlog_e.h"

static volatile sig_atomic_t stop;
static void on_sigint(int _) { (void)_; stop = 1; }

/*
 * The descriptor the protection is armed through, held open for as long as the
 * protection is meant to last.
 *
 * Not a convenience.  The module takes the protection back when this closes, and
 * that is the only thing standing between a killed loader and a dead guest: the
 * kernel frees this process's BPF programs on the way out, freeing one writes its
 * text, and writing text the host is denying is a fatal #GP.
 *
 * It has to be the *lowest* descriptor this process owns, which is why it is
 * opened before libbpf takes any.  close_files() walks the table in ascending
 * order (fs/file.c), and __bpf_prog_put frees synchronously in process context —
 * the workqueue is only for the IRQ case — so a program whose descriptor sorts
 * below this one would already be freed, and its text written, while the host is
 * still denying writes to it.
 */
static int prot_fd = -1;

static int tell_module(const char *line)
{
	int fd = prot_fd;
	ssize_t n;
	bool tmp = false;

	if (fd < 0) {
		fd = open(VL_PROC_PATH, O_WRONLY);
		if (fd < 0) {
			fprintf(stderr, "open %s: %s\n", VL_PROC_PATH, strerror(errno));
			return -1;
		}
		tmp = true;
	}
	n = write(fd, line, strlen(line));
	if (tmp)
		close(fd);
	if (n < 0) {
		fprintf(stderr, "writing \"%s\" to %s: %s\n", line, VL_PROC_PATH,
			strerror(errno));
		return -1;
	}
	return 0;
}

/*
 * Where a loaded program's machine code is, so the module can ask the host to
 * write-protect it.
 *
 * The module cannot find this out: bpf_prog_get is not exported to modules, only
 * bpf_prog_put and bpf_prog_inc are.  This process can, because the kernel will
 * report jited_ksyms and jited_prog_len to a caller it trusts with kernel
 * addresses — which means running as root with kptr_restrict not set to 2.  That
 * is a real deployment dependency of protecting an eBPF front end, and it is
 * reported rather than silently skipped.
 */
static int protect_program(struct bpf_program *prog)
{
	struct bpf_prog_info info = {};
	__u32 ilen = sizeof(info);
	__u64 ksym = 0;
	char line[80];

	info.nr_jited_ksyms = 1;
	info.jited_ksyms = (__u64)(unsigned long)&ksym;
	if (bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &ilen)) {
		fprintf(stderr, "prog info for %s: %s\n", bpf_program__name(prog),
			strerror(errno));
		return -1;
	}
	if (!ksym || !info.jited_prog_len) {
		fprintf(stderr, "no JIT address for %s (kptr_restrict, or the program "
				"was not JITed): its text cannot be protected\n",
			bpf_program__name(prog));
		return -1;
	}
	snprintf(line, sizeof(line), "prog 0x%llx %u\n",
		 (unsigned long long)ksym, info.jited_prog_len);
	if (tell_module(line))
		return -1;
	printf("  %s: text at 0x%llx + %u\n", bpf_program__name(prog),
	       (unsigned long long)ksym, info.jited_prog_len);
	return 0;
}

static int hand_map_to_module(int map_fd)
{
	char line[32];
	int fd, n;

	fd = open(VL_PROC_PATH, O_WRONLY);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\nis vmlog_e.ko loaded?\n",
			VL_PROC_PATH, strerror(errno));
		return -1;
	}
	n = snprintf(line, sizeof(line), "%d\n", map_fd);
	if (write(fd, line, n) < 0) {
		fprintf(stderr, "handing fd %d to the module: %s\n", map_fd, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}


/*
 * Arming the syscall tracepoints.
 *
 * The syscall tracepoints are gated per task by SYSCALL_WORK_SYSCALL_TRACEPOINT,
 * and something has to set that bit on every task and keep setting it on tasks
 * forked later.  Registering through tracefs does exactly that; attaching a BPF
 * program with bpf_raw_tracepoint_open does not.
 *
 * Measured at the time against a per-task count of the arming bit:
 *
 *   nothing attached                     armed   0 / 115
 *   BPF programs attached (tp_btf+perf)  armed   0 / 115   <- 177 events in 12 s
 *   raw_syscalls/sys_enter enabled here  armed 115 / 115   <- 21,306 events in 1 s
 *
 * and with it enabled a freshly started process is armed too, so fork
 * propagation was never the problem.  eAudit does not need this because
 * TRACEPOINT_PROBE(syscalls, ...) attaches through the trace-event path, which
 * performs the registration that arms tasks.  Reaching a kfunc requires tp_btf,
 * which does not, so this front end has to ask for the arming separately.
 *
 * This is a real deployment dependency of the eBPF front end: tracefs mounted,
 * and privilege to write it.
 *
 * The enable is turned back off as soon as the programs are attached — see the
 * call site.  The arming survives it; ftrace's own ring-buffer probe, which is
 * what the enable also registers and which nothing reads, does not.
 */
static const char *tracefs_dir(void)
{
	static const char *dirs[] = { "/sys/kernel/tracing", "/sys/kernel/debug/tracing" };
	size_t k;

	for (k = 0; k < sizeof(dirs) / sizeof(dirs[0]); k++) {
		char probe[256];
		int fd;

		snprintf(probe, sizeof(probe), "%s/events/raw_syscalls/sys_enter/enable", dirs[k]);
		fd = open(probe, O_RDONLY);
		if (fd >= 0) { close(fd); return dirs[k]; }
	}
	return NULL;
}

static int arm_one(const char *dir, const char *ev, char *prev)
{
	char path[256], buf[8];
	int fd, n;

	snprintf(path, sizeof(path), "%s/events/raw_syscalls/%s/enable", dir, ev);

	/* Read and write with separate opens, the way `echo 1 >` does it.  A single
	 * O_RDWR descriptor with a seek back to zero reports a successful write here
	 * and leaves the file reading 0. */
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	*prev = (n > 0 && buf[0] == '1') ? '1' : '0';
	close(fd);

	fd = open(path, O_WRONLY | O_TRUNC);
	if (fd < 0)
		return -1;
	if (write(fd, "1\n", 2) != 2) { close(fd); return -1; }
	close(fd);

	/* Confirm rather than assume: this is the difference between recording and
	 * silently recording nothing. */
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	return (n > 0 && buf[0] == '1') ? 0 : -1;
}

static void restore_one(const char *dir, const char *ev, char prev)
{
	char path[256];
	int fd;

	if (prev == '1')
		return;                    /* someone else wanted it on; leave it on */
	snprintf(path, sizeof(path), "%s/events/raw_syscalls/%s/enable", dir, ev);
	fd = open(path, O_WRONLY | O_TRUNC);
	if (fd < 0)
		return;
	if (write(fd, "0\n", 2) < 0) { /* nothing useful to do */ }
	close(fd);
}

/*
 * -n loads and verifies without attaching.  This is not a convenience: until the
 * host has built EPT[1] for this guest, the crossing stub loads a placeholder
 * into CR3 and the first recorded event takes the machine down.  Verifying the
 * program and the kfunc binding is separable from arming delivery, and should be
 * done first.
 */
int main(int argc, char **argv)
{
	const char *obj_path = "vmlog_e.bpf.o";
	int no_attach = 0, no_protect = 1, a;

	int seconds = 0;   /* 0 = until ^C */

	for (a = 1; a < argc; a++) {
		if (!strcmp(argv[a], "-n")) no_attach = 1;
		/*
		 * Protection is opt-in because it changes what this process is.
		 *
		 * Without it the loader owns the recording: it attaches, records, and
		 * detaches, and dying at any point simply ends the run.  With it the
		 * loader must NOT own the programs, because freeing one writes its text
		 * and writing text the host is denying is a fatal #GP — trying to beat
		 * that from inside the dying process does not work, since fput defers
		 * ->release to task_work and task_work runs after exit_files has
		 * already dropped the programs.
		 *
		 * So --protect pins the links to bpffs and leaves everything up.  The
		 * pin owns the programs; this process can be killed and nothing is
		 * freed.  Teardown becomes a separate ordered step — disarm, then
		 * unpin — the same shape as VMLog leaving its state for clean_vmlog.
		 */
		else if (!strcmp(argv[a], "--protect")) no_protect = 0;
		/* -t bounds the exposure.  These tracepoints fire on every system call
		 * in the guest, so attaching is not a small act: the first crossing
		 * happens immediately and there is no way to ask for just one. */
		else if (!strcmp(argv[a], "-t") && a + 1 < argc) seconds = atoi(argv[++a]);
		else obj_path = argv[a];
	}
	struct bpf_object *obj;
	struct bpf_program *prog;
	/* The recorder is two programs; the array is oversized so adding one does
	 * not need a second edit here. */
	struct bpf_link *links[8] = { NULL };
	struct bpf_map *map;
	const char *tfs = NULL;
	char prev_enter = '0', prev_exit = '0';
	int i = 0;

	/*
	 * Before libbpf opens anything, so this is the lowest descriptor the
	 * process holds and the first the kernel closes if it is killed.  See
	 * prot_fd for why that ordering is the whole safety property.
	 */
	if (!no_attach && !no_protect) {
		prot_fd = open(VL_PROC_PATH, O_WRONLY);
		if (prot_fd < 0)
			fprintf(stderr, "open %s: %s (is vmlog_e.ko loaded?)\n",
				VL_PROC_PATH, strerror(errno));
	}

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) { fprintf(stderr, "open %s failed\n", obj_path); return 1; }
	if (bpf_object__load(obj)) {
		fprintf(stderr, "load failed; if the verifier says a kernel function "
				"is not allowed, the module's BTF ids are unresolved "
				"(see src/kmod/Makefile)\n");
		return 1;
	}

	printf("loaded and verified: %s\n", obj_path);
	if (no_attach) {
		printf("-n given: not attaching, delivery stays disarmed\n");
		bpf_object__close(obj);
		return 0;
	}

	{
		/* Scratch first: a program that runs before the module holds it has
		 * its record refused rather than recorded. */
		map = bpf_object__find_map_by_name(obj, "scratch");
		if (!map) { fprintf(stderr, "no scratch map in the object\n"); return 1; }
		if (hand_map_to_module(bpf_map__fd(map)))
			return 1;
		printf("scratch handed over (%u B/CPU)\n", VL_SCRATCH_SIZE);

		/* The tail-call table, before anything is attached. */
		map = bpf_object__find_map_by_name(obj, "sa_tail");
		prog = bpf_object__find_program_by_name(obj, VL_TAIL_PROG);
		if (!map || !prog) {
			fprintf(stderr, "no %s table or program: exec records would "
					"lose their arguments\n", VL_TAIL_PROG);
			return 1;
		}
		{
			__u32 k = 0, v = bpf_program__fd(prog);

			if (bpf_map_update_elem(bpf_map__fd(map), &k, &v, BPF_ANY)) {
				fprintf(stderr, "filling the tail-call table with %s failed: %s\n",
					VL_TAIL_PROG, strerror(errno));
				return 1;
			}
		}
		printf("tail-call table filled with %s\n", VL_TAIL_PROG);
	}

	bpf_object__for_each_program(prog, obj) {
		const char *pn = bpf_program__name(prog);

		/* The continuation is reached by tail call, never by the tracepoint.
		 * Attaching it would run the vector reader on every system call, on
		 * state belonging to whatever exec ran last. */
		if (!strcmp(pn, VL_TAIL_PROG)) {
			printf("not attaching %s (tail-call target)\n", pn);
			continue;
		}
		links[i] = bpf_program__attach(prog);
		if (!links[i]) {
			fprintf(stderr, "attach %s failed\n", bpf_program__name(prog));
			return 1;
		}
		printf("attached %s\n", bpf_program__name(prog));
		if (++i == 8) break;
	}

	/*
	 * Protect what does the recording, now that everything is loaded and
	 * attached.  After the attach rather than before: the JIT addresses are
	 * only known once the programs exist, and the module's own text does not
	 * move.  Failing here is reported and not fatal — a run that records
	 * without protection is worth more than no run, and the message says which
	 * one this was.
	 */
	if (!no_protect) {
		int bad = 0;

		printf("protecting the recorder ...\n");
		if (prot_fd < 0)
			bad = 1;              /* opened at the top of main; see prot_fd */

		/*
		 * Pin the links, so this process stops being what keeps the programs
		 * alive.  Everything else here depends on that: with the pin holding
		 * them, being killed frees nothing and the protection stays valid over
		 * text that is still there.
		 */
		if (!bad) {
			mkdir(VL_PIN_DIR, 0700);
			for (i = 0; i < 8 && links[i]; i++) {
				char path[160];

				snprintf(path, sizeof(path), "%s/link%d", VL_PIN_DIR, i);
				unlink(path);
				if (bpf_link__pin(links[i], path)) {
					fprintf(stderr, "pinning %s: %s (is bpffs mounted "
							"at /sys/fs/bpf?)\n",
						path, strerror(errno));
					bad = 1;
				}
			}
		}

		/*
		 * Fill the holder arrays and hand them over first.  While the module
		 * holds them the programs cannot be freed, which is what makes this
		 * process's death survivable: there is no descriptor ordering that
		 * beats it, because fput defers ->release to task_work and task_work
		 * runs after exit_files has already dropped the programs.
		 */
		{
			/*
			 * sa_tail is held too, and not for the programs in it.  A prog
			 * array used for tail calls carries poke descriptors: the kernel
			 * patches the *caller's* JITed body at the call site when the
			 * array changes, and patches it back when the array goes away.
			 * That write lands inside the protected range — it is what still
			 * killed the guest after the programs themselves were held, at a
			 * different instruction pointer from the free path.
			 */
			static const struct { const char *map; const char *progs[2]; } hold[] = {
				{ "hold_enter", { "on_sys_enter", VL_TAIL_PROG } },
				{ "hold_exit",  { "on_sys_exit",  NULL } },
				{ "sa_tail",    { NULL, NULL } },   /* already filled; held only */
			};
			size_t h, k;

			for (h = 0; h < sizeof(hold) / sizeof(hold[0]); h++) {
				struct bpf_map *hm = bpf_object__find_map_by_name(obj, hold[h].map);
				char line[48];

				if (!hm) { bad = 1; continue; }
				for (k = 0; k < 2 && hold[h].progs[k]; k++) {   /* none for sa_tail */
					struct bpf_program *hp =
						bpf_object__find_program_by_name(obj, hold[h].progs[k]);
					__u32 key = (__u32)k, val;

					if (!hp) { bad = 1; continue; }
					val = (__u32)bpf_program__fd(hp);
					if (bpf_map_update_elem(bpf_map__fd(hm), &key, &val, BPF_ANY)) {
						fprintf(stderr, "holding %s: %s\n",
							hold[h].progs[k], strerror(errno));
						bad = 1;
					}
				}
				snprintf(line, sizeof(line), "hold %d\n", bpf_map__fd(hm));
				if (tell_module(line))
					bad = 1;
			}
		}
		bpf_object__for_each_program(prog, obj)
			if (protect_program(prog))
				bad = 1;
		if (bad || tell_module("arm\n"))
			fprintf(stderr, "PROTECTION NOT ARMED — the recorder is "
					"running unprotected\n");
	} else if (no_protect) {
		printf("protection not armed (pass --protect to ask for it)\n");
	}

	/* Arm the tracepoints, or say plainly that nothing will be recorded. */
	tfs = tracefs_dir();
	if (!tfs) {
		fprintf(stderr, "tracefs not found: the syscall tracepoints cannot be "
				"armed and no task will be traced\n");
	} else if (arm_one(tfs, "sys_enter", &prev_enter) ||
		   arm_one(tfs, "sys_exit", &prev_exit)) {
		fprintf(stderr, "could not arm the syscall tracepoints under %s "
				"(need root): most tasks will not be traced\n", tfs);
		tfs = NULL;
	} else {
		printf("syscall tracepoints armed via %s\n", tfs);
		/*
		 * And immediately given back, which is not a contradiction.
		 *
		 * What the arming is for is SYSCALL_WORK_SYSCALL_TRACEPOINT on every
		 * task; `raw_syscalls:sys_enter` is declared
		 * TRACE_EVENT_FN(..., syscall_regfunc, syscall_unregfunc) and that
		 * regfunc is what sets it.  What comes with it is the generated
		 * `trace_event_raw_event_sys_enter`, which writes {id, args[6]} into
		 * the ftrace ring buffer for every syscall on the system — a buffer
		 * nothing here or anywhere else reads.  Measured, it was 23% of this
		 * front end's per-event cost: 2.579 us against 2.100 for a read with
		 * the same programs attached.
		 *
		 * Turning it off does not undo the arming.  tracepoint_add_func calls
		 * regfunc only when the probe list was empty and tracepoint_remove_func
		 * calls unregfunc only when it becomes empty; the programs attached
		 * above are still on the list, so removing ftrace's probe leaves the
		 * bit set.  Verified rather than assumed: a directory created before
		 * this point and another created after it both decode to four records.
		 *
		 * Only what this process turned on is turned off.  A tracepoint that
		 * was already enabled belongs to somebody else, and taking their probe
		 * away to save ourselves 0.4 us is not ours to do.
		 */
		if (prev_enter == '0' && prev_exit == '0') {
			restore_one(tfs, "sys_enter", '0');
			restore_one(tfs, "sys_exit", '0');
			printf("ftrace's own probe released; the per-task arming stays\n");
			tfs = NULL;      /* nothing left to restore on the way out */
		} else {
			printf("a tracepoint was already enabled by someone else; "
			       "leaving ftrace's probe alone\n");
		}
	}

	signal(SIGINT, on_sigint);
	if (seconds > 0) {
		printf("recording for %ds\n", seconds);
		while (seconds-- > 0 && !stop) sleep(1);
	} else {
		printf("recording; ^C to detach\n");
		while (!stop) sleep(1);
	}

	/*
	 * Give the protection back first.  Destroying the links frees the
	 * programs, and freeing a program writes its text — which is precisely
	 * what the host is denying.  Getting this order wrong killed the guest on
	 * the first protected run.
	 */
	/*
	 * Protected runs are left up on purpose.  Destroying the links here would
	 * free the programs, and that write is what the host is denying — so the
	 * teardown is somebody else's deliberate step, in an order this process
	 * cannot guarantee if it is killed.  Unprotected runs detach normally.
	 */
	if (!no_protect) {
		printf("left armed and attached: the links are pinned under %s\n"
		       "  tear down in this order: disarm the protection, then\n"
		       "  rm -rf %s   (unpin), then rmmod vmlog_e\n",
		       VL_PIN_DIR, VL_PIN_DIR);
		if (prot_fd >= 0) { close(prot_fd); prot_fd = -1; }
	} else {
		for (i = 0; i < 8; i++) if (links[i]) bpf_link__destroy(links[i]);
	}
	if (tfs) {
		restore_one(tfs, "sys_enter", prev_enter);
		restore_one(tfs, "sys_exit", prev_exit);
	}

	/* The recorder's two should-never-happen counters.  Per-CPU, so the lookup
	 * needs room for every CPU: reading one of these into a single __u64 is a
	 * stack overflow, which is why it is not called vlctr like the diagnostic
	 * object's plain array below. */
	{
		struct bpf_map *cm = bpf_object__find_map_by_name(obj, "ve_fail");
		static const char *nm[] = { "tail call refused", "continuation lost" };
		int ncpu = libbpf_num_possible_cpus();
		__u64 *per_cpu = ncpu > 0 ? calloc((size_t)ncpu, sizeof(*per_cpu)) : NULL;

		if (cm && per_cpu) {
			int fd = bpf_map__fd(cm);
			__u32 k;

			for (k = 0; k < sizeof(nm) / sizeof(nm[0]); k++) {
				__u64 total = 0;
				int c;

				if (bpf_map_lookup_elem(fd, &k, per_cpu))
					continue;
				for (c = 0; c < ncpu; c++)
					total += per_cpu[c];
				/* Printed only when non-zero: these name paths that
				 * should not run, and a line of zeroes every detach
				 * trains the reader to skip them. */
				if (total)
					printf("  %-20s %llu\n", nm[k],
					       (unsigned long long)total);
			}
		}
		free(per_cpu);
	}


	bpf_object__close(obj);
	printf("detached\n");
	return 0;
}
