/* SPDX-License-Identifier: GPL-2.0 */
/* One entry per system call VMLog-E records, indexed by x86_64 syscall number:
 * which record id to emit, whether it belongs to the entry or the exit
 * tracepoint, and where each A-slot's value comes from.
 *
 * Derived from the parser's SPEC table and arg_label(), which together are the
 * specification for what a decoded field means: an entry here must decode under
 * the same name and the same value as production does.
 *
 * This table covers the system calls only.  The kernel-internal entry points
 * VMLog also records have no system-call number and no tracepoint, so they
 * cannot appear here, which is why VMLog-E sees only the system-call boundary.
 */
#ifndef _VL_TABLE_H
#define _VL_TABLE_H

#define VL_WHEN_ENTER 0
#define VL_WHEN_EXIT  1
#define VL_SRC_RET  0xFu
#define VL_SRC_NONE 0xEu
/* 0x8|n = resolve argument n to an object identity. */
#define VL_SRC_OBJ(n)   (0x08u | (n))   /* resolve argument n to an object id  */
#define VL_SRC_FD8(n)    (0x10u | (n))  /* (arg n << 8)  | (u8)ret             */
#define VL_SRC_FDBIT(n)  (0x20u | (n))  /* (arg n << 1)  | (ret & 1)           */
#define VL_SRC_IS_OBJ(v)   (((v) & 0x38u) == 0x08u)
#define VL_SRC_IS_FD8(v)   (((v) & 0x38u) == 0x10u)
#define VL_SRC_IS_FDBIT(v) (((v) & 0x38u) == 0x20u)
#define VL_SRC_UIDGID  0x40u   /* effective uid and gid of the current task   */
#define VL_SRC_CGROUP  0x41u   /* current cgroup id                           */
#define VL_SRC_PTIDRET 0x42u   /* parent tid above the truncated return value */
#define VL_SRC_OBJRET  0x43u   /* identity of the descriptor the call returned */
#define VL_SRC_HI32R(n) (0x80u | (n))   /* (arg n << 32) | (u32)ret */
/* Argument index 7 is the documented "no argument": ve_arg returns 0 for any
 * index past 5, and tkill's target is a lone argument in the high half with
 * nothing in the low one. */
#define VL_SRC_MF(m,f)  (0x800u | ((m) << 3) | (f))  /* (arg m << 32) | (u32)arg f */
#define VL_SRC_RP(p)    (0x2000u | (p))              /* (ret << 3)    | prot_bits(arg p) */
#define VL_SRC_FDPAIR(n) (0x4000u | (n))             /* pack of the two fds arg n points at */
#define VL_SRC_UDEREF(n) (0x8000u | (n))             /* u64 read from user memory at arg n */
#define VL_SRC_HI8R(n)  (0xA0u | (n))   /* (arg n << 8)  | (u8)ret  */
#define VL_SRC_IS_HI32R(v)  (((v) & 0xF8u) == 0x80u)
#define VL_SRC_IS_MF(v)     (((v) & 0xF800u) == 0x800u)
#define VL_SRC_IS_RP(v)     (((v) & 0xF000u) == 0x2000u)
#define VL_SRC_RP_P(v)      ((v) & 7u)
#define VL_SRC_IS_FDPAIR(v) (((v) & 0xF000u) == 0x4000u)
#define VL_SRC_IS_UDEREF(v) (((v) & 0xF000u) == 0x8000u)
#define VL_SRC_UDEREF_N(v)  ((v) & 7u)
#define VL_SRC_FDPAIR_N(v)  ((v) & 7u)

/* Trigger filters: production decides not to build these records at all unless
 * the call is interesting.  From vmlog.c's MPROTECT_EX_mprotect and
 * MMAP_EX_mmap cases. */
#define VL_TRIG_NONE      0u
#define VL_TRIG_MPROTECT  1u   /* only when prot carries PROT_EXEC */
#define VL_TRIG_MMAP      2u   /* only when file-backed, or executable */
#define VL_TRIG_FORKPARENT 3u  /* the parent's return only; ret == 0 is the child */
#define VL_TRIG_FCNTLDUP   4u  /* only F_DUPFD and F_DUPFD_CLOEXEC */
#define VL_TRIG_SIGPOS1    5u  /* a signal record only when arg1 > 0 */
#define VL_TRIG_SIGPOS2    6u  /* the same, where the signal is arg2 (tgkill) */
#define VL_SRC_MF_M(v)      (((v) >> 3) & 7u)
#define VL_SRC_MF_F(v)      ((v) & 7u)
#define VL_SRC_IS_HI8R(v)   (((v) & 0xF8u) == 0xA0u)
#define VL_SRC_IS_OBJRET(v) ((v) == VL_SRC_OBJRET)
/* Sign-extend a 32-bit argument.  Or'd onto a plain argument slot. */
#define VL_SRC_S32     0x100u

struct ve_spec {
	__u8 present;  /* 1 when this table slot holds a record at all */
	__u8 rid;      /* record id.  0 is a real one — FORK_EN_fork — so emptiness
	                * cannot be spelled as rid == 0; that is what `present` is for. */
	__u8 when;
	__u8 nargs;
	__u8 nstr;     /* how many strings share the S body stream */
	__u8 patharg;  /* which argument points at the first string; 0xF = none */
	__u8 patharg2; /* second and third, for the pair and triple records */
	__u8 patharg3;
	__u8 isexec;     /* 1 for the records that carry an argument vector */
	__u8 argvarg;    /* which argument points at that vector */
	__u8 envarg;     /* and at the environment */
	__u8 ndata;      /* 0 or 1: a socket address follows in a D stream */
	__u8 dataarg;    /* which argument points at it */
	__u8 datalen;    /* which argument carries its length */
	__u8 datalenptr; /* 1 when that argument is a pointer to the length */
	__u8 trig;       /* VL_TRIG_*: skip the record unless the call qualifies */
	__u16 src[5];  /* A1..A3 width-described, A4..A5 fixed 8B */
};

#define VL_NR_MAX 436u

static const struct ve_spec ve_tab_enter[VL_NR_MAX] = {
	[3] = { .present=1, .rid=22, .when=VL_WHEN_ENTER, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* close */
	[56] = { .present=1, .rid=9, .when=VL_WHEN_ENTER, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* clone */
	[57] = { .present=1, .rid=0, .when=VL_WHEN_ENTER, .nargs=0, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* fork */
	[58] = { .present=1, .rid=1, .when=VL_WHEN_ENTER, .nargs=0, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* vfork */
	[59] = { .present=1, .rid=94, .when=VL_WHEN_ENTER, .nargs=0, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=1, .argvarg=0x1, .envarg=0x2, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* execve */
	[60] = { .present=1, .rid=11, .when=VL_WHEN_ENTER, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* exit */
	[62] = { .present=1, .rid=17, .when=VL_WHEN_ENTER, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_SIGPOS1, .src={ 0, 1, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* kill */
	[101] = { .present=1, .rid=20, .when=VL_WHEN_ENTER, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ 0, 1, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* ptrace */
	[200] = { .present=1, .rid=18, .when=VL_WHEN_ENTER, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_SIGPOS1, .src={ VL_SRC_MF(0,7), 1, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* tkill */
	[231] = { .present=1, .rid=12, .when=VL_WHEN_ENTER, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* exit_group */
	[234] = { .present=1, .rid=19, .when=VL_WHEN_ENTER, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_SIGPOS2, .src={ VL_SRC_MF(1,0), 2, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* tgkill */
	[322] = { .present=1, .rid=95, .when=VL_WHEN_ENTER, .nargs=3, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=1, .argvarg=0x2, .envarg=0x3, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|4, VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_NONE, VL_SRC_NONE } },   /* execveat */
	[435] = { .present=1, .rid=10, .when=VL_WHEN_ENTER, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_UDEREF(0), VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* clone3 */
};

static const struct ve_spec ve_tab_exit[VL_NR_MAX] = {
	[0] = { .present=1, .rid=23, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* read */
	[1] = { .present=1, .rid=30, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* write */
	[2] = { .present=1, .rid=73, .when=VL_WHEN_EXIT, .nargs=3, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_MF(2,1), VL_SRC_RET, VL_SRC_OBJRET, VL_SRC_NONE, VL_SRC_NONE } },   /* open */
	[9] = { .present=1, .rid=58, .when=VL_WHEN_EXIT, .nargs=5, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_MMAP, .src={ VL_SRC_OBJ(4), 0, VL_SRC_S32|3, 1, VL_SRC_RP(2) } },   /* mmap */
	[10] = { .present=1, .rid=46, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_MPROTECT, .src={ 0, 1, VL_SRC_RP(2), VL_SRC_NONE, VL_SRC_NONE } },   /* mprotect */
	[17] = { .present=1, .rid=27, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* pread64 */
	[18] = { .present=1, .rid=32, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* pwrite64 */
	[19] = { .present=1, .rid=24, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* readv */
	[20] = { .present=1, .rid=31, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* writev */
	[22] = { .present=1, .rid=2, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_FDPAIR(0), VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* pipe */
	[32] = { .present=1, .rid=13, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* dup */
	[33] = { .present=1, .rid=14, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* dup2 */
	[40] = { .present=1, .rid=47, .when=VL_WHEN_EXIT, .nargs=5, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_OBJ(1), VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET } },   /* sendfile */
	[42] = { .present=1, .rid=91, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x1, .datalen=0x2, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* connect */
	[43] = { .present=1, .rid=89, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x1, .datalen=0x2, .datalenptr=1, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_OBJRET, VL_SRC_NONE, VL_SRC_NONE } },   /* accept */
	[44] = { .present=1, .rid=88, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x4, .datalen=0x5, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* sendto */
	[45] = { .present=1, .rid=93, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x4, .datalen=0x5, .datalenptr=1, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* recvfrom */
	[46] = { .present=1, .rid=35, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* sendmsg */
	[47] = { .present=1, .rid=25, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* recvmsg */
	[49] = { .present=1, .rid=87, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x1, .datalen=0x2, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* bind */
	[52] = { .present=1, .rid=92, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x1, .datalen=0x2, .datalenptr=1, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* getpeername */
	[53] = { .present=1, .rid=4, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_FDPAIR(3), VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* socketpair */
	[56] = { .present=1, .rid=42, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_FORKPARENT, .src={ VL_SRC_UIDGID, VL_SRC_CGROUP, VL_SRC_PTIDRET, VL_SRC_NONE, VL_SRC_NONE } },   /* clone */
	[57] = { .present=1, .rid=40, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_FORKPARENT, .src={ VL_SRC_UIDGID, VL_SRC_CGROUP, VL_SRC_PTIDRET, VL_SRC_NONE, VL_SRC_NONE } },   /* fork */
	[58] = { .present=1, .rid=41, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_FORKPARENT, .src={ VL_SRC_UIDGID, VL_SRC_CGROUP, VL_SRC_PTIDRET, VL_SRC_NONE, VL_SRC_NONE } },   /* vfork */
	[59] = { .present=1, .rid=44, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_UIDGID, VL_SRC_CGROUP, VL_SRC_PTIDRET, VL_SRC_NONE, VL_SRC_NONE } },   /* execve */
	[62] = { .present=1, .rid=5, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_SIGPOS1, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* kill */
	[72] = { .present=1, .rid=16, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_FCNTLDUP, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* fcntl */
	[76] = { .present=1, .rid=62, .when=VL_WHEN_EXIT, .nargs=2, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ 1, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* truncate */
	[77] = { .present=1, .rid=21, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_OBJ(0), 1, VL_SRC_FDBIT(0), VL_SRC_NONE, VL_SRC_NONE } },   /* ftruncate */
	[80] = { .present=1, .rid=61, .when=VL_WHEN_EXIT, .nargs=1, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* chdir */
	[81] = { .present=1, .rid=39, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* fchdir */
	[82] = { .present=1, .rid=83, .when=VL_WHEN_EXIT, .nargs=1, .nstr=2, .patharg=0x0, .patharg2=0x1, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* rename */
	[83] = { .present=1, .rid=66, .when=VL_WHEN_EXIT, .nargs=2, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* mkdir */
	[84] = { .present=1, .rid=60, .when=VL_WHEN_EXIT, .nargs=1, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* rmdir */
	[85] = { .present=1, .rid=75, .when=VL_WHEN_EXIT, .nargs=3, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_RET, VL_SRC_OBJRET, VL_SRC_NONE, VL_SRC_NONE } },   /* creat */
	[86] = { .present=1, .rid=81, .when=VL_WHEN_EXIT, .nargs=1, .nstr=2, .patharg=0x0, .patharg2=0x1, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* link */
	[87] = { .present=1, .rid=64, .when=VL_WHEN_EXIT, .nargs=1, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* unlink */
	[88] = { .present=1, .rid=79, .when=VL_WHEN_EXIT, .nargs=1, .nstr=2, .patharg=0x0, .patharg2=0x1, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* symlink */
	[90] = { .present=1, .rid=69, .when=VL_WHEN_EXIT, .nargs=2, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* chmod */
	[91] = { .present=1, .rid=38, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_OBJ(0), VL_SRC_FD8(0), VL_SRC_NONE, VL_SRC_NONE } },   /* fchmod */
	[92] = { .present=1, .rid=76, .when=VL_WHEN_EXIT, .nargs=3, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* chown */
	[93] = { .present=1, .rid=51, .when=VL_WHEN_EXIT, .nargs=4, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_S32|2, VL_SRC_FD8(0), VL_SRC_OBJ(0), VL_SRC_NONE } },   /* fchown */
	[94] = { .present=1, .rid=77, .when=VL_WHEN_EXIT, .nargs=3, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* lchown */
	[101] = { .present=1, .rid=8, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* ptrace */
	[105] = { .present=1, .rid=52, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ 0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* setuid */
	[106] = { .present=1, .rid=55, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ 0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* setgid */
	[113] = { .present=1, .rid=53, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|1, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* setreuid */
	[114] = { .present=1, .rid=56, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|1, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* setregid */
	[117] = { .present=1, .rid=54, .when=VL_WHEN_EXIT, .nargs=4, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|1, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_NONE } },   /* setresuid */
	[119] = { .present=1, .rid=57, .when=VL_WHEN_EXIT, .nargs=4, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|1, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_NONE } },   /* setresgid */
	[133] = { .present=1, .rid=71, .when=VL_WHEN_EXIT, .nargs=2, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|2, VL_SRC_HI8R(1), VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* mknod */
	[165] = { .present=1, .rid=86, .when=VL_WHEN_EXIT, .nargs=2, .nstr=3, .patharg=0x0, .patharg2=0x1, .patharg3=0x2, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|3, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* mount */
	[166] = { .present=1, .rid=63, .when=VL_WHEN_EXIT, .nargs=2, .nstr=1, .patharg=0x0, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* umount2 */
	[175] = { .present=1, .rid=59, .when=VL_WHEN_EXIT, .nargs=1, .nstr=1, .patharg=0x2, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* init_module */
	[200] = { .present=1, .rid=6, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_SIGPOS1, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* tkill */
	[234] = { .present=1, .rid=7, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_SIGPOS2, .src={ VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* tgkill */
	[257] = { .present=1, .rid=74, .when=VL_WHEN_EXIT, .nargs=5, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_MF(3,2), VL_SRC_S32|0, VL_SRC_RET, VL_SRC_OBJ(0), VL_SRC_OBJRET } },   /* openat */
	[258] = { .present=1, .rid=67, .when=VL_WHEN_EXIT, .nargs=3, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_HI32R(2), VL_SRC_NONE, VL_SRC_NONE } },   /* mkdirat */
	[259] = { .present=1, .rid=72, .when=VL_WHEN_EXIT, .nargs=4, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|3, VL_SRC_HI8R(2), VL_SRC_OBJ(0), VL_SRC_NONE } },   /* mknodat */
	[260] = { .present=1, .rid=78, .when=VL_WHEN_EXIT, .nargs=5, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|2, VL_SRC_S32|3, VL_SRC_OBJ(0), VL_SRC_HI8R(4) } },   /* fchownat */
	[263] = { .present=1, .rid=65, .when=VL_WHEN_EXIT, .nargs=3, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* unlinkat */
	[264] = { .present=1, .rid=84, .when=VL_WHEN_EXIT, .nargs=5, .nstr=2, .patharg=0x1, .patharg2=0x3, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_OBJ(0), VL_SRC_OBJ(2) } },   /* renameat */
	[265] = { .present=1, .rid=82, .when=VL_WHEN_EXIT, .nargs=5, .nstr=2, .patharg=0x1, .patharg2=0x3, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|2, VL_SRC_HI32R(4), VL_SRC_OBJ(0), VL_SRC_OBJ(2) } },   /* linkat */
	[266] = { .present=1, .rid=80, .when=VL_WHEN_EXIT, .nargs=3, .nstr=2, .patharg=0x0, .patharg2=0x2, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|1, VL_SRC_OBJ(1), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* symlinkat */
	[268] = { .present=1, .rid=70, .when=VL_WHEN_EXIT, .nargs=4, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_OBJ(0), VL_SRC_NONE } },   /* fchmodat */
	[275] = { .present=1, .rid=49, .when=VL_WHEN_EXIT, .nargs=5, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_S32|2, VL_SRC_OBJ(2), VL_SRC_RET } },   /* splice */
	[276] = { .present=1, .rid=50, .when=VL_WHEN_EXIT, .nargs=5, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_S32|1, VL_SRC_OBJ(1), VL_SRC_RET } },   /* tee */
	[278] = { .present=1, .rid=37, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* vmsplice */
	[288] = { .present=1, .rid=90, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=1, .dataarg=0x1, .datalen=0x2, .datalenptr=1, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_OBJRET, VL_SRC_NONE, VL_SRC_NONE } },   /* accept4 */
	[292] = { .present=1, .rid=15, .when=VL_WHEN_EXIT, .nargs=2, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* dup3 */
	[293] = { .present=1, .rid=3, .when=VL_WHEN_EXIT, .nargs=1, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_FDPAIR(0), VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE, VL_SRC_NONE } },   /* pipe2 */
	[295] = { .present=1, .rid=28, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* preadv */
	[296] = { .present=1, .rid=33, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* pwritev */
	[299] = { .present=1, .rid=26, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* recvmmsg */
	[307] = { .present=1, .rid=36, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* sendmmsg */
	[313] = { .present=1, .rid=68, .when=VL_WHEN_EXIT, .nargs=4, .nstr=1, .patharg=0x1, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|2, VL_SRC_RET, VL_SRC_OBJ(0), VL_SRC_NONE } },   /* finit_module */
	[316] = { .present=1, .rid=85, .when=VL_WHEN_EXIT, .nargs=5, .nstr=2, .patharg=0x1, .patharg2=0x3, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_S32|2, VL_SRC_HI32R(4), VL_SRC_OBJ(0), VL_SRC_OBJ(2) } },   /* renameat2 */
	[322] = { .present=1, .rid=45, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_UIDGID, VL_SRC_CGROUP, VL_SRC_PTIDRET, VL_SRC_NONE, VL_SRC_NONE } },   /* execveat */
	[326] = { .present=1, .rid=48, .when=VL_WHEN_EXIT, .nargs=5, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_S32|2, VL_SRC_OBJ(2), VL_SRC_RET } },   /* copy_file_range */
	[327] = { .present=1, .rid=29, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* preadv2 */
	[328] = { .present=1, .rid=34, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_NONE, .src={ VL_SRC_S32|0, VL_SRC_OBJ(0), VL_SRC_RET, VL_SRC_NONE, VL_SRC_NONE } },   /* pwritev2 */
	[435] = { .present=1, .rid=43, .when=VL_WHEN_EXIT, .nargs=3, .nstr=0, .patharg=0xF, .patharg2=0xF, .patharg3=0xF, .isexec=0, .argvarg=0xF, .envarg=0xF, .ndata=0, .dataarg=0xF, .datalen=0xF, .datalenptr=0, .trig=VL_TRIG_FORKPARENT, .src={ VL_SRC_UIDGID, VL_SRC_CGROUP, VL_SRC_PTIDRET, VL_SRC_NONE, VL_SRC_NONE } },   /* clone3 */
};

#endif /* _VL_TABLE_H */
