# VMLog-E kernel module.
#
# The kfunc needs module BTF, and the kernel build system will not produce it for
# an out-of-tree module: its rule looks for a `vmlinux` ELF in the build tree,
# which no distribution's linux-headers package ships.  Without that BTF,
# resolve_btfids leaves every BTF_ID as zero, the kfunc set matches nothing, and
# the verifier reports "calling kernel function ... is not allowed" — which looks
# like a permissions problem and is not.
#
# So both steps are run here by hand, against the BTF the running kernel exports.
# That file is present on every kernel built with CONFIG_DEBUG_INFO_BTF, which is
# now the default everywhere, so this needs no debug-symbol package.
#
# Requires: dwarves (pahole), llvm (llvm-objcopy).  resolve_btfids already ships
# inside the linux-headers package.

KDIR   ?= /lib/modules/$(shell uname -r)/build
# Where the production ABI header lives.  Overriding this is how the module is
# built against a checkout laid out differently; the header is the host's
# contract and must not be forked.  Resolved from $(src) -- the module source
# directory -- for the reason spelled out below: during the kbuild pass $(CURDIR)
# is the kernel tree, not this directory.  vmlog sits beside vmlog-e in the
# repository, so the relative path finds it.
VMLOG  ?= $(src)/../../../vmlog/include
KBTF   ?= /sys/kernel/btf/vmlinux
RBIDS  ?= $(KDIR)/tools/bpf/resolve_btfids/resolve_btfids

obj-m := vmlog_e.o
vmlog_e-y := vmlog_e_main.o vmlog_e_crossing.o vmlog_e_protect.o

# The crossing stub is byte-exact or it is broken.  The host patches the
# bounce-CR3 immediate at a FIXED page offset (BPT_STUB_IMM_OFF = 0x09) and
# expects the vmfunc to end at VMFUNC_STUB_ENTRY_END_OFF = 0x1E.  A default
# kernel build prepends a 16-byte __pfx padding block (CALL_PADDING) and can
# prepend a 4-byte endbr64 (CET), either of which shifts every offset and makes
# VMCALL 101 fail with "stub imm sentinel mismatch".  These are the same flags
# VMLog uses, for the same reason.
# Keep bpf_vmlog_emit in one piece.  The compiler otherwise splits its unlikely
# branches into a .cold half at an unrelated address, which would fall outside
# the execute-only region and leave the kfunc's error paths unprotected.
CFLAGS_vmlog_e_main.o += -fno-reorder-blocks-and-partition
# objtool does not run on this file (below), so its return sites never reach
# .return_sites and the loader cannot patch them: each return would go through
# the unpatched default thunk, which warns once and adds a call to every
# bpf_vmlog_emit.  Plain ret, as vmlog.ko is built.
CFLAGS_vmlog_e_main.o += -mfunction-return=keep

CFLAGS_vmlog_e_crossing.o += -fcf-protection=none -fno-asynchronous-unwind-tables \
	-fno-jump-tables -fno-stack-protector -mfunction-return=keep \
	-falign-functions=1 -fpatchable-function-entry=0
CFLAGS_REMOVE_vmlog_e_crossing.o += $(CC_FLAGS_FTRACE)
OBJECT_FILES_NON_STANDARD_vmlog_e_crossing.o := y
# The kfunc and the end marker are aligned(4096) so the execute-only region ends
# on a page boundary -- EPT permissions are per page.  The padding that produces
# reads to objtool as an unreachable instruction.  VMLog excludes its whole
# log-gen TU for the same reason (vmlog/src/Makefile); this is that, one file
# over.  ORC unwind through the XOM region was never usable anyway: the region is
# execute-only and its frames are hand-written.
OBJECT_FILES_NON_STANDARD_vmlog_e_main.o := y
KCOV_INSTRUMENT_vmlog_e_crossing.o := n
KASAN_SANITIZE_vmlog_e_crossing.o := n
UBSAN_SANITIZE_vmlog_e_crossing.o := n

# $(src) is the module source directory during a kbuild pass; $(CURDIR) is the
# kernel tree there, so it cannot be used for these.
ccflags-y := -I$(src)/../include -I$(VMLOG)

all: modules btf

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

btf: modules
	@test -r $(KBTF) || { echo "no $(KBTF): kernel lacks CONFIG_DEBUG_INFO_BTF"; exit 1; }
	pahole -J --btf_base=$(KBTF) vmlog_e.ko
	$(RBIDS) -b $(KBTF) vmlog_e.ko
	@echo "module BTF attached and BTF ids resolved"

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all modules btf clean
