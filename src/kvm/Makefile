# VMLog custom KVM — build on any stock 6.6.x host with a single `make`.
#
# KDIR = /lib/modules/$(uname -r)/build, so the running kernel's .config,
# Module.symvers and generated headers are found automatically and the modules
# get the right vermagic.  Nothing is hard-coded to one build -- override
# KVER=... to cross-build for another installed kernel.
#
# The matching headers package must be installed on the target:
#   Debian/Ubuntu: sudo apt-get install linux-headers-$(uname -r)
#   RHEL/Fedora:   sudo dnf install kernel-devel-$(uname -r)
# It is NOT present by default on a minimal server, but is a standard repo
# package (and is already there if any DKMS module — nvidia, vbox — is built).
#
# Scope: source here is stock 6.6.0 + the VMLog and IntroVirt deltas (see
# PROVENANCE.md); the reference host runs 6.6.120. It builds on later 6.6.x,
# but not for free: KVM takes heavy backports, so the "ABI is frozen within a
# stable tree" rule does not hold for it. The drifts that matter are
# accommodated explicitly, each a no-op on 6.6.0:
#   - kvm-x86-ops.h gained and lost ops, so hdr_override/ carries the 6.6.0 copy
#   - asm_volatile_goto() was deleted; vmx/vmx_ops.h and svm/svm_ops.h restore it
#   - the VERW mitigation was reworked twice, in three spellings; vmx.c selects
#     on X86_FEATURE_CLEAR_CPU_BUF_VM / X86_FEATURE_CLEAR_CPU_BUF
#
# Verified by building against every 6.6 stable release published at the time of
# writing, all clean.  Those releases fall into a handful of distinct API
# signatures; one of them is v6.6.18 alone, where asm_volatile_goto is already
# gone while the old MDS key is still there, and no distribution ships headers
# for it.
#
# Cross-building needs no reboot and no full kernel build. Against a headers
# package:
#   make KVER=<version>            # or KDIR=/path/to/linux-headers-<v>-generic
# Against a kernel source tree, `make modules_prepare` there first; that tree has
# no Module.symvers, so add KBUILD_MODPOST_WARN=1 to check compilation only.
#
# A later 6.6.x may drift again; this is the check for it. 6.7+ needs the deltas
# re-ported -- 6.9 onwards would need more than that, since upstream split the
# x86 uapi out of linux/kvm.h and the copy in hdr_override/ then collides.

KVER    ?= $(shell uname -r)
KDIR    ?= /lib/modules/$(KVER)/build
PWD     := $(shell pwd)
KVMSRC  := $(PWD)/kvmsrc
HDROVR  := $(KVMSRC)/hdr_override

# Header override: the added vmlog and introspection struct fields live in the
# headers under hdr_override/.  They must win over the headers-package copies
# for BOTH kvm.ko and kvm-intel.ko (built together so the struct layout is
# self-consistent; the core kernel only holds opaque `struct kvm_vcpu *`, so
# added fields stay contained in our modules).
#
# include/uapi/linux/kvm.h is there for the IntroVirt merge: its introspection
# ioctls (KVM_ATTACH_VM, KVM_GET_INTROSPECTION_EVENT, KVM_SET_MEM_ACCESS, ...)
# are new UAPI and the stock header has none of them.  It needs its own -I because the kernel reaches
# it as <linux/kvm.h> via -I$(srctree)/include/uapi, not as <uapi/linux/kvm.h>
# — so $(HDROVR)/include alone would not shadow it.
EXTRA_INC := -I$(HDROVR)/arch/x86/include -I$(HDROVR)/include \
             -I$(HDROVR)/include/uapi
GCCINC    := $(shell $(CC) -print-file-name=include 2>/dev/null)

# Those overrides must WIN over the headers-package copies.  -I via ccflags
# lands AFTER LINUXINCLUDE (srctree/include), so the stock headers would win.
# NOSTDINC_FLAGS is searched BEFORE LINUXINCLUDE, so inject our overrides there
# (keeping -nostdinc + the compiler's own -isystem include for intrinsics).
NOSTDINC  := -nostdinc $(EXTRA_INC) -isystem $(GCCINC)

# Build-time feature detection.  A drift that renames a macro can be answered
# with #ifdef in the source, but a drift in a *function* cannot -- so ask the
# target headers directly.  This is deliberately not a LINUX_VERSION_CODE test:
# stable series carry backports, so the version number does not tell you which
# API is present (6.6.40 already had the reworked VERW mitigation, for one).
#
#   HAVE_SHRINKER_ALLOC  6.7 replaced register_shrinker() on a caller-owned
#                        struct with shrinker_alloc()/shrinker_register().
FEATURE_DEFS :=
ifneq ($(wildcard $(KDIR)/include/linux/shrinker.h),)
  ifneq ($(shell grep -c 'shrinker_alloc' $(KDIR)/include/linux/shrinker.h),0)
    FEATURE_DEFS += -DHAVE_SHRINKER_ALLOC
  endif
endif

.PHONY: all check clean
all: check
	$(MAKE) -C $(KDIR) M=$(KVMSRC) \
	  KVM=virtkvm \
	  NOSTDINC_FLAGS="$(NOSTDINC) $(FEATURE_DEFS)" \
	  CONFIG_KVM=m CONFIG_KVM_INTEL=m modules
	@echo "== built =="; ls -la $(KVMSRC)/kvm.ko $(KVMSRC)/kvm-intel.ko 2>/dev/null || \
	  echo "NOTE: build incomplete — see errors above."

# Fail fast with a clear message if the headers package is missing.
check:
	@test -d "$(KDIR)" || { echo "ERROR: $(KDIR) missing — install linux-headers-$(KVER)"; exit 1; }
	@case "$(KVER)" in 6.6.*) : ;; *) echo "WARN: kernel $(KVER) is not 6.6.x — as-is rebuild not guaranteed (delta port needed)";; esac

clean:
	$(MAKE) -C $(KDIR) M=$(KVMSRC) clean 2>/dev/null || true
