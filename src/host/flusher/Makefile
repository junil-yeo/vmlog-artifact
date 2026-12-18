# vmlog_flusher — the host-side threshold-driven flusher: it drains each VM's
# staging ring to its own log file once occupancy crosses the threshold.
#
# Build contract: against the RUNNING kernel's headers (vermagic match) and the
# VMLog kvm build set (../../kvm/kvmsrc = KVMBUILD), for the exported vmlog_*
# symbols and headers.
# vmlog_abi.h is NOT copied here: it comes from $(KVMBUILD)/vmx, the same header
# kvm-intel itself compiles against, so there is nothing extra to keep in sync.
#
# Build the kvm modules first (make -C ../../kvm); this reads their
# Module.symvers.  Override KVMBUILD to point elsewhere.
KDIR     ?= /lib/modules/$(shell uname -r)/build
# Resolved from this Makefile's own location, not $(CURDIR): kbuild re-enters
# with the kernel tree as the working directory, so a $(CURDIR)-relative path
# would point into the headers package instead of here.
_SELF    := $(abspath $(lastword $(MAKEFILE_LIST)))
KVMBUILD ?= $(abspath $(dir $(_SELF))../../kvm/kvmsrc)

obj-m += vmlog_flusher.o
CFLAGS_vmlog_flusher.o += -I$(src) -I$(KVMBUILD)/vmx

# CURDIR, not PWD: PWD is inherited from the invoking shell and `make -C` does
# not update it, so `make -C src/flusher` from anywhere else would hand
# kbuild the caller's directory and fail there.  CURDIR is make's own, and
# tracks -C.
all:
	grep 'kvm-intel' $(KVMBUILD)/Module.symvers > $(CURDIR)/kvm_intel.symvers 2>/dev/null || true
	$(MAKE) -C $(KDIR) M=$(CURDIR) KBUILD_EXTRA_SYMBOLS=$(CURDIR)/kvm_intel.symvers modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f kvm_intel.symvers
