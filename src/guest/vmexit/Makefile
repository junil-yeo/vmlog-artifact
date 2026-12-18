# SPDX-License-Identifier: GPL-2.0
#
# VMexit guest side — VMFUNC-crossing control baseline (single module).
#
# vmexit.ko is VMLog's log-gen region VERBATIM: src/vmexit.c #includes
# ../../vmlog/src/vmlog.c with VMEXIT_CONTROL defined, which flips exactly two
# things — the xom_vmfunc crossing stub becomes a no-op VMCALL 200, and
# vmlog_init skips the EPT[1]/LBR/self-copy bring-up.  So the guest per-record
# overhead is identical by construction and the comparison isolates the cost of
# the VMFUNC crossing itself.  The rest of src/vmexit.c is what it takes to own
# the module entry point, and says why.
#
# VMexit is a plain test module: it never self-copies, so `rmmod vmexit` is a
# full, crash-free stop (no clean_vmlog counterpart needed).
#
# Usage (guest or host with matching kernel headers):
#   make            # build vmexit.ko (vmexit/)
#   make clean
#
# Load on guest after `make`:
#   sudo insmod src/vmexit.ko direct_hook=1 self_protect=0 hook_mode=all
#
KDIR ?= /lib/modules/$(shell uname -r)/build
ROOT := $(abspath $(CURDIR))

KMOD_SUBDIRS := src

.ONESHELL:

.PHONY: all modules clean $(KMOD_SUBDIRS)

all: modules

modules: $(KMOD_SUBDIRS)

$(KMOD_SUBDIRS):
	@echo "==> [$@]"
	$(MAKE) -C $(ROOT)/$@

clean:
	@for d in $(KMOD_SUBDIRS); do \
		echo "==> clean $$d"; \
		$(MAKE) -C $(ROOT)/$$d clean; \
	done
