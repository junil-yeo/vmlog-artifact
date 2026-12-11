# SPDX-License-Identifier: GPL-2.0
#
# VMLog guest side — top-level build for the single-module pipeline.
#
# The whole log-gen + hook + self-protection pipeline is ONE kernel module
# (vmlog.ko, built from src/vmlog.c).  There is no BPF program, no BTF kfunc,
# and no userspace loader: `insmod vmlog.ko direct_hook=1 self_protect=1
# hook_mode=all` does the entire bring-up (self-copy -> EPT[1]/LBR ->
# register_ftrace_direct hooks -> WP+XOM self-protection) synchronously.
#
# Subdirectories (all out-of-tree kernel modules, each built via $(KDIR) M=...):
#   src/      vmlog.ko        (XOM log-gen + crossing stub + hooks + self-protect)
#   cleanup/  clean_vmlog.ko  (moduleless teardown: unhook, free XOM copy, EPT down)
#
# Usage (guest or host with matching kernel headers):
#   make            # build both modules
#   make modules    # same (alias)
#   make clean
#
# Load on guest after `make` (single module, no loader):
#   sudo insmod src/vmlog.ko direct_hook=1 self_protect=1 hook_mode=all
#
KDIR ?= /lib/modules/$(shell uname -r)/build
ROOT := $(abspath $(CURDIR))

# Out-of-tree kernel modules (built via $(KDIR) M=...).
KMOD_SUBDIRS := src cleanup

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
