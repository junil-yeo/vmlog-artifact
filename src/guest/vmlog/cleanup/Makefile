# SPDX-License-Identifier: GPL-2.0
# clean_vmlog.ko — decoupled VMLog teardown (separate EPT[1]-removal phase).
KDIR ?= /lib/modules/$(shell uname -r)/build

obj-m := clean_vmlog.o

.PHONY: all clean
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
