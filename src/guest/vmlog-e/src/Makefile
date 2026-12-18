# VMLog-E, all three parts.  Order matters at run time, not at build time:
# load the module first, then run the loader, which hands over the scratch map
# before attaching anything.
CLANG ?= clang
CC    ?= cc
ARCHINC ?= /usr/include/x86_64-linux-gnu

all: kmod bpf loader

kmod:
	$(MAKE) -C kmod

bpf: bpf/vmlog_e.bpf.o

# include/ve_table.h is a prerequisite like any other header: editing the table
# has to rebuild the object, or a run measures the previous build in silence.
bpf/vmlog_e.bpf.o: bpf/vmlog_e.bpf.c include/vmlog_e.h include/ve_table.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 \
		-Iinclude -I$(ARCHINC) -c $< -o $@

loader: loader/vmlog_e_loader

loader/vmlog_e_loader: loader/vmlog_e_loader.c include/vmlog_e.h
	$(CC) -O2 -Wall -Wextra -Iinclude -o $@ $< -lbpf

clean:
	$(MAKE) -C kmod clean
	rm -f bpf/vmlog_e.bpf.o loader/vmlog_e_loader

.PHONY: all kmod bpf loader clean
