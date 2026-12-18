# vmlog_parser — zero-base VMLog decoder
CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -O2 -std=gnu11
# vmlog_abi.h: the guest module's copy, which defines the record layout the
# parser decodes (BASE_HDR_SIZE, BASE_PAYLOAD_CAP, ...).
INCLUDES := -I../../guest/vmlog/include

.PHONY: all clean

all: vmlog_parser

vmlog_parser: vmlog_parser.c
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< -lzstd

clean:
	rm -f vmlog_parser
