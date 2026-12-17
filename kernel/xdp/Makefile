CLANG ?= clang
UNAME_M := $(shell uname -m)
ARCH := $(shell echo $(UNAME_M) | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
BPF_CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(UNAME_M)-linux-gnu

all: kb_xdp.o

kb_xdp.o: kb_xdp.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f kb_xdp.o

.PHONY: all clean
