CC = gcc
CLANG = clang
BPFTOOL = bpftool
BPF_ARCH = x86

BIN = bin
BPF_OBJ = $(BIN)/eBPF_LSM_module.bpf.o
SKELETON = include/security.skel.h
LOADER = $(BIN)/loader.elf
USERSPACE = $(BIN)/userspace.elf

INCLUDES = -I. -Iinclude -I/usr/include/$(shell gcc -print-multiarch)
CFLAGS = -O2 -g -Wall -Wextra
LIBS = -lbpf -lelf -lz

all: loader userspace

bpf: $(BPF_OBJ)

skeleton: $(SKELETON)

loader: $(LOADER)

userspace: $(USERSPACE)

$(BIN):
	mkdir -p $(BIN)

$(BPF_OBJ): eBPF_LSM_module.c include/vmlinux.h acl_record.h file_events.h | $(BIN)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(INCLUDES) -c $< -o $@

$(SKELETON): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@.tmp
	mv $@.tmp $@

$(LOADER): loader.c $(SKELETON) | $(BIN)
	$(CC) $(CFLAGS) $(INCLUDES) $< -o $@ $(LIBS)

$(USERSPACE): userspace.c include/security_policy_helper.c include/security_policy_helper.h | $(BIN)
	$(CC) $(CFLAGS) $(INCLUDES) userspace.c include/security_policy_helper.c -o $@ $(LIBS)

clean:
	rm -rf $(BIN) $(SKELETON)

.PHONY: all bpf skeleton loader userspace clean