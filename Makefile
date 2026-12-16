CC = gcc
CLANG = clang
BPFTOOL = bpftool
BPF_ARCH = x86

BIN = bin
BPF_OBJ = $(BIN)/eBPF_LSM_module.bpf.o
BPF_MAIN_OBJ = $(BIN)/eBPF_LSM_module.main.bpf.o
BPF_ACL_OBJ = $(BIN)/acl_record.bpf.o
BPF_EVENT_OBJ = $(BIN)/file_event.bpf.o
BPF_RUBRIC_OBJ = $(BIN)/rubric.bpf.o
BPF_MAC_OBJ = $(BIN)/mac_helper.bpf.o
SKELETON = include/security.skel.h
LOADER = $(BIN)/bpf_loader.elf
USERSPACE = $(BIN)/bpf_manager.elf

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

$(BPF_MAIN_OBJ): eBPF_LSM_module.c include/vmlinux.h include/acl_record.h include/file_event.h include/rubric.h include/mac_helper.h | $(BIN)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(INCLUDES) -c $< -o $@

$(BPF_ACL_OBJ): include/acl_record.c include/acl_record.h include/vmlinux.h | $(BIN)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(INCLUDES) -c $< -o $@

$(BPF_EVENT_OBJ): include/file_event.c include/file_event.h include/vmlinux.h | $(BIN)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(INCLUDES) -c $< -o $@

$(BPF_RUBRIC_OBJ): include/rubric.c include/rubric.h include/acl_record.h include/vmlinux.h | $(BIN)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(INCLUDES) -c $< -o $@

$(BPF_MAC_OBJ): include/mac_helper.c include/mac_helper.h include/acl_record.h include/vmlinux.h | $(BIN)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) $(INCLUDES) -c $< -o $@

$(BPF_OBJ): $(BPF_MAIN_OBJ) $(BPF_ACL_OBJ) $(BPF_EVENT_OBJ) $(BPF_RUBRIC_OBJ) $(BPF_MAC_OBJ)
	$(BPFTOOL) gen object $@ $^

$(SKELETON): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@.tmp
	mv $@.tmp $@

$(LOADER): loader.c $(SKELETON) | $(BIN)
	$(CC) $(CFLAGS) $(INCLUDES) $< -o $@ $(LIBS)

$(USERSPACE): userspace.c include/acl_record.h include/security_policy_helper.c include/security_policy_helper.h | $(BIN)
	$(CC) $(CFLAGS) $(INCLUDES) userspace.c include/security_policy_helper.c -o $@ $(LIBS)

clean:
	rm -rf $(BIN) $(SKELETON)

.PHONY: all bpf skeleton loader userspace clean