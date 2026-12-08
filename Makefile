CLANG ?= clang
CC ?= gcc
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

BUILD_DIR := build
VMLINUX := $(BUILD_DIR)/vmlinux.h
BPF_OBJECT := $(BUILD_DIR)/eBPF_LSM_module.bpf.o
MONITOR := $(BUILD_DIR)/lsm_monitor

.PHONY: all clean

all: $(BPF_OBJECT) $(MONITOR)

$(BUILD_DIR):
	mkdir -p $@

$(VMLINUX): | $(BUILD_DIR)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

$(BPF_OBJECT): eBPF_LSM_module.c file_events.h $(VMLINUX)
	$(CLANG) -target bpf -D__TARGET_ARCH_$(ARCH) -O2 -g -Wall -Werror \
		-I$(BUILD_DIR) -I. -c $< -o $@

$(MONITOR): lsm_monitor.c file_events.h | $(BUILD_DIR)
	$(CC) -O2 -g -Wall -Wextra -Werror -I. $< -o $@ -lbpf

clean:
	rm -rf $(BUILD_DIR)
