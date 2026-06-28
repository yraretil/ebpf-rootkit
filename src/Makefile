CLANG ?= clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_SRC = rootkit/rootkit.bpf.c
BPF_OBJ = rootkit/rootkit.bpf.o

VMLINUX = rootkit/vmlinux.h

.PHONY: all vmlinux bpf loader detector clean test-setup

all: vmlinux bpf loader detector

# generate vmlinux.h from running kernel's BTF data
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)

# compile ebpf bytecode
bpf: vmlinux
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
		-I rootkit/ \
		-c $(BPF_SRC) -o $(BPF_OBJ)

# build the aya loader
loader:
	cd rootkit && cargo build --release

# build the detector
detector:
	cd detector && cargo build --release

# create a test directory with hidden and visible files
test-setup:
	mkdir -p /tmp/ebpf_test_dir
	touch /tmp/ebpf_test_dir/normal_file.txt
	touch /tmp/ebpf_test_dir/another_file.log
	touch /tmp/ebpf_test_dir/secret_plans.txt
	touch /tmp/ebpf_test_dir/secret_keys.pem
	touch /tmp/ebpf_test_dir/visible.conf
	@echo "test directory created at /tmp/ebpf_test_dir"
	@ls -la /tmp/ebpf_test_dir/

clean:
	rm -f $(BPF_OBJ) $(VMLINUX)
	cd rootkit && cargo clean
	cd detector && cargo clean
