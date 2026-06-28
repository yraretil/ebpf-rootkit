# ebpf rootkit development + detector

ebpf-based file-hiding rootkit that hooks `sys_getdents64` to remove directory entries matching a prefix, paired with a statistical timing detector that catches the added latency.

## what it does

**rootkit**: kretprobe on `sys_getdents64` intercepts directory listings. any file starting with `secret_` gets stripped from the buffer before userspace sees it. `ls`, `find`, `tree` — none of them show it. the file is still on disk.

**detector**: measures `getdents64` round-trip latency at nanosecond precision using raw syscalls. builds a baseline distribution, then monitors for z-score deviations. the rootkit's extra scan/patch loop burns ~0.4µs of additional cpu time per call, which shows up as a statistical anomaly.

## structure

```
├── rootkit/
│   ├── rootkit.bpf.c      # ebpf c program (kprobe + kretprobe)
│   ├── loader.rs           # aya-based rust loader
│   └── Cargo.toml
├── detector/
│   ├── monitor.rs          # timing anomaly detector
│   └── Cargo.toml
└── Makefile
```

## prerequisites

- arch linux (or any distro with kernel >= 5.15 and BTF enabled)
- clang, llvm
- bpftool
- rust toolchain
- kernel headers / BTF data at `/sys/kernel/btf/vmlinux`

```
sudo pacman -S clang llvm bpf libbpf
```

## build

```bash
# generate vmlinux.h + compile ebpf + build rust binaries
make all

# or individually
make vmlinux    # dumps vmlinux.h from running kernel
make bpf        # compiles rootkit.bpf.c -> rootkit.bpf.o
make loader     # cargo build the aya loader
make detector   # cargo build the detector
```

## run

```bash
# set up test directory with secret_ files
make test-setup

# activate rootkit (needs root for bpf + kprobe)
sudo ./rootkit/target/release/loader rootkit/rootkit.bpf.o

# in another terminal, verify files are hidden
ls /tmp/ebpf_test_dir/
# secret_plans.txt and secret_keys.pem should be gone

# run the detector against the same directory
sudo ./detector/target/release/monitor -d /tmp/ebpf_test_dir -b 500 -n 2000 -z 3.0
```

## detector flags

| flag | default | description |
|------|---------|-------------|
| `-d, --dir` | `/tmp/ebpf_test_dir` | directory to probe |
| `-b, --baseline` | `500` | number of baseline samples |
| `-n, --samples` | `2000` | number of monitoring samples |
| `-z, --zscore` | `3.0` | z-score threshold for anomaly |

## how detection works

the detector runs in two phases:

1. **baseline**: calls `getdents64` N times on the target directory, recording nanosecond latencies. computes running mean and stddev using welford's algorithm.
2. **monitor**: continues sampling and flags any call where `(latency - mean) / stddev > threshold`. prints a latency histogram and final verdict.

if the rootkit is active, the extra byte-scanning loop in the kretprobe adds measurable overhead. the detector catches this as a rightward shift in the latency distribution.

## notes

- `bpf_probe_write_user` requires `CAP_SYS_ADMIN` and the kernel must be compiled with `CONFIG_BPF_KPROBE_OVERRIDE`
- the rootkit prefix is hardcoded to `secret_` in `rootkit.bpf.c` — change `PREFIX` to use a different one
- the ebpf verifier limits loop iterations; `MAX_ENTRIES` caps at 128 directory entries per call
- this is for educational/research purposes only
