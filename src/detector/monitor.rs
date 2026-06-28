// monitor.rs — syscall timing anomaly detector
//
// measures the wall-clock latency of getdents64 calls with nanosecond
// precision, builds a running statistical baseline, and flags when
// observed latencies deviate beyond a configurable z-score threshold.
//
// usage: sudo ./monitor [directory] [--samples N] [--zscore Z]
//
// the idea: an ebpf rootkit that hooks getdents64 adds extra CPU cycles
// to scan/patch the buffer. this shows up as a consistent rightward
// shift in the syscall latency distribution.

use anyhow::{Context, Result};
use std::ffi::CString;
use std::os::unix::io::RawFd;
use std::time::Instant;

// raw syscall wrappers — we bypass libc to measure the actual
// kernel round-trip as precisely as possible.

/// issues a raw getdents64 syscall and returns (bytes_read, duration_ns)
unsafe fn timed_getdents64(fd: RawFd, buf: &mut [u8]) -> (i64, u64) {
    let start = Instant::now();
    let ret = libc::syscall(
        libc::SYS_getdents64,
        fd as libc::c_int,
        buf.as_mut_ptr() as *mut libc::c_void,
        buf.len() as libc::c_uint,
    );
    let elapsed = start.elapsed().as_nanos() as u64;
    (ret as i64, elapsed)
}

/// opens a directory fd using raw open()
fn open_dir(path: &str) -> Result<RawFd> {
    let c_path = CString::new(path).context("invalid path")?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )
    };
    if fd < 0 {
        anyhow::bail!("failed to open directory: {}", path);
    }
    Ok(fd)
}

/// running statistics tracker using welford's online algorithm
struct Stats {
    n: u64,
    mean: f64,
    m2: f64,
    min: u64,
    max: u64,
}

impl Stats {
    fn new() -> Self {
        Self {
            n: 0,
            mean: 0.0,
            m2: 0.0,
            min: u64::MAX,
            max: 0,
        }
    }

    fn update(&mut self, value: u64) {
        self.n += 1;
        let v = value as f64;
        let delta = v - self.mean;
        self.mean += delta / self.n as f64;
        let delta2 = v - self.mean;
        self.m2 += delta * delta2;

        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
    }

    fn stddev(&self) -> f64 {
        if self.n < 2 {
            return 0.0;
        }
        (self.m2 / (self.n - 1) as f64).sqrt()
    }

    fn zscore(&self, value: u64) -> f64 {
        let sd = self.stddev();
        if sd < 1.0 {
            return 0.0;
        }
        (value as f64 - self.mean) / sd
    }
}

/// histogram bucket for distribution display
struct Histogram {
    buckets: Vec<u64>,
    bucket_width_ns: u64,
    base_ns: u64,
    num_buckets: usize,
}

impl Histogram {
    fn new(base_ns: u64, max_ns: u64, num_buckets: usize) -> Self {
        let range = max_ns - base_ns;
        let bucket_width = (range / num_buckets as u64).max(1);
        Self {
            buckets: vec![0; num_buckets + 1],
            bucket_width_ns: bucket_width,
            base_ns,
            num_buckets,
        }
    }

    fn record(&mut self, value_ns: u64) {
        let idx = if value_ns < self.base_ns {
            0
        } else {
            let i = ((value_ns - self.base_ns) / self.bucket_width_ns) as usize;
            i.min(self.num_buckets)
        };
        self.buckets[idx] += 1;
    }

    fn print(&self) {
        let max_count = *self.buckets.iter().max().unwrap_or(&1);
        let bar_width = 50;

        println!("\n--- latency distribution (ns) ---");
        for (i, &count) in self.buckets.iter().enumerate() {
            let lo = self.base_ns + (i as u64 * self.bucket_width_ns);
            let hi = lo + self.bucket_width_ns;
            let bar_len = if max_count > 0 {
                (count * bar_width) / max_count
            } else {
                0
            };
            let bar: String = "█".repeat(bar_len as usize);
            println!("{:>8}-{:<8} | {:>6} | {}", lo, hi, count, bar);
        }
        println!();
    }
}

// --- config ---

struct Config {
    target_dir: String,
    baseline_samples: usize,
    monitor_samples: usize,
    zscore_threshold: f64,
}

fn parse_args() -> Config {
    let args: Vec<String> = std::env::args().collect();
    let mut cfg = Config {
        target_dir: "/tmp/ebpf_test_dir".to_string(),
        baseline_samples: 500,
        monitor_samples: 2000,
        zscore_threshold: 3.0,
    };

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" | "-d" => {
                i += 1;
                if i < args.len() {
                    cfg.target_dir = args[i].clone();
                }
            }
            "--baseline" | "-b" => {
                i += 1;
                if i < args.len() {
                    cfg.baseline_samples = args[i].parse().unwrap_or(500);
                }
            }
            "--samples" | "-n" => {
                i += 1;
                if i < args.len() {
                    cfg.monitor_samples = args[i].parse().unwrap_or(2000);
                }
            }
            "--zscore" | "-z" => {
                i += 1;
                if i < args.len() {
                    cfg.zscore_threshold = args[i].parse().unwrap_or(3.0);
                }
            }
            other => {
                // positional: treat as directory
                cfg.target_dir = other.to_string();
            }
        }
        i += 1;
    }
    cfg
}

// --- main ---

fn main() -> Result<()> {
    let cfg = parse_args();
    let mut buf = vec![0u8; 8192];

    println!("=== ebpf rootkit detector ===");
    println!("target directory : {}", cfg.target_dir);
    println!("baseline samples : {}", cfg.baseline_samples);
    println!("monitor samples  : {}", cfg.monitor_samples);
    println!("z-score threshold: {:.1}", cfg.zscore_threshold);
    println!();

    // --- phase 1: establish baseline ---
    println!("[*] phase 1: collecting baseline timing ({} samples)...", cfg.baseline_samples);

    let mut baseline = Stats::new();

    for _ in 0..cfg.baseline_samples {
        let fd = open_dir(&cfg.target_dir)?;
        let (_ret, elapsed_ns) = unsafe { timed_getdents64(fd, &mut buf) };
        unsafe { libc::close(fd); }
        baseline.update(elapsed_ns);

        // re-seek by reopening (lseek on getdents is unreliable)
    }

    println!("[+] baseline established:");
    println!("    mean   = {:.1} ns ({:.3} µs)", baseline.mean, baseline.mean / 1000.0);
    println!("    stddev = {:.1} ns", baseline.stddev());
    println!("    min    = {} ns", baseline.min);
    println!("    max    = {} ns", baseline.max);
    println!();

    // --- phase 2: continuous monitoring ---
    println!("[*] phase 2: monitoring for anomalies ({} samples)...", cfg.monitor_samples);
    println!();

    let mut monitor = Stats::new();
    let mut anomaly_count: u64 = 0;
    let mut samples_collected: u64 = 0;

    // build histogram with range [baseline.min .. baseline.max * 2]
    let hist_max = (baseline.max as f64 * 2.0) as u64;
    let mut hist = Histogram::new(baseline.min, hist_max, 20);

    for i in 0..cfg.monitor_samples {
        let fd = open_dir(&cfg.target_dir)?;
        let (_ret, elapsed_ns) = unsafe { timed_getdents64(fd, &mut buf) };
        unsafe { libc::close(fd); }

        monitor.update(elapsed_ns);
        hist.record(elapsed_ns);
        samples_collected += 1;

        // compute z-score against the baseline distribution
        let z = baseline.zscore(elapsed_ns);

        if z > cfg.zscore_threshold {
            anomaly_count += 1;
            if anomaly_count <= 10 || anomaly_count % 100 == 0 {
                println!(
                    "[!] anomaly #{}: sample {} = {} ns (z={:.2}, baseline_mean={:.1} ns)",
                    anomaly_count, i, elapsed_ns, z, baseline.mean
                );
            }
        }

        // periodic status every 500 samples
        if (i + 1) % 500 == 0 {
            let anomaly_pct = (anomaly_count as f64 / samples_collected as f64) * 100.0;
            println!(
                "[*] progress: {}/{} samples, {} anomalies ({:.1}%), current_mean={:.1} ns",
                i + 1,
                cfg.monitor_samples,
                anomaly_count,
                anomaly_pct,
                monitor.mean,
            );
        }
    }

    // --- results ---
    println!();
    println!("=== results ===");
    println!("monitor mean   = {:.1} ns ({:.3} µs)", monitor.mean, monitor.mean / 1000.0);
    println!("monitor stddev = {:.1} ns", monitor.stddev());
    println!("baseline mean  = {:.1} ns ({:.3} µs)", baseline.mean, baseline.mean / 1000.0);
    println!();

    let mean_shift = monitor.mean - baseline.mean;
    let shift_zscore = baseline.zscore(monitor.mean as u64);

    println!("mean shift     = {:.1} ns ({:.3} µs)", mean_shift, mean_shift / 1000.0);
    println!("shift z-score  = {:.2}", shift_zscore);
    println!("anomalies      = {} / {} ({:.1}%)",
        anomaly_count,
        samples_collected,
        (anomaly_count as f64 / samples_collected as f64) * 100.0,
    );

    hist.print();

    // verdict
    let anomaly_pct = (anomaly_count as f64 / samples_collected as f64) * 100.0;
    if anomaly_pct > 20.0 || shift_zscore > cfg.zscore_threshold {
        println!("=============================================================");
        println!("[!!!] VERDICT: syscall latency deviation detected.");
        println!("       kernel integrity likely compromised.");
        println!("       mean latency shifted by {:.1} ns (z={:.2})", mean_shift, shift_zscore);
        println!("=============================================================");
    } else {
        println!("[+] verdict: no significant anomaly detected. system appears clean.");
    }

    Ok(())
}
