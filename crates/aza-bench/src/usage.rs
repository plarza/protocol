//! What a process has used, as macOS or Linux counts it.

pub struct Usage {
    pub cpu_ms: f64,
    pub peak_mb: f64,
    /// Bytes written to files. Not all need have reached the disk.
    pub written: u64,
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
pub fn of(pid: i32) -> Usage {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let mut base = libc::mach_timebase_info { numer: 0, denom: 0 };
    let ok = unsafe {
        libc::mach_timebase_info(&mut base);
        libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, (&raw mut info).cast())
    };
    assert_eq!(ok, 0, "the process is there");
    let ticks = (info.ri_user_time + info.ri_system_time) as f64;
    Usage {
        cpu_ms: ticks * f64::from(base.numer) / f64::from(base.denom) / 1e6,
        peak_mb: info.ri_lifetime_max_phys_footprint as f64 / 1e6,
        written: info.ri_logical_writes,
    }
}

#[cfg(target_os = "linux")]
pub fn of(pid: i32) -> Usage {
    let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}")).expect("the process is there");
    let field = |file: &str, name: &str| -> f64 {
        let text = read(file);
        let line = text.lines().find_map(|l| l.strip_prefix(name)).expect("the field is there");
        line.split_whitespace().next().and_then(|n| n.parse().ok()).expect("a number")
    };
    // Nanoseconds each thread has run; finer than the ticks in `stat`.
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).expect("the process is there");
    let ran = threads.flatten().filter_map(|t| {
        let text = std::fs::read_to_string(t.path().join("schedstat")).ok()?;
        text.split_whitespace().next()?.parse::<f64>().ok()
    });
    Usage {
        cpu_ms: ran.sum::<f64>() / 1e6,
        peak_mb: field("status", "VmHWM:") * 1024.0 / 1e6,
        written: field("io", "write_bytes:") as u64,
    }
}
