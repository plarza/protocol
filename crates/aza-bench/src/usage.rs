//! What a process has used, as macOS counts it.

pub struct Usage {
    pub cpu_ms: f64,
    pub peak_mb: f64,
    /// Bytes written to files, whether or not they have reached the disk.
    pub written: u64,
}

#[cfg(target_os = "macos")]
pub fn of(pid: i32) -> Usage {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let mut base = libc::mach_timebase_info { numer: 0, denom: 0 };
    let ok = unsafe {
        #[allow(deprecated)]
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

#[cfg(not(target_os = "macos"))]
pub fn of(_: i32) -> Usage {
    unimplemented!("the benchmark counts what processes use on macOS")
}
