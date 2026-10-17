#[cfg(target_os = "macos")]
pub(super) fn resident_bytes() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::uninit();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // task_info writes exactly the requested Mach structure on success.
    let result = unsafe {
        mach2::task::task_info(
            mach2::traps::mach_task_self(),
            libc::MACH_TASK_BASIC_INFO,
            info.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if result != libc::KERN_SUCCESS || count != libc::MACH_TASK_BASIC_INFO_COUNT {
        return None;
    }
    Some(unsafe { info.assume_init().resident_size })
}

#[cfg(target_os = "linux")]
pub(super) fn resident_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    (page_size > 0).then(|| pages.saturating_mul(page_size as u64))
}

#[cfg(windows)]
pub(super) fn resident_bytes() -> Option<u64> {
    windows_memory_counters().map(|counters| counters.WorkingSetSize as u64)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(super) fn resident_bytes() -> Option<u64> {
    None
}

#[cfg(target_os = "macos")]
pub(super) fn physical_footprint_bytes() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v2>::uninit();
    // proc_pid_rusage fills the structure selected by its version on success.
    let result = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            info.as_mut_ptr().cast(),
        )
    };
    if result != 0 {
        return None;
    }
    Some(unsafe { info.assume_init().ri_phys_footprint })
}

/// Matches the Task Manager memory column: the private working set, which
/// excludes shared image pages that `WorkingSetSize` counts.
#[cfg(windows)]
pub(super) fn physical_footprint_bytes() -> Option<u64> {
    windows_memory_counters()
        .map(|counters| counters.PrivateWorkingSetSize as u64)
        .filter(|bytes| *bytes > 0)
        .or_else(resident_bytes)
}

#[cfg(windows)]
fn windows_memory_counters()
-> Option<windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS_EX2> {
    use windows_sys::Win32::System::{
        ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
        },
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        ..Default::default()
    };
    // Older builds reject the EX2 size; the basic layout is its prefix, so
    // the working set stays valid and the private working set stays zero.
    for size in [
        counters.cb,
        std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
    ] {
        counters.cb = size;
        // The pseudo handle needs no close, and the buffer is at least `size` bytes.
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX2).cast(),
                size,
            )
        };
        if ok != 0 {
            return Some(counters);
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", windows)))]
pub(super) fn physical_footprint_bytes() -> Option<u64> {
    resident_bytes()
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    fn reports_positive_current_physical_footprint() {
        assert!(super::physical_footprint_bytes().is_some_and(|bytes| bytes > 0));
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    fn reports_positive_current_resident_memory() {
        assert!(super::resident_bytes().is_some_and(|bytes| bytes > 0));
    }
}
