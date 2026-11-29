/// Resident Set Size (RSS) snapshot for the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub rss_kib: u64,
}

impl MemorySnapshot {
    /// Resident memory in mebibytes (MiB).
    pub fn rss_mib(&self) -> f64 {
        (self.rss_kib as f64) / 1024.0
    }

    /// Compact human-readable readout for the titlebar memory badge (e.g. `"34.2 MB"`).
    pub fn format_compact(&self) -> String {
        format!("{:.1} MB", self.rss_mib())
    }
}

/// Read the current process's resident memory snapshot, if supported on this OS.
pub fn current_memory_snapshot() -> Option<MemorySnapshot> {
    current_process_rss_kib().map(|rss_kib| MemorySnapshot { rss_kib })
}

/// Read the current process's resident set size (RSS) in KiB.
pub fn current_process_rss_kib() -> Option<u64> {
    platform_rss_kib()
}

#[cfg(target_os = "macos")]
fn platform_rss_kib() -> Option<u64> {
    macos_task_vm_footprint_kib()
        .or_else(macos_mach_task_rss_kib)
        .or_else(macos_rusage_rss_kib)
}

/// Query macOS `TASK_VM_INFO` (`phys_footprint`) to match Activity Monitor's physical
/// memory footprint readout without double-counting shared read-only dyld frameworks.
/// Falls back to `resident_size` if `phys_footprint` is reported as zero.
#[cfg(target_os = "macos")]
fn macos_task_vm_footprint_kib() -> Option<u64> {
    use std::mem::{MaybeUninit, size_of};

    const TASK_VM_INFO: u32 = 22;
    const KERN_SUCCESS: i32 = 0;

    // Matches `struct task_vm_info` through rev1 (`phys_footprint`) from <mach/task_info.h>.
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    struct TaskVmInfoRev1 {
        virtual_size: u64,
        region_count: i32,
        page_size: i32,
        resident_size: u64,
        resident_size_peak: u64,
        device: u64,
        device_peak: u64,
        internal: u64,
        internal_peak: u64,
        external: u64,
        external_peak: u64,
        reusable: u64,
        reusable_peak: u64,
        purgeable_volatile_pmap: u64,
        purgeable_volatile_resident: u64,
        purgeable_volatile_virtual: u64,
        compressed: u64,
        compressed_peak: u64,
        compressed_lifetime: u64,
        phys_footprint: u64,
    }

    unsafe extern "C" {
        static mach_task_self_: u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut libc::c_void,
            task_info_out_cnt: *mut u32,
        ) -> i32;
    }

    let mut info = MaybeUninit::<TaskVmInfoRev1>::zeroed();
    let mut count = (size_of::<TaskVmInfoRev1>() / size_of::<u32>()) as u32;

    // SAFETY: `info` is valid writable storage for `count` 32-bit words as required by `task_info`.
    let kr = unsafe {
        task_info(
            mach_task_self_,
            TASK_VM_INFO,
            info.as_mut_ptr().cast::<libc::c_void>(),
            &mut count,
        )
    };
    if kr != KERN_SUCCESS {
        return None;
    }

    // SAFETY: `task_info` returned `KERN_SUCCESS`, populating `info` through `phys_footprint`.
    let info = unsafe { info.assume_init() };
    let footprint_bytes = { info.phys_footprint };
    let bytes = if footprint_bytes > 0 {
        footprint_bytes
    } else {
        info.resident_size
    };
    if bytes == 0 {
        return None;
    }
    Some(bytes / 1024)
}

#[cfg(target_os = "macos")]
fn macos_mach_task_rss_kib() -> Option<u64> {
    use std::mem::{MaybeUninit, size_of};

    const MACH_TASK_BASIC_INFO: u32 = 20;
    const KERN_SUCCESS: i32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TimeValueT {
        seconds: i32,
        microseconds: i32,
    }

    // Matches `struct mach_task_basic_info` from <mach/task_info.h> on 64-bit Darwin.
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    struct MachTaskBasicInfo {
        virtual_size: u64,
        resident_size: u64,
        resident_size_max: u64,
        user_time: TimeValueT,
        system_time: TimeValueT,
        policy: i32,
        suspend_count: i32,
    }

    unsafe extern "C" {
        static mach_task_self_: u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut libc::c_void,
            task_info_out_cnt: *mut u32,
        ) -> i32;
    }

    let mut info = MaybeUninit::<MachTaskBasicInfo>::zeroed();
    let mut count = (size_of::<MachTaskBasicInfo>() / size_of::<u32>()) as u32;

    // SAFETY: `info` is valid for `count` 32-bit words as required by `task_info`.
    let kr = unsafe {
        task_info(
            mach_task_self_,
            MACH_TASK_BASIC_INFO,
            info.as_mut_ptr().cast::<libc::c_void>(),
            &mut count,
        )
    };
    if kr != KERN_SUCCESS {
        return None;
    }

    // SAFETY: `task_info` returned `KERN_SUCCESS`, populating `info`.
    let info = unsafe { info.assume_init() };
    let resident_bytes = { info.resident_size };
    Some(resident_bytes / 1024)
}

#[cfg(target_os = "macos")]
fn macos_rusage_rss_kib() -> Option<u64> {
    use std::mem::MaybeUninit;

    let mut usage = MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `usage` points to valid writable storage for `getrusage`.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `getrusage` succeeded. On macOS, `ru_maxrss` is reported in bytes.
    let usage = unsafe { usage.assume_init() };
    u64::try_from(usage.ru_maxrss).ok().map(|b| b / 1024)
}

#[cfg(target_os = "linux")]
fn platform_rss_kib() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = u64::try_from(page_size).ok()?;
    Some((resident_pages.saturating_mul(page_size)) / 1024)
}

#[cfg(target_os = "windows")]
fn platform_rss_kib() -> Option<u64> {
    use std::ffi::c_void;
    use std::mem::{MaybeUninit, size_of};

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut counters = MaybeUninit::<ProcessMemoryCounters>::zeroed();
    let cb = size_of::<ProcessMemoryCounters>() as u32;
    // SAFETY: Calling Win32 API on the current pseudo-handle with an initialized output buffer.
    let ok = unsafe {
        let handle = GetCurrentProcess();
        K32GetProcessMemoryInfo(handle, counters.as_mut_ptr(), cb)
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: `K32GetProcessMemoryInfo` succeeded.
    let counters = unsafe { counters.assume_init() };
    Some((counters.working_set_size as u64) / 1024)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn platform_rss_kib() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nonzero_current_process_rss() {
        #[cfg(target_os = "macos")]
        {
            let fp = macos_task_vm_footprint_kib().expect("TASK_VM_INFO phys_footprint available");
            assert!(fp > 0, "expected positive phys_footprint, got {fp}");
        }
        let rss_kib = current_process_rss_kib().expect("RSS should be available on this OS");
        assert!(rss_kib > 0, "expected positive RSS, got {rss_kib}");
        let snap = current_memory_snapshot().unwrap();
        assert!(snap.rss_mib() > 0.0);
        assert!(snap.format_compact().ends_with(" MB"));
    }
}
