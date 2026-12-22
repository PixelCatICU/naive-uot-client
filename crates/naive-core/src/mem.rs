//! Proactively return freed heap pages back to the OS allocator after large rule builds,
//! live mode switches, proxy stops, or desktop GUI teardown.

/// Hint the platform allocator to release unused free heap pages back to the OS.
///
/// - macOS: `malloc_zone_pressure_relief(NULL, 0)`
/// - Linux GNU (glibc): `malloc_trim(0)` (strictly gated on `target_env = "gnu"`; never musl/Android)
/// - Other platforms (Windows, Android Bionic, Linux musl): safe no-op.
pub fn release_unused_memory_to_os() {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}
