//! The process-wide allocator. Builds keep the platform's own allocator unless
//! the `mimalloc` feature replaces it on Linux.

pub use selected::{NAME, configure};

#[cfg(not(all(feature = "mimalloc", target_os = "linux")))]
mod selected {
    pub const NAME: &str = "system";

    pub fn configure() {}
}

#[cfg(all(feature = "mimalloc", target_os = "linux"))]
mod selected {
    use libmimalloc_sys::{mi_option_set, mi_option_t};

    #[global_allocator]
    static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

    pub const NAME: &str = "mimalloc";

    /// `mi_option_purge_delay` in `mimalloc.h`, which the bindings leave out.
    const PURGE_DELAY: mi_option_t = 15;

    /// Trades a little throughput for resident memory: freed pages go back to
    /// the system at once, and huge pages do not round small use up to 2 MiB.
    /// Call it before any other thread starts.
    pub fn configure() {
        // SAFETY: both calls take plain integers, and no other thread can
        // read the options while they change.
        unsafe {
            mi_option_set(PURGE_DELAY, 0);
            // A kernel without this control keeps its own huge page policy.
            libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
        }
    }

    #[test]
    fn configuration_reaches_the_allocator_and_the_kernel() {
        use libmimalloc_sys::mi_option_get;

        // SAFETY: reads of plain integers. The 1000 ms default identifies the
        // option, so a renumbered one fails here.
        unsafe {
            assert_eq!(mi_option_get(PURGE_DELAY), 1000);
            configure();
            assert_eq!(mi_option_get(PURGE_DELAY), 0);
            assert_eq!(libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0), 1);
        }
    }
}
