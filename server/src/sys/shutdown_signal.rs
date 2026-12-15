use {
    std::{
        io, mem,
        os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd},
        ptr,
        sync::atomic::{AtomicI32, AtomicU8, Ordering},
    },
    typenet_utils::{
        error::{TraceableResult, ensure},
        sys::should_return_0,
    },
};

/// The number of shutdown signals received so far, saturating at `u8::MAX`.
static SIGNAL_COUNT: AtomicU8 = AtomicU8::new(0);

/// The raw fd of the graceful shutdown eventfd, written on the first shutdown signal.
/// `ShutdownSignal::install` replaces the sentinel -1 with the real fd before installing the
/// handler itself, so the handler should never observe the sentinel.
///
/// Assumes C `int` is equivalent to Rust `i32` (which should be true on any Linux system), causing
/// a compilation error otherwise.
static GRACEFUL_EVENTFD_FD: AtomicI32 = AtomicI32::new(-1);

/// The raw fd of the forced shutdown eventfd, written on every shutdown signal after the first. The
/// sentinel and `int` size assumptions are the same as for the graceful eventfd.
static FORCED_EVENTFD_FD: AtomicI32 = AtomicI32::new(-1);

/// How far shutdown has progressed, determined by how many shutdown signals have been received.
#[derive(Debug, PartialEq, Eq)]
pub enum ShutdownStage {
    /// No shutdown signal has been received.
    Running,

    /// Exactly one shutdown signal has been received, so connections should close gracefully.
    Graceful,

    /// More than one shutdown signal has been received, so any remaining connections should be
    /// aborted immediately.
    Forced,
}

impl From<u8> for ShutdownStage {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Running,
            1 => Self::Graceful,
            // Any number of further signals map to forced, including saturating at `u8::MAX`
            2.. => Self::Forced,
        }
    }
}

/// Signal handler to atomically count shutdown signals and make the corresponding eventfd
/// readable, broadcasting the new stage to all threads polling it. The first signal writes to the
/// graceful eventfd and every later one writes to the forced eventfd.
#[expect(unsafe_code, reason = "libc syscalls to write to an eventfd, retry, and abort")]
extern "C" fn shutdown_signal_handler(_sig: libc::c_int) {
    // `update` is a lock-free compare-and-swap loop internally, so it's async-signal-safe.
    // Saturating arithmetic keeps a flood of signals at the forced stage rather than wrapping back
    // around to running.
    //
    // The count is the single source of truth for the shutdown stage, and the eventfds are only
    // wakeups. Relaxed ordering suffices because no other data is published through the count. A
    // woken thread that briefly reads a stale (always earlier) stage just polls again, and since
    // neither eventfd is ever drained, it wakes right away to read the count again.
    //
    // Overlapping calls on different threads can make the forced eventfd readable before the
    // graceful eventfd, but that's still correct because the stage comes from the count, not from
    // which eventfd woke a thread.
    let fd = if SIGNAL_COUNT
        .update(Ordering::Relaxed, Ordering::Relaxed, |count| count.saturating_add(1))
        == 0
    {
        &GRACEFUL_EVENTFD_FD // First signal to be counted
    } else {
        &FORCED_EVENTFD_FD // Second signal to be counted or later
    }
    .load(Ordering::Relaxed);

    let one = 1u64;

    // Worker threads other than the one the signal was actually delivered to have no way to learn
    // about shutdown other than this write making an eventfd readable, so a silent failure would
    // leave them stuck forever. An eventfd write is all-or-nothing for exactly 8 bytes, so anything
    // else means that guarantee no longer holds. Accordingly, retry a failed write if merely
    // interrupted by another signal, but abort on a partial write or any other failure.
    loop {
        // Write 1 into the eventfd, which will make it readable when `poll()` is called.
        //
        // SAFETY: `&raw const one` is a valid pointer to `size_of::<u64>()` initialized bytes.
        // Writing to an eventfd is a plain `write()` syscall, so it's async-signal-safe. `fd` is
        // expected to be a valid, open eventfd. If it's ever not (including the -1 sentinels, which
        // `install` replaces before this handler can be installed), this simply fails with `EBADF`
        // rather than doing anything unsafe.
        let bytes_written = unsafe { libc::write(fd, (&raw const one).cast(), size_of::<u64>()) };

        if bytes_written == size_of::<u64>().cast_signed() {
            break;
        }

        if bytes_written < 0 {
            // SAFETY: `__errno_location` takes no arguments and always returns a valid pointer to
            // the calling thread's `errno`, which `write` above just set.
            let errno_ptr = unsafe { libc::__errno_location() };

            // SAFETY: `errno_ptr` was just obtained above and points to a live, initialized C
            // `int`. Reading it is async-signal-safe and does not allocate.
            if unsafe { *errno_ptr } == libc::EINTR {
                continue;
            }
        }

        // SAFETY: `abort()` is async-signal-safe and terminates the process immediately.
        unsafe { libc::abort() };
    }
}

/// Struct for encapsulating shutdown signal logic, including installing the shutdown signal
/// handler, managing the graceful and forced shutdown eventfds, and atomically checking the
/// shutdown stage.
pub struct ShutdownSignal {
    signal_count: &'static AtomicU8,
    graceful_eventfd: OwnedFd,
    forced_eventfd: OwnedFd,
}

impl ShutdownSignal {
    /// Installs the SIGINT handler for shutdown and creates the graceful and forced shutdown
    /// eventfds. The returned value must be held to read the shutdown stage or get either eventfd.
    ///
    /// The `SA_RESTART` flag will not be set, meaning a blocking `read()` system call will be
    /// interrupted and return `EINTR` without being automatically restarted.
    ///
    /// # Errors
    ///
    /// Returns `Err` if either eventfd could not be created or the signal handler could not be
    /// installed.
    #[expect(unsafe_code, reason = "libc syscalls to install the signal handler")]
    #[expect(clippy::disallowed_methods, reason = "`as_raw_fd` necessary for atomics")]
    pub fn install() -> TraceableResult<Self> {
        let graceful_eventfd = Self::new_eventfd()?;
        let forced_eventfd = Self::new_eventfd()?;

        // Store the fds before installing the handler that reads them
        GRACEFUL_EVENTFD_FD.store(graceful_eventfd.as_raw_fd(), Ordering::Relaxed);
        FORCED_EVENTFD_FD.store(forced_eventfd.as_raw_fd(), Ordering::Relaxed);

        // Use `sigaction` to ensure the `SA_RESTART` flag is not set.
        //
        // SAFETY: All fields of `sigaction` have valid all-zero bit patterns.
        let mut sa: libc::sigaction = unsafe { mem::zeroed() };

        sa.sa_sigaction = shutdown_signal_handler as *const () as libc::sighandler_t;

        // SAFETY: `&raw mut sa.sa_mask` is a valid, aligned, writable pointer to an owned
        // `sigset_t` on the stack for `sigemptyset` to write an empty set of signals through.
        should_return_0(unsafe { libc::sigemptyset(&raw mut sa.sa_mask) })?;

        // SAFETY:
        // - `SIGINT` is a valid `signum`.
        // - `&raw const sa` is a valid, aligned pointer to a fully initialized `sigaction`.
        // - A null `oldact` is permitted.
        // - `shutdown_signal_handler` is async-signal-safe (see its comments).
        should_return_0(unsafe { libc::sigaction(libc::SIGINT, &raw const sa, ptr::null_mut()) })?;

        Ok(Self { signal_count: &SIGNAL_COUNT, graceful_eventfd, forced_eventfd })
    }

    /// Atomically loads the number of shutdown signals received so far as a shutdown stage.
    #[must_use]
    pub fn load_stage(&self) -> ShutdownStage { self.signal_count.load(Ordering::Relaxed).into() }

    /// Borrows the graceful eventfd so it can be polled for readability. It becomes (and forever
    /// stays) readable once the first shutdown signal is received.
    #[must_use]
    pub fn borrow_graceful_eventfd(&self) -> BorrowedFd<'_> { self.graceful_eventfd.as_fd() }

    /// Borrows the forced eventfd so it can be polled for readability. It becomes (and forever
    /// stays) readable once a second shutdown signal is received.
    #[must_use]
    pub fn borrow_forced_eventfd(&self) -> BorrowedFd<'_> { self.forced_eventfd.as_fd() }

    /// Blocks `SIGINT` on the calling thread only, so it stops being a candidate for delivery of
    /// that signal in a multithreaded process.
    ///
    /// Must be called after any threads meant to still receive `SIGINT` has already been spawned,
    /// so those threads inherit the mask from before this call, not after.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the signal mask could not be read or set.
    #[expect(unsafe_code, reason = "libc syscalls to block a signal")]
    pub fn block_sigint_on_this_thread() -> TraceableResult {
        // SAFETY: `set` is fully initialized by `sigemptyset` before any other use.
        let mut set: libc::sigset_t = unsafe { mem::zeroed() };

        // SAFETY: `&raw mut set` is a valid, aligned, writable pointer to an owned `sigset_t` on
        // the stack.
        should_return_0(unsafe { libc::sigemptyset(&raw mut set) })?;

        // SAFETY: `SIGINT` is a valid signum and `&raw mut set` points to the same initialized
        // `sigset_t` emptied above.
        should_return_0(unsafe { libc::sigaddset(&raw mut set, libc::SIGINT) })?;

        // SAFETY: `SIG_BLOCK` is a valid `how`, `&raw const set` is a valid, aligned pointer to a
        // fully initialized `sigset_t`, and a null `oldset` is permitted. `pthread_sigmask`
        // only ever affects the calling thread's mask.
        //
        // (Unlike most libc functions, `pthread_sigmask` reports failure via its return value, not
        // `errno`, so the error is built from that return value directly rather than
        // `last_os_error`.)
        match unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, ptr::null_mut()) } {
            0 => Ok(()),
            errno => Err(io::Error::from_raw_os_error(errno).into()),
        }
    }

    /// Creates a new eventfd with an initial counter value of 0 and no flags.
    #[expect(unsafe_code, reason = "libc syscall to create an eventfd")]
    fn new_eventfd() -> TraceableResult<OwnedFd> {
        // SAFETY: `0` (initial counter value) and `0` (no flags) are valid arguments to
        // `eventfd()`.
        let raw = unsafe { libc::eventfd(0, 0) };

        ensure(raw >= 0, io::Error::last_os_error)?;

        // SAFETY: `raw` is a valid, open fd just returned by `eventfd()`, uniquely owned from this
        // point on (nothing else holds or closes it).
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

#[cfg(test)]
mod tests {
    use {super::*, pretty_assertions::assert_eq};

    #[test]
    fn no_signals_means_running() { assert_eq!(ShutdownStage::from(0), ShutdownStage::Running) }

    #[test]
    fn one_signal_means_graceful() { assert_eq!(ShutdownStage::from(1), ShutdownStage::Graceful) }

    #[test]
    fn two_signals_means_forced() { assert_eq!(ShutdownStage::from(2), ShutdownStage::Forced) }

    #[test]
    fn saturated_count_stays_forced() {
        assert_eq!(ShutdownStage::from(u8::MAX), ShutdownStage::Forced);
    }
}
