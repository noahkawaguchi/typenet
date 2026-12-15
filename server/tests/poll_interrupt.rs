//! Test confirming that:
//!
//! - A blocking `poll()` syscall is interrupted and returns `EINTR` instead of silently restarting
//!   when `SIGINT` arrives, since the shutdown handler installation should leave `SA_RESTART`
//!   unset.
//! - That error is correctly propagated through `poll::readable`.

use {
    std::{assert_matches, io, os::unix::net::UnixStream, sync::mpsc, thread, time::Duration},
    typenet_server::sys::{ShutdownSignal, poll},
    typenet_utils::{
        error::{TraceableResult, thread_panic_msg},
        sys::should_return_0,
    },
};

#[test]
#[expect(unsafe_code, reason = "libc FFI to target a spawned thread with a real SIGINT")]
fn poll_is_interrupted_by_sigint_instead_of_restarted() -> TraceableResult {
    // Keep the fd open for the whole test so it cannot be reused by a socket and then potentially
    // corrupted by the signal handler
    let _shutdown = ShutdownSignal::install()?; // `SA_RESTART` unset

    let (_tx, rx) = UnixStream::pair()?;
    let (_shutdown_tx, shutdown_rx) = UnixStream::pair()?;
    let (tid_tx, tid_rx) = mpsc::channel();

    let poller = thread::spawn(move || {
        tid_tx
            // SAFETY: `pthread_self` has no preconditions and always succeeds.
            .send(unsafe { libc::pthread_self() })
            .map_err(io::Error::other)?;

        poll::readable(&rx, &shutdown_rx, None)
    });

    let tid = tid_rx.recv().map_err(io::Error::other)?;

    // Bias toward the poller thread already being blocked inside `poll()` before the signal
    // arrives, since if the signal arrived first, there would be nothing to interrupt and the test
    // would hang instead of failing.
    thread::sleep(Duration::from_millis(50));

    // SAFETY: `tid` names the poller thread, which is still alive (joined below), and `SIGINT` is
    // a valid signal number.
    should_return_0(unsafe { libc::pthread_kill(tid, libc::SIGINT) })?;

    let result = poller.join().map_err(thread_panic_msg)?;

    assert_matches!(result, Err(e) if e.kind() == io::ErrorKind::Interrupted);

    Ok(())
}
