//! Test confirming that the shutdown signal handler installs successfully, advances the shutdown
//! stage on each SIGINT, and wakes the eventfd corresponding to each new stage.

use {
    pretty_assertions::assert_eq,
    std::{os::unix::net::UnixStream, time::Duration},
    typenet_server::sys::{
        ShutdownSignal, ShutdownStage,
        poll::{self, PollOutcome},
    },
    typenet_utils::{error::TraceableResult, sys::should_return_0},
};

#[test]
#[expect(unsafe_code, reason = "libc FFI to raise a real SIGINT for testing the handler")]
fn stage_advances_and_wakes_matching_eventfd_on_each_sigint() -> TraceableResult {
    let shutdown = ShutdownSignal::install()?;

    // A dummy primary fd that's never readable to focus on testing the eventfds
    let (_tx, never_readable) = UnixStream::pair()?;

    let poll_now = |fd| poll::readable(&never_readable, Some(fd), Some(Duration::ZERO));

    let raise_sigint = || {
        // SAFETY: raising `SIGINT` on the current thread is well-defined, and the handler installed
        // above is async-signal-safe (see its comments), so this cannot corrupt thread state.
        should_return_0(unsafe { libc::raise(libc::SIGINT) })
    };

    assert_eq!(shutdown.load_stage(), ShutdownStage::Running);
    assert_eq!(poll_now(shutdown.borrow_graceful_eventfd())?, PollOutcome::Timeout);
    assert_eq!(poll_now(shutdown.borrow_forced_eventfd())?, PollOutcome::Timeout);

    raise_sigint()?;

    assert_eq!(shutdown.load_stage(), ShutdownStage::Graceful);
    assert_eq!(poll_now(shutdown.borrow_graceful_eventfd())?, PollOutcome::Shutdown);

    assert_eq!(
        poll_now(shutdown.borrow_forced_eventfd())?,
        PollOutcome::Timeout,
        "the first signal should not wake the forced eventfd"
    );

    raise_sigint()?;

    assert_eq!(shutdown.load_stage(), ShutdownStage::Forced);
    assert_eq!(poll_now(shutdown.borrow_forced_eventfd())?, PollOutcome::Shutdown);

    assert_eq!(
        poll_now(shutdown.borrow_graceful_eventfd())?,
        PollOutcome::Shutdown,
        "the graceful eventfd should stay readable after the first signal"
    );

    raise_sigint()?;

    assert_eq!(
        shutdown.load_stage(),
        ShutdownStage::Forced,
        "further signals should stay at the forced stage"
    );

    Ok(())
}
