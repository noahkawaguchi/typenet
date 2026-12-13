use {super::*, pretty_assertions::assert_eq};

#[test]
fn first_interrupt_with_established_connection_sends_fin_ack_and_continues() -> TraceableResult {
    // The first poll call simulates the shutdown signal, then the second lets the (already-elapsed)
    // grace period end the loop instead of running forever. Proves that the loop sends the packets
    // as real I/O when draining begins. The grace period elapsing also aborts the still-closing
    // connection, so a RST follows the FIN-ACK.

    let poll =
        MockPoll::with_results([Err(io::ErrorKind::Interrupted.into()), Ok(PollOutcome::Timeout)]);
    let mut device = MockDevice::with_read_results([])?;

    run_test_server(
        TcpConnections::default().after_handshake(),
        &mut device,
        |_, _, _| poll.next(),
        || ShutdownStage::Graceful,
        IMMEDIATE_GRACE_PERIOD,
    )?;

    let [fin_ack, rst] = device.write_history() else {
        return Err(
            "the initial FIN-ACK and the RST aborting the connection should be written".into()
        );
    };

    assert_eq!(TcpSegment::decode_test_pkt(fin_ack)?, TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE);
    assert_eq!(TcpSegment::decode_test_pkt(rst)?, TcpSegment::SERVER_RST_ABORTING_FIN_WAIT_1);

    Ok(())
}

#[test]
fn unrelated_interrupt_while_draining_does_not_resend_or_exit() -> TraceableResult {
    // The first interrupt begins draining and sends FIN-ACK. The second interrupt arrives while
    // still draining but with the stage still graceful, so it came from some other signal. It
    // should neither resend the FIN-ACK nor break the loop. The third, unrelated poll error ends
    // the loop deterministically and proves that the second interrupt didn't already cause an exit.

    const MESSAGE: &str = "boom, unrelated to shutdown";

    let poll_calls = Cell::new(0u8);
    let poll = MockPoll::with_results([
        Err(io::ErrorKind::Interrupted.into()),
        Err(io::ErrorKind::Interrupted.into()),
        Err(io::Error::other(MESSAGE)),
    ]);
    let mut device = MockDevice::with_read_results([])?;

    assert_matches!(
        run_test_server(
            TcpConnections::default().after_handshake(),
            &mut device,
            |_, _, _| {
                poll_calls.set(poll_calls.get() + 1);
                poll.next()
            },
            || ShutdownStage::Graceful,
            ONE_YEAR_GRACE_PERIOD,
        ),
        Err(e) if e.to_string().contains(MESSAGE),
        "the third, unrelated poll error should propagate, proving the loop didn't exit earlier"
    );

    assert_eq!(poll_calls.get(), 3, "all three poll calls should have been needed");

    let [write] = device.write_history() else { return Err("expected exactly one write".into()) };

    assert_eq!(
        TcpSegment::decode_test_pkt(write)?,
        TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE,
        "should be the original FIN-ACK, not a resend of a different segment"
    );

    Ok(())
}

#[test]
fn interrupt_with_no_established_connections_exits_immediately() -> TraceableResult {
    // The server should exit after the initial interrupted error, avoiding the second error, which
    // would be propagated

    let poll = MockPoll::with_results([
        Err(io::ErrorKind::Interrupted.into()),
        Err(io::ErrorKind::Other.into()),
    ]);

    let mut device = MockDevice::with_read_results([])?;

    assert_matches!(
        run_test_server(
            TcpConnections::default(),
            &mut device,
            |_, _, _| poll.next(),
            || ShutdownStage::Graceful,
            IMMEDIATE_GRACE_PERIOD,
        ),
        Ok(()),
        "server should exit before hitting the error that would be propagated"
    );

    assert!(
        device.write_history().is_empty(),
        "no connections to close, nothing should be written"
    );

    Ok(())
}

#[test]
fn interrupt_unrelated_to_shutdown_is_ignored() -> TraceableResult {
    // The shutdown check only starts returning graceful on the second poll call, so the first
    // interruption must be treated as an unrelated signal (just continue) rather than the start of
    // a shutdown. Connections start empty so that, if the first interrupt were wrongly treated as
    // real, the server would exit immediately (after only one poll call) instead of needing the
    // second, real shutdown interrupt to do so.

    let poll_calls = Cell::new(0u8);

    let poll = MockPoll::with_results([
        Err(io::ErrorKind::Interrupted.into()),
        Err(io::ErrorKind::Interrupted.into()),
    ]);

    let mut device = MockDevice::with_read_results([])?;

    run_test_server(
        TcpConnections::default(),
        &mut device,
        |_, _, _| {
            poll_calls.set(poll_calls.get() + 1);
            poll.next()
        },
        || {
            if poll_calls.get() >= 2 {
                ShutdownStage::Graceful
            } else {
                ShutdownStage::Running
            }
        },
        IMMEDIATE_GRACE_PERIOD,
    )?;

    assert_eq!(poll_calls.get(), 2, "the first interrupt should not have ended the loop early");
    assert!(device.write_history().is_empty(), "nothing should have been written");

    Ok(())
}

#[test]
fn read_interrupt_reaches_the_same_shutdown_handling_as_poll_interrupt() -> TraceableResult {
    // Mirrors the test for poll, but the `EINTR` arrives from the `read()` call instead of the
    // `poll()`, confirming that both entry points reach the same shutdown decision handling

    let poll = MockPoll::with_results([Ok(PollOutcome::Readable)]);
    let mut device = MockDevice::with_read_results([Err(io::ErrorKind::Interrupted.into())])?;

    run_test_server(
        TcpConnections::default(),
        &mut device,
        |_, _, _| poll.next(),
        || ShutdownStage::Graceful,
        IMMEDIATE_GRACE_PERIOD,
    )?;

    assert!(
        device.write_history().is_empty(),
        "no connections to close, nothing should be written"
    );

    Ok(())
}
