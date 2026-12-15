use {super::*, pretty_assertions::assert_eq};

/// Returns a shutdown check that reports a graceful shutdown until `poll_calls` reaches
/// `forced_from_call`, then a forced one from that call onward.
fn forced_from(poll_calls: &Cell<u8>, forced_from_call: u8) -> impl Fn() -> ShutdownStage {
    move || {
        if poll_calls.get() >= forced_from_call {
            ShutdownStage::Forced
        } else {
            ShutdownStage::Graceful
        }
    }
}

/// Asserts that the device's writes are exactly the FIN-ACK that began draining followed by the RST
/// that aborted the connection still in FIN-WAIT-1.
fn assert_fin_ack_then_rst(device: &MockDevice) -> TraceableResult {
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
fn forced_shutdown_while_draining_aborts_and_exits_before_grace_period() -> TraceableResult {
    // The interrupt begins draining (FIN-ACK sent -> FIN-WAIT-1). The forced eventfd then wakes the
    // draining thread with the stage now forced, which should abort the connection and exit
    // without waiting out the (very long) grace period. The poll script has nothing after that, so
    // polling again instead of exiting would return `Err`.

    let poll_calls = Cell::new(0u8);
    let poll =
        MockPoll::with_results([Err(io::ErrorKind::Interrupted.into()), Ok(PollOutcome::Shutdown)]);
    let mut device = MockDevice::with_read_results([])?;

    run_test_server(
        TcpConnections::default().after_handshake(),
        &mut device,
        |_, _, _| {
            poll_calls.set(poll_calls.get() + 1);
            poll.next()
        },
        forced_from(&poll_calls, 2),
        ONE_YEAR_GRACE_PERIOD,
    )?;

    assert_fin_ack_then_rst(&device)
}

#[test]
fn forced_interrupt_while_draining_aborts_and_exits() -> TraceableResult {
    // The first interrupt begins draining (FIN-ACK sent -> FIN-WAIT-1). The second signal is then
    // delivered directly to this thread as `EINTR` from `poll()` with the stage now forced, which
    // should abort the connection and exit without waiting out the (very long) grace period or
    // polling again.

    let poll_calls = Cell::new(0u8);
    let poll = MockPoll::with_results([
        Err(io::ErrorKind::Interrupted.into()),
        Err(io::ErrorKind::Interrupted.into()),
    ]);
    let mut device = MockDevice::with_read_results([])?;

    run_test_server(
        TcpConnections::default().after_handshake(),
        &mut device,
        |_, _, _| {
            poll_calls.set(poll_calls.get() + 1);
            poll.next()
        },
        forced_from(&poll_calls, 2),
        ONE_YEAR_GRACE_PERIOD,
    )?;

    assert_fin_ack_then_rst(&device)
}

#[test]
fn forced_read_interrupt_while_draining_aborts_and_exits() -> TraceableResult {
    // The first interrupt begins draining (FIN-ACK sent -> FIN-WAIT-1). The device then becomes
    // readable, but the second signal interrupts `read()` with `EINTR` with the stage now forced,
    // which should abort the connection and exit without waiting out the (very long) grace period
    // or polling again.

    let poll_calls = Cell::new(0u8);
    let poll =
        MockPoll::with_results([Err(io::ErrorKind::Interrupted.into()), Ok(PollOutcome::Readable)]);
    let mut device = MockDevice::with_read_results([Err(io::ErrorKind::Interrupted.into())])?;

    run_test_server(
        TcpConnections::default().after_handshake(),
        &mut device,
        |_, _, _| {
            poll_calls.set(poll_calls.get() + 1);
            poll.next()
        },
        forced_from(&poll_calls, 2),
        ONE_YEAR_GRACE_PERIOD,
    )?;

    assert_fin_ack_then_rst(&device)
}

#[test]
fn forced_shutdown_is_noticed_right_after_handling_a_readable_packet() -> TraceableResult {
    // The first interrupt begins draining (FIN-ACK sent -> FIN-WAIT-1). The device and the force
    // eventfd then both become readable. The packet should be handled and then the forced shutdown
    // noticed right away, aborting the connection and exiting without another poll call.

    let poll_calls = Cell::new(0u8);
    let poll =
        MockPoll::with_results([Err(io::ErrorKind::Interrupted.into()), Ok(PollOutcome::Both)]);

    // Too short to be a valid IPv4 header, so it's skipped without affecting any connection state
    let mut device = MockDevice::with_read_results([Ok(vec![0u8; 5])])?;

    run_test_server(
        TcpConnections::default().after_handshake(),
        &mut device,
        |_, _, _| {
            poll_calls.set(poll_calls.get() + 1);
            poll.next()
        },
        forced_from(&poll_calls, 2),
        ONE_YEAR_GRACE_PERIOD,
    )?;

    assert_fin_ack_then_rst(&device)
}

#[test]
fn forced_as_first_observed_stage_aborts_without_closing_gracefully() -> TraceableResult {
    // A thread can first notice shutdown only after a second signal has already arrived, such as
    // when two signals arrive in quick succession. It should skip straight to aborting, sending a
    // RST for the still-established connection rather than a FIN-ACK.

    let poll = MockPoll::with_results([Ok(PollOutcome::Shutdown)]);
    let mut device = MockDevice::with_read_results([])?;

    run_test_server(
        TcpConnections::default().after_handshake(),
        &mut device,
        |_, _, _| poll.next(),
        || ShutdownStage::Forced,
        ONE_YEAR_GRACE_PERIOD,
    )?;

    let [rst] = device.write_history() else {
        return Err("only the RST aborting the connection should be written".into());
    };

    assert_eq!(TcpSegment::decode_test_pkt(rst)?, TcpSegment::SERVER_RST_ABORTING_ESTABLISHED);

    Ok(())
}
