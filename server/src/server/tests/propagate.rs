use {super::*, pretty_assertions::assert_eq};

#[test]
fn poll_error_unrelated_to_interruption_propagates() -> TraceableResult {
    const MESSAGE: &str = "boom from poll";

    let poll = MockPoll::with_results([Err(io::Error::other(MESSAGE))]);
    let mut device = MockDevice::with_read_results([])?;

    assert_matches!(
        run_test_server(
            TcpConnections::default(),
            &mut device,
            |_, _, _| poll.next(),
            || ShutdownStage::Running,
            ONE_YEAR_GRACE_PERIOD,
        ),
        Err(e) if e.to_string().contains(MESSAGE),
        "A non-interrupt poll error should propagate"
    );

    assert!(device.write_history().is_empty(), "error should propagate without anything written");

    Ok(())
}

#[test]
fn read_error_unrelated_to_interruption_propagates() -> TraceableResult {
    const MESSAGE: &str = "boom from read";

    let poll = MockPoll::with_results([Ok(PollOutcome::Readable)]);
    let mut device = MockDevice::with_read_results([Err(io::Error::other(MESSAGE))])?;

    assert_matches!(
        run_test_server(
            TcpConnections::default(),
            &mut device,
            |_, _, _| poll.next(),
            || ShutdownStage::Running,
            ONE_YEAR_GRACE_PERIOD,
        ),
        Err(e) if e.to_string().contains(MESSAGE),
        "A non-interrupt read error should propagate"
    );

    assert!(device.write_history().is_empty(), "error should propagate without anything written");

    Ok(())
}

#[test]
fn write_failure_while_sending_fin_ack_propagates() -> TraceableResult {
    const MESSAGE: &str = "boom from write";

    let poll = MockPoll::with_results([Err(io::ErrorKind::Interrupted.into())]);
    let mut device = MockDevice::with_read_results([])?.with_failing_writes(MESSAGE);

    assert_matches!(
        run_test_server(
            TcpConnections::default().after_handshake(),
            &mut device,
            |_, _, _| poll.next(),
            || ShutdownStage::Graceful,
            ONE_YEAR_GRACE_PERIOD,
        ),
        Err(e) if e.to_string().contains(MESSAGE),
        "A device write failure while closing connections should propagate"
    );

    assert!(device.write_history().is_empty(), "error should propagate without anything written");

    Ok(())
}

#[test]
fn write_failure_while_sending_rst_after_grace_period_propagates() -> TraceableResult {
    // The FIN-ACK beginning active close is written successfully, then writing the RST that aborts
    // the connection once the grace period elapses fails

    const MESSAGE: &str = "boom from write";

    let poll =
        MockPoll::with_results([Err(io::ErrorKind::Interrupted.into()), Ok(PollOutcome::Timeout)]);
    let mut device = MockDevice::with_read_results([])?.with_writes_failing_after(1, MESSAGE);

    assert_matches!(
        run_test_server(
            TcpConnections::default().after_handshake(),
            &mut device,
            |_, _, _| poll.next(),
            || ShutdownStage::Graceful,
            IMMEDIATE_GRACE_PERIOD,
        ),
        Err(e) if e.to_string().contains(MESSAGE),
        "a device write failure while aborting connections should propagate"
    );

    let [fin_ack] = device.write_history() else {
        return Err("only the initial FIN-ACK should be written".into());
    };

    assert_eq!(TcpSegment::decode_test_pkt(fin_ack)?, TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE);

    Ok(())
}
