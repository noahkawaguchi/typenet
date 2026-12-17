use {super::*, pretty_assertions::assert_eq};

#[test]
fn syn_ack_is_resent_while_due() -> TraceableResult {
    let mut connections = TcpConnections::test_new(Duration::ZERO, 5);

    TcpSegment { seq_num: CLIENT_ISN, flags: TcpFlags::Syn, ..CLIENT_SEG }
        .create_test_reply(&mut connections)?;

    let isn = connections.try_get()?.data.snd_una;

    let mut resent = connections.make_retransmissions_now();
    let reply = resent.pop().ok_or("expected one retransmitted segment")?;

    assert!(resent.is_empty(), "expected exactly one retransmitted segment");
    assert_eq!(
        reply,
        TcpSegment {
            seq_num: isn,
            ack_num: CLIENT_ISN + SYN_BYTE_IN,
            flags: TcpFlags::SynAck,
            ..SERVER_REPLY
        }
    );
    assert_eq!(reply.get_ip_pair(), IP_PAIR_IN.swapped());

    Ok(())
}

#[test]
fn pending_segment_is_cleared_once_acked() -> TraceableResult {
    let mut connections = TcpConnections::test_new(Duration::ZERO, 5);

    TcpSegment { seq_num: CLIENT_ISN, flags: TcpFlags::Syn, ..CLIENT_SEG }
        .create_test_reply(&mut connections)?;

    let isn = connections.try_get()?.data.snd_una;

    // Handshake ACK completes the connection and should clear the pending SYN-ACK
    TcpSegment { seq_num: CLIENT_ISN + SYN_BYTE_IN, ack_num: isn + SYN_BYTE_OUT, ..CLIENT_SEG }
        .create_test_reply(&mut connections)?;

    assert!(
        connections.make_retransmissions_now().is_empty(),
        "acked segment should not be retransmitted"
    );

    Ok(())
}

#[test]
fn data_echo_is_resent_unchanged() -> TraceableResult {
    let mut connections = TcpConnections::test_new(Duration::ZERO, 5).after_handshake();

    TcpSegment {
        seq_num: CLIENT_ISN + SYN_BYTE_IN,
        ack_num: SERVER_ISN + SYN_BYTE_OUT,
        payload: TcpPayload::from_test_str("Hello")?,
        ..CLIENT_SEG
    }
    .create_test_reply(&mut connections)?;

    let mut resent = connections.make_retransmissions_now();
    let reply = resent.pop().ok_or("expected one retransmitted segment")?;

    assert!(resent.is_empty(), "expected exactly one retransmitted segment");
    assert_eq!(
        reply,
        TcpSegment {
            seq_num: SERVER_ISN + SYN_BYTE_OUT,
            ack_num: CLIENT_ISN + SYN_BYTE_IN + HELLO_LEN_IN,
            payload: TcpPayload::from_test_str("Hello")?,
            ..SERVER_REPLY
        }
    );

    Ok(())
}

#[test]
fn fin_ack_is_resent_unchanged() -> TraceableResult {
    let mut connections = TcpConnections::test_new(Duration::ZERO, 5).after_handshake();
    connections.close_all_now();

    let mut resent = connections.make_retransmissions_now();
    let reply = resent.pop().ok_or("expected one retransmitted segment")?;

    assert!(resent.is_empty(), "expected exactly one retransmitted segment");
    assert_eq!(
        reply,
        TcpSegment {
            seq_num: SERVER_ISN + SYN_BYTE_OUT,
            ack_num: CLIENT_ISN + SYN_BYTE_IN,
            flags: TcpFlags::FinAck,
            ..SERVER_REPLY
        }
    );

    Ok(())
}

#[test]
fn multiple_unacked_segments_are_all_retransmitted() -> TraceableResult {
    // If the client pipelines multiple segments before acking the first, the server must keep
    // retransmitting every unacked segment, not just the most recently sent one.

    let mut connections = TcpConnections::test_new(Duration::ZERO, 5).after_handshake();

    // First data packet: "Hello" (5 bytes), ack=SERVER_ISN+1 -> echoed, pending segment
    // seq=SERVER_ISN+1..SERVER_ISN+6
    TcpSegment {
        seq_num: CLIENT_ISN + SYN_BYTE_IN,
        ack_num: SERVER_ISN + SYN_BYTE_OUT,
        payload: TcpPayload::from_test_str("Hello")?,
        ..CLIENT_SEG
    }
    .create_test_reply(&mut connections)?;

    // Second data packet: "Hi" (2 bytes), still ack=SERVER_ISN+1 (hasn't acked the first echo yet)
    // -> echoed, pending segment seq=SERVER_ISN+6..SERVER_ISN+8
    TcpSegment {
        seq_num: CLIENT_ISN + SYN_BYTE_IN + HELLO_LEN_IN,
        ack_num: SERVER_ISN + SYN_BYTE_OUT,
        payload: TcpPayload::from_test_str("Hi")?,
        ..CLIENT_SEG
    }
    .create_test_reply(&mut connections)?;

    let [hello, hi] = connections
        .make_retransmissions_now()
        .try_into()
        .map_err(|_| "expected exactly two retransmitted segments")?;

    assert_eq!(
        hello,
        TcpSegment {
            seq_num: SERVER_ISN + SYN_BYTE_OUT,
            ack_num: CLIENT_ISN + SYN_BYTE_IN + HELLO_LEN_IN,
            payload: TcpPayload::from_test_str("Hello")?,
            ..SERVER_REPLY
        }
    );

    assert_eq!(
        hi,
        TcpSegment {
            seq_num: SERVER_ISN + SYN_BYTE_OUT + HELLO_LEN_OUT,
            ack_num: CLIENT_ISN + SYN_BYTE_IN + HELLO_LEN_IN + HI_LEN_IN,
            payload: TcpPayload::from_test_str("Hi")?,
            ..SERVER_REPLY
        }
    );

    Ok(())
}

#[test]
fn gives_up_after_max_retransmits() -> TraceableResult {
    const MAX_RETRIES: u8 = 3;

    let mut connections = TcpConnections::test_new(Duration::ZERO, MAX_RETRIES);

    TcpSegment { seq_num: CLIENT_ISN, flags: TcpFlags::Syn, ..CLIENT_SEG }
        .create_test_reply(&mut connections)?;

    for _ in 0..MAX_RETRIES {
        let resent = connections.make_retransmissions_now();

        assert_eq!(resent.len(), 1, "should still be retried");
        assert_eq!(connections.try_get()?.tcp_state, TcpState::SynReceived(SynReceived));
    }

    // Exceeds MAX_RETRIES -> give up
    let resent = connections.make_retransmissions_now();

    assert!(resent.is_empty(), "should give up instead of retransmitting again");
    assert_matches!(connections.try_get(), Err(_), "connection should be removed");

    Ok(())
}

#[test]
fn retransmissions_back_off_exponentially() -> TraceableResult {
    const fn ms(millis: u64) -> Duration { Duration::from_millis(millis) }

    let mut connections = TcpConnections::test_new(ms(10), 3).after_handshake();
    let t0 = Instant::now();

    TcpSegment {
        seq_num: CLIENT_ISN + SYN_BYTE_IN,
        ack_num: SERVER_ISN + SYN_BYTE_OUT,
        payload: TcpPayload::from_test_str("Hello")?,
        ..CLIENT_SEG
    }
    .create_test_reply_at(t0, &mut connections)?;

    assert_eq!(connections.make_retransmissions(t0), [], "before first timeout");

    let t1 = t0 + ms(10);
    assert_eq!(connections.make_retransmissions(t1).len(), 1, "retransmit 1 after 10ms timeout");
    assert_eq!(connections.make_retransmissions(t1 + ms(10)), [], "10ms into 20ms timeout");

    let t2 = t1 + ms(20);
    assert_eq!(connections.make_retransmissions(t2).len(), 1, "retransmit 2 after 20ms timeout");
    assert_eq!(connections.make_retransmissions(t2 + ms(20)), [], "20ms into 40ms timeout");

    let t3 = t2 + ms(40);
    assert_eq!(connections.make_retransmissions(t3).len(), 1, "retransmit 3 after 40ms timeout");
    assert_eq!(connections.make_retransmissions(t3 + ms(40)), [], "40ms into 80ms timeout");

    assert_eq!(
        connections.make_retransmissions(t3 + ms(80)),
        [],
        "give up instead of a 4th retransmission"
    );
    assert_matches!(connections.try_get(), Err(_), "connection should be removed after giving up");

    Ok(())
}
