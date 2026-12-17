use {super::*, pretty_assertions::assert_eq};

#[test]
fn abort_call_in_fin_wait_1_sends_rst_at_snd_nxt_including_fin() {
    // RFC 9293, Section 3.10.5, FIN-WAIT-1 -> send <SEQ=SND.NXT><CTL=RST>, flush the
    // retransmission queue, and delete the TCB

    let mut connections = TcpConnections::default().after_handshake();
    connections.close_all_now(); // -> FIN-WAIT-1, snd_nxt=SERVER_ISN+2, FIN pending retransmission

    assert_eq!(connections.abort_all(), [TcpSegment::SERVER_RST_ABORTING_FIN_WAIT_1]);
    assert_matches!(connections.try_get(), Err(_), "connection should be removed after abort");
    assert_eq!(
        connections.next_retransmit_deadline(Instant::now()),
        None,
        "pending FIN should be flushed"
    );
}

#[test]
fn abort_call_in_states_where_peer_may_still_send_sends_bare_rst_at_snd_nxt() {
    // RFC 9293, Section 3.10.5, ESTABLISHED, FIN-WAIT-2, and CLOSE-WAIT -> send
    // <SEQ=SND.NXT><CTL=RST> and delete the TCB. The peer is synchronized and validates the RST by
    // SEG.SEQ alone, so no ACK is needed.

    for (conn, expected_seq_num, description) in [
        (AFTER_HANDSHAKE, SERVER_ISN + SYN_BYTE_OUT, "ESTABLISHED"),
        (
            ConnState {
                tcp_state: TcpState::FinWait2(SyncedState::test_new(
                    WINDOW_AFTER_HANDSHAKE,
                    FinWait2,
                )),
                data: ConnData {
                    snd_nxt: AFTER_HANDSHAKE.data.snd_nxt + FIN_BYTE_OUT,
                    snd_una: AFTER_HANDSHAKE.data.snd_una + FIN_BYTE_OUT,
                    ..AFTER_HANDSHAKE.data
                },
            },
            SERVER_ISN + SYN_BYTE_OUT + FIN_BYTE_OUT,
            "FIN-WAIT-2",
        ),
        (
            // Unsent data in the send buffer is discarded along with the connection
            ConnState {
                tcp_state: TcpState::CloseWait(SyncedState::test_new(
                    WINDOW_AFTER_HANDSHAKE,
                    CloseWait::test_new(*b"lo"),
                )),
                ..AFTER_HANDSHAKE
            },
            SERVER_ISN + SYN_BYTE_OUT,
            "CLOSE-WAIT",
        ),
    ] {
        let mut connections = TcpConnections::default();
        connections.test_insert(conn);

        assert_eq!(
            connections.abort_all(),
            [TcpSegment {
                seq_num: expected_seq_num,
                ack_num: SeqPoint::new(0),
                flags: TcpFlags::Rst,
                ..SERVER_REPLY
            }],
            "{description}"
        );

        assert_matches!(
            connections.try_get(),
            Err(_),
            "{description}: connection should be removed after abort"
        );
    }
}

#[test]
fn abort_call_in_syn_rcv_sends_rst_ack() {
    // ACK set so that a peer still in SYN-SENT (our SYN-ACK was lost) can validate the RST

    let mut connections = TcpConnections::default().with_syn_rcv();
    assert_eq!(connections.abort_all(), [TcpSegment::SERVER_RST_ACK_ABORTING_SYN_RCV]);
    assert_matches!(connections.try_get(), Err(_), "connection should be removed after abort");
}

#[test]
fn abort_call_after_both_fins_sends_nothing_and_removes_connection() {
    // RFC 9293, Section 3.10.5, CLOSING and LAST-ACK -> delete the TCB without sending anything,
    // since both sides have already finished sending

    for (tcp_state, description) in [
        (TcpState::Closing(SyncedState::test_new(WINDOW_AFTER_HANDSHAKE, Closing)), "CLOSING"),
        (TcpState::LastAck(SyncedState::test_new(WINDOW_AFTER_HANDSHAKE, LastAck)), "LAST-ACK"),
    ] {
        let mut connections = TcpConnections::default();

        connections.test_insert(ConnState {
            tcp_state,
            data: ConnData {
                snd_nxt: AFTER_HANDSHAKE.data.snd_nxt + FIN_BYTE_OUT,
                ..AFTER_HANDSHAKE.data
            },
        });

        assert_eq!(connections.abort_all(), [], "{description}");

        assert_matches!(
            connections.try_get(),
            Err(_),
            "{description}: connection should be removed after abort"
        );
    }
}

#[test]
fn abort_call_with_no_connections_sends_nothing() {
    assert_eq!(TcpConnections::default().abort_all(), []);
}

#[test]
fn new_connections_refused_after_abort_call() -> TraceableResult {
    let mut connections = TcpConnections::default();
    connections.abort_all();

    assert_eq!(
        TcpSegment::CLIENT_SYN.create_test_reply(&mut connections)?,
        Some(TcpSegment {
            seq_num: SeqPoint::new(0),
            ack_num: SeqPoint::new(0) + SYN_BYTE_IN,
            flags: TcpFlags::RstAck,
            ..SERVER_REPLY
        })
    );

    assert_eq!(connections.len(), 0, "no new connection should be stored");

    Ok(())
}
