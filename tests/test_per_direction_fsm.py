"""Part 2.2: TCP FSM state must be tracked per direction (like nf_conntrack).

Before the fix there was one shared FSM state: after the client sent FIN the server's
direction still claimed ESTABLISHED (and after server packets it was overwritten with
the client's state, e.g. TIME_WAIT instead of LAST_ACK), so simultaneous/crossed FINs
and half-closed views were wrong.
"""


def pkt(**kwargs):
    p = dict(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=40000, dst_port=80,
             protocol="TCP", direction="INBOUND", flags=0, seq=0, ack=0,
             window=65535, payload_len=0)
    p.update(kwargs)
    return p


def rev(**kwargs):
    return pkt(src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=40000,
               direction="OUTBOUND", **kwargs)




def make_fw(tmp_path):
    from core.interceptor import PacketInterceptor
    from core.rule_engine import RuleEngine
    engine = RuleEngine([{"priority": 1, "protocol": "any", "state": "NEW", "action": "ACCEPT"}], "DROP")
    return PacketInterceptor(engine, event_path=tmp_path / "events.json")


def handshake(fw):
    assert fw.inspect(pkt(flags=2, seq=100))["verdict"] == "ACCEPT"
    assert fw.inspect(rev(flags=18, seq=900, ack=101))["verdict"] == "ACCEPT"
    assert fw.inspect(pkt(flags=16, seq=101, ack=901))["verdict"] == "ACCEPT"


def test_normal_close_tracks_each_endpoint_separately(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    flow = fw.table.snapshot()[0]
    assert flow.directions[True].state == "ESTABLISHED"
    assert flow.directions[False].state == "ESTABLISHED"

    # Client sends FIN: client half-closes to FIN_WAIT_1, server enters CLOSE_WAIT.
    assert fw.inspect(pkt(flags=17, seq=101, ack=901))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[True].state == "FIN_WAIT_1", flow.directions[True].state
    assert flow.directions[False].state == "CLOSE_WAIT", (
        "server direction must enter CLOSE_WAIT, got %s" % flow.directions[False].state)
    assert flow.state == "FIN_WAIT_1"

    # Server ACKs the FIN: client FIN_WAIT_2; server stays CLOSE_WAIT (it sent nothing).
    assert fw.inspect(rev(flags=16, seq=901, ack=102))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[True].state == "FIN_WAIT_2"
    assert flow.directions[False].state == "CLOSE_WAIT", (
        "server direction must stay CLOSE_WAIT, got %s" % flow.directions[False].state)
    assert flow.state == "FIN_WAIT_2"

    # Server sends its FIN: server LAST_ACK (not TIME_WAIT), client TIME_WAIT.
    assert fw.inspect(rev(flags=17, seq=901, ack=102))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[False].state == "LAST_ACK", (
        "server direction must enter LAST_ACK, got %s" % flow.directions[False].state)
    assert flow.directions[True].state == "TIME_WAIT"
    assert flow.state == "TIME_WAIT"

    # Client's final ACK closes the server half; the flow survives in TIME_WAIT.
    result = fw.inspect(pkt(flags=16, seq=102, ack=902))
    assert result["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[False].state == "CLOSED"
    assert flow.directions[True].state == "TIME_WAIT"
    assert flow.state == "TIME_WAIT"
    assert len(fw.table) == 1


def test_crossed_fin_per_direction_states(tmp_path):
    """Simultaneous close: each endpoint follows its own RFC 9293 path."""
    fw = make_fw(tmp_path)
    handshake(fw)
    # Both FINs cross: client FIN first, then server FIN+ACK (acks client's FIN too).
    assert fw.inspect(pkt(flags=17, seq=101, ack=901))["verdict"] == "ACCEPT"
    result = fw.inspect(rev(flags=17, seq=901, ack=102))
    assert result["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[True].state == "CLOSING", flow.directions[True].state
    assert flow.directions[False].state == "LAST_ACK", flow.directions[False].state
    assert flow.state == "CLOSING"  # session summary follows the initiator's endpoint

    # Final ACK: server half closed, client half in TIME_WAIT.
    assert fw.inspect(pkt(flags=16, seq=102, ack=902))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[False].state == "CLOSED"
    assert flow.directions[True].state == "TIME_WAIT"
    assert flow.state == "TIME_WAIT"


def test_rst_closes_both_halves(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    result = fw.inspect(rev(flags=4, seq=901, ack=101))  # server RST (seq = server's next)
    assert result["verdict"] == "ACCEPT"
    assert result["state"] == "CLOSED"
    assert len(fw.table) == 0, "RST must remove the flow"


def test_server_initiated_close(tmp_path):
    fw = make_fw(tmp_path)
    handshake(fw)
    # Server closes first.
    assert fw.inspect(rev(flags=17, seq=901, ack=101))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[False].state == "FIN_WAIT_1"
    assert flow.directions[True].state == "CLOSE_WAIT"
    # Client ACKs, then sends its own FIN, then server final ACK.
    assert fw.inspect(pkt(flags=16, seq=101, ack=902))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[False].state == "FIN_WAIT_2"
    assert flow.directions[True].state == "CLOSE_WAIT"
    assert fw.inspect(pkt(flags=17, seq=101, ack=902))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[True].state == "LAST_ACK"
    assert flow.directions[False].state == "TIME_WAIT"
    assert fw.inspect(rev(flags=16, seq=902, ack=102))["verdict"] == "ACCEPT"
    flow = fw.table.snapshot()[0]
    assert flow.directions[True].state == "CLOSED"
    assert flow.state == "TIME_WAIT"
