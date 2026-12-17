"""Unit tests for syslog, Linux agent, and Windows agent event parsers."""

from kb_core.syslog_receiver import parse_syslog_line
from agents.linux.kb_linux_agent import parse_linux_log_line
from agents.windows.kb_windows_agent import parse_windows_event_to_telemetry


def test_syslog_parser():
    ssh_line = "<38>Dec 16 09:00:01 fw01 sshd[1234]: Failed password for invalid user admin from 203.0.113.20 port 51234 ssh2"
    evt = parse_syslog_line(ssh_line, "192.168.0.1")
    assert evt is not None
    assert evt.source_ip == "203.0.113.20"
    assert evt.event_type == "ssh_failed_login"
    assert evt.username == "admin"

    nft_line = "<12>kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.33 DST=192.168.0.10 PROTO=TCP DPT=3389"
    evt2 = parse_syslog_line(nft_line, "192.168.0.1")
    assert evt2 is not None
    assert evt2.source_ip == "198.51.100.33"
    assert evt2.target_port == 3389


def test_linux_and_windows_agent_parsers():
    nginx_line = '198.51.100.77 - - [16/Dec/2026:10:00:00 +0100] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"'
    linux_evt = parse_linux_log_line(nginx_line, "k3s-node1", ["k3s-node"])
    assert linux_evt is not None
    assert linux_evt["event_type"] == "web_secret_scan"
    assert linux_evt["source_ip"] == "198.51.100.77"

    win_evt = parse_windows_event_to_telemetry(
        {
            "RecordId": 42,
            "Id": 4625,
            "Message": "An account failed to log on.\r\nAccount Name: administrator\r\nSource Network Address: 203.0.113.99\r\n",
        },
        "win-pc-01",
        ["windows-workstation"],
    )
    assert win_evt is not None
    assert win_evt["source_ip"] == "203.0.113.99"
    assert win_evt["event_type"] == "win_failed_logon_4625"
    assert win_evt["username"] == "administrator"
