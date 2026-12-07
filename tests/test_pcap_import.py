import hashlib
import copy
import json
import shutil
from pathlib import Path

import pytest

from pqdnssec.cli import main
from pqdnssec.pcap import _correlate, import_pcap


FIXTURES = Path(__file__).parent / "fixtures"
pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="TShark is required")


def _import(name):
    return import_pcap(str(FIXTURES / name), "client", "synthetic UTC clock")


def test_udp_wire_and_source_provenance():
    capture = _import("udp-query.pcap")
    assert capture["source"]["sha256"] == hashlib.sha256((FIXTURES / "udp-query.pcap").read_bytes()).hexdigest()
    assert len(capture["events"]) == 1
    event = capture["events"][0]
    assert event["transport"] == "udp"
    assert event["qname"] == "valid.mldsa44.dnstest.dev."
    assert event["dns_bytes"] == 54
    assert event["correlation"]["status"] == "unmatched"


def test_split_tcp_uses_reassembled_dns_wire_and_completion_time():
    capture = _import("tcp-split-query.pcap")
    assert len(capture["events"]) == 1
    event = capture["events"][0]
    assert event["frame_number"] == 2
    assert event["transport"] == "tcp"
    assert event["dns_bytes"] == 54
    assert event["time_semantics"] == "reassembly_completion"
    assert event["frame_refs"] == [1, 2]
    assert event["first_frame_at_utc"] < event["observed_at_utc"]
    assert event["frame_refs_complete"] is True


def test_coalesced_tcp_messages_are_not_lost():
    capture = _import("tcp-coalesced-queries.pcap")
    assert [event["qname"] for event in capture["events"]] == ["one.example.", "two.example."]
    assert [event["message_index"] for event in capture["events"]] == [0, 1]
    assert capture["events"][0]["event_id"] != capture["events"][1]["event_id"]


def test_udp_truncation_correlates_with_tcp_retry_and_response():
    capture = _import("udp-tcp-retry.pcap")
    events = capture["events"]
    assert len(events) == 4
    assert len(capture["transactions"]) == 2
    assert events[2]["possible_retry_of_udp_response_event_id"] == events[1]["event_id"]
    assert events[1]["dns_summary"]["tc"] is True
    assert events[3]["dns_summary"]["ad"] is True


def test_tcp_connections_with_reused_tuple_and_id_do_not_cross_match():
    capture = _import("udp-tcp-retry.pcap")
    query, response = copy.deepcopy(capture["events"][2:4])
    query.pop("correlation", None)
    response.pop("correlation", None)
    response["tcp_stream"] = query["tcp_stream"] + 1
    assert _correlate([query, response]) == []
    assert response["correlation"]["status"] == "unmatched"


def test_cli_import_pcap(tmp_path):
    output = tmp_path / "capture.json"
    assert main([
        "import-pcap", str(FIXTURES / "udp-tcp-retry.pcap"),
        "--vantage", "client", "--clock-source", "synthetic UTC clock",
        "--output", str(output),
    ]) == 0
    assert len(json.loads(output.read_text())["events"]) == 4


def test_nonstandard_dns_port_requires_decode_as(tmp_path):
    source = FIXTURES / "udp-query-5353.pcap"
    assert import_pcap(str(source), "client", "synthetic UTC clock")["events"] == []
    output = tmp_path / "port-5353.json"
    assert main([
        "import-pcap", str(source), "--vantage", "client",
        "--clock-source", "synthetic UTC clock", "--dns-port", "5353",
        "--output", str(output),
    ]) == 0
    imported = json.loads(output.read_text())
    assert imported["source"]["dns_port"] == 5353
    assert [event["qname"] for event in imported["events"]] == ["valid.mldsa44.dnstest.dev."]
