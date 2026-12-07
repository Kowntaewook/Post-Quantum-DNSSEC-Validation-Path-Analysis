import json
import copy
import shutil
from pathlib import Path

import pytest

from pqdnssec.cli import main
from pqdnssec.forensics import join_evidence
from pqdnssec.pcap import import_pcap
from pqdnssec.recursor_log import import_recursor_log


FIXTURES = Path(__file__).parent / "fixtures"
pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="TShark is required")


def _sources():
    pcap = import_pcap(str(FIXTURES / "udp-tcp-retry.pcap"), "client", "synthetic UTC clock", 0, 0)
    log = import_recursor_log(
        str(FIXTURES / "powerdns-structured.log"),
        "lab-1", "1.1.1.1", "5.5.0-beta", "synthetic UTC clock", 0, 0,
    )
    return pcap, log


def test_powerdns_log_keeps_raw_lines_and_reported_state():
    _, log = _sources()
    assert len(log["events"]) == 3
    assert log["unparsed_lines"][0]["raw_line"] == "unparsed diagnostic line"
    assert log["events"][1]["validation_state_reported"] == "Secure"
    assert log["events"][1]["client_port"] == 53001


def test_client_pcap_and_recursor_log_join_without_claiming_path():
    pcap, log = _sources()
    joined = join_evidence(pcap, log, window_ms=100)
    assert [item["status"] for item in joined["links"]] == ["matched", "unmatched"]
    matched = joined["links"][0]
    assert matched["pcap_event_id"] == pcap["events"][3]["event_id"]
    assert joined["reported_answer_state_changes"][0]["before"] == "Secure"
    assert joined["reported_answer_state_changes"][0]["after"] == "Bogus"
    assert "not proof" in joined["limits"][0]


def test_duplicate_log_answers_remain_ambiguous():
    pcap, log = _sources()
    duplicate = copy.deepcopy(log["events"][1])
    duplicate["event_id"] += ":duplicate"
    log["events"].insert(2, duplicate)
    joined = join_evidence(pcap, log, window_ms=100)
    assert [item["status"] for item in joined["links"][:2]] == ["ambiguous", "ambiguous"]


def test_cli_import_log_and_join(tmp_path):
    pcap_path = tmp_path / "pcap.json"
    log_path = tmp_path / "log.json"
    joined_path = tmp_path / "joined.json"
    assert main([
        "import-pcap", str(FIXTURES / "udp-tcp-retry.pcap"), "--vantage", "client",
        "--clock-source", "synthetic UTC clock", "--clock-uncertainty-ms", "0",
        "--output", str(pcap_path),
    ]) == 0
    assert main([
        "import-recursor-log", str(FIXTURES / "powerdns-structured.log"),
        "--resolver-id", "lab-1", "--resolver-address", "1.1.1.1",
        "--resolver-version", "5.5.0-beta", "--clock-source", "synthetic UTC clock",
        "--clock-uncertainty-ms", "0", "--output", str(log_path),
    ]) == 0
    assert main([
        "join", str(pcap_path), str(log_path), "--window-ms", "100",
        "--output", str(joined_path),
    ]) == 0
    assert json.loads(joined_path.read_text())["links"][0]["status"] == "matched"
