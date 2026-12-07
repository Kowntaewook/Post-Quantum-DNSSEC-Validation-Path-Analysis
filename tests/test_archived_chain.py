"""Replay a real network run, including its raw packet capture."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from pqdnssec.chain import verify_chain
from pqdnssec.pcap import import_pcap


EVIDENCE = Path(__file__).resolve().parents[1] / "measurements" / "2026-12-07-chain-run-47734299863"


def test_archived_root_to_child_chain():
    manifest = json.loads((EVIDENCE / "manifest.json").read_text())
    for name, metadata in manifest["files"].items():
        data = (EVIDENCE / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == metadata["sha256"]
        assert len(data) == metadata["bytes"]
    probe = json.loads((EVIDENCE / "github-actions.json").read_text())
    chain = json.loads((EVIDENCE / "chain.json").read_text())
    result = verify_chain(probe, chain)
    assert result["sample_window_seconds"] <= 120
    assert len(result["links"]) == 10
    assert all(link["state"] == "valid" for link in result["links"])
    assert {name: item["state"] for name, item in result["cases"].items()} == {
        "valid_pq": "valid", "invalid_pq": "invalid", "downgrade": "valid",
        "upgrade": "valid", "invalid_alg13": "invalid",
    }


@pytest.mark.skipif(shutil.which("tshark") is None, reason="TShark not installed")
def test_archived_pcap_replay():
    pcap_path = EVIDENCE / "github-actions.pcap"
    imported = import_pcap(str(pcap_path), "GitHub Actions client runner", "github-runner-system-clock")
    assert len(imported["events"]) >= 100
    assert len(imported["transactions"]) >= 20
    assert {event["transport"] for event in imported["events"]} == {"udp", "tcp"}
    assert imported["source"]["sha256"] == hashlib.sha256(pcap_path.read_bytes()).hexdigest()
