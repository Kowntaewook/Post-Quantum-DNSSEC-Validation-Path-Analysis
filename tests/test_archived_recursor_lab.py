"""Replay the live Recursor run from its retained wire and log sources."""

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from lab.assess_recursor_lab import assess
from pqdnssec.forensics import join_evidence
from pqdnssec.pcap import import_pcap
from pqdnssec.recursor_log import import_recursor_log


EVIDENCE = Path(__file__).resolve().parents[1] / "measurements" / "2026-12-07-recursor-run-47736295446"


def test_archived_live_assessment_and_hashes():
    manifest = json.loads((EVIDENCE / "manifest.json").read_text())
    for name, metadata in manifest["files"].items():
        data = (EVIDENCE / name).read_bytes()
        assert len(data) == metadata["bytes"]
        assert hashlib.sha256(data).hexdigest() == metadata["sha256"]
    result = assess(EVIDENCE)
    assert len(result["checks"]) == 12
    assert all(result["checks"].values())
    assert result["cache_counter_changes"]["warm"]["packetcache-hits"] >= 2
    assert result["cache_counter_changes"]["warm"]["all-outqueries"] == 0
    assert result["cache_counter_changes"]["warm"]["dnssec-validations"] == 0
    assert all(value["correlated_cd_do_raw_signed_pairs"]
               for value in result["upstream_negative_controls"].values())
    assert len(result["joined_rcode_differences"]) == 2


@pytest.mark.skipif(shutil.which("tshark") is None, reason="TShark is required")
def test_archived_packets_and_recursor_log_reimport():
    client = import_pcap(str(EVIDENCE / "client.pcap"), "resolver-downstream",
                         "github-runner-system-clock", dns_port=5300)
    upstream = import_pcap(str(EVIDENCE / "upstream.pcap"), "resolver-upstream",
                           "github-runner-system-clock")
    log = import_recursor_log(str(EVIDENCE / "recursor.log"), "github-runner-recursor",
                              "127.0.0.1", "5.5.0-rc1", "github-runner-system-clock")
    assert len(client["events"]) == 138
    assert len(upstream["events"]) >= 100
    assert len(log["unparsed_lines"]) == 3
    joined = join_evidence(client, log)
    assert len(joined["links"]) >= 60
    assert all(link["status"] == "matched" for link in joined["links"])
    assert len(joined["reported_packet_cache_hits"]) >= 2
    assert len([link for link in joined["links"]
                if link.get("rcode_comparison", {}).get("same") is False]) == 2
