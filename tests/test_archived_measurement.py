import hashlib
import json
from pathlib import Path

from pqdnssec.analysis import analyze_capture


MEASUREMENTS = Path(__file__).resolve().parents[1] / "measurements"
MANIFEST = MEASUREMENTS / "2026-12-07-cloudflare-1.1.1.1.manifest.json"


def test_live_measurement_replays_with_source_hash():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    raw = (MEASUREMENTS / manifest["capture_file"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == manifest["capture_sha256"]
    report = analyze_capture(json.loads(raw))
    assert report["warnings"] == []
    assert {name: case["observed"] for name, case in report["cases"].items()} == {
        "valid_pq": "NOERROR AD",
        "invalid_pq": "SERVFAIL",
        "downgrade": "SERVFAIL",
        "upgrade": "NOERROR AD",
        "invalid_alg13": "SERVFAIL",
    }
    assert len(report["transport_events"]) == 14
    assert all(event["tcp_succeeded"] for event in report["transport_events"])
    assert "PQ-required" in report["findings"]["downgrade"]
