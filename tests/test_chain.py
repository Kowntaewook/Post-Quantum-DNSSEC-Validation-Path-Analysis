import json
import copy
from pathlib import Path

import dns.name
import dns.rdatatype
import dns.rrset
import pytest

from pqdnssec.chain import ANCHOR, _anchor_keys, _check_sigs, _responses, _rrset, _verify_chain_capture, verify_chain
from pqdnssec.probe import CASES


ARCHIVE = Path(__file__).resolve().parents[1] / "measurements" / "2026-12-07-cloudflare-1.1.1.1.json"


def test_pinned_root_anchor_integrity(tmp_path):
    keys, digest = _anchor_keys(ANCHOR, 1796600000)
    assert {dns.dnssec.key_id(key) for key in keys} == {20326, 38696}
    assert len(digest) == 64
    changed = tmp_path / "root-anchors.xml"
    changed.write_bytes(ANCHOR.read_bytes() + b" ")
    with pytest.raises(ValueError, match="digest mismatch"):
        _anchor_keys(changed, 1796600000)


def test_archived_child_signatures_at_capture_time():
    responses = _responses(json.loads(ARCHIVE.read_text()))
    expected = {
        "valid_pq": {18: "valid"},
        "invalid_pq": {18: "invalid"},
        "downgrade": {13: "valid", 18: "invalid"},
        "upgrade": {13: "invalid", 18: "valid"},
        "invalid_alg13": {13: "invalid"},
    }
    for case_id, qname in CASES.items():
        name = dns.name.from_text(qname)
        keys, _, _ = _rrset(responses, name, dns.rdatatype.DNSKEY)
        answer, sigs, at = _rrset(responses, name, dns.rdatatype.A)
        checks = _check_sigs(answer, sigs, name, keys, at)
        assert {check["algorithm"]: check["state"] for check in checks} == expected[case_id]


def test_mutated_answer_fails_signature_verification():
    responses = _responses(json.loads(ARCHIVE.read_text()))
    name = dns.name.from_text(CASES["valid_pq"])
    keys, _, _ = _rrset(responses, name, dns.rdatatype.DNSKEY)
    _, sigs, at = _rrset(responses, name, dns.rdatatype.A)
    altered = dns.rrset.from_text(name, 60, "IN", "A", "203.0.113.1")
    assert _check_sigs(altered, sigs, name, keys, at)[0]["state"] == "invalid"


def test_rejects_tampered_capture_before_chain_verification():
    capture = json.loads(ARCHIVE.read_text())
    capture["observations"][0]["attempts"][0]["response_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_chain(capture, {})


def test_rejects_tampered_chain_response_hash():
    capture = json.loads(ARCHIVE.read_text())
    observation = copy.deepcopy(next(o for o in capture["observations"]
                                     if o["case_id"] == "valid_pq" and o["kind"] == "ds_evidence"))
    observation["attempts"][-1]["response_sha256"] = "0" * 64
    chain = {"schema_version": 1, "kind": "chain-capture", "observations": [observation]}
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        _verify_chain_capture(chain)
