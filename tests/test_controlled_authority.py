"""Exercise the actual mixed-signature fixture and authoritative wire behavior."""

import base64
import hashlib
import json

import dns.flags
import dns.message
import dns.rdatatype

from lab.assess_controlled_lab import assess_fixture
from lab.controlled_authority import Authority, ZONE, build_fixture


AT = 1796600000


def test_mixed_zone_separates_expiry_from_bad_cryptography():
    fixture, _ = build_fixture(AT)
    result = assess_fixture(fixture, AT)
    assert result["ds_matches_keys"]
    assert result["dnskey_signature_reasons"] == {"13": "valid", "18": "valid"}
    assert {name: case["signature_reasons"] for name, case in result["cases"].items()} == {
        "both_valid": {"13": "valid", "18": "valid"},
        "expired_classical_valid_pq": {"13": "expired", "18": "valid"},
        "valid_classical_bad_pq": {"13": "valid", "18": "bad_signature"},
        "expired_classical_bad_pq": {"13": "expired", "18": "bad_signature"},
        "bad_classical_expired_pq": {"13": "bad_signature", "18": "expired"},
    }
    assert all(case["matches_fixture_intent"] for case in result["cases"].values())
    assert all(all(case["fault_isolated"].values()) for case in result["cases"].values())


def test_authority_udp_truncates_large_pq_answer_and_tcp_preserves_it(tmp_path):
    fixture, records = build_fixture(AT)
    events_path = tmp_path / "events.jsonl"
    authority = Authority(records, events_path)
    name = fixture["cases"]["both_valid"]["qname"]
    query = dns.message.make_query(name, "A", want_dnssec=True, payload=1232,
                                   flags=dns.flags.RD | dns.flags.CD)
    udp_wire = authority.answer(query.to_wire(), "udp", ("127.0.0.1", 50000))
    udp = dns.message.from_wire(udp_wire)
    assert udp.flags & dns.flags.TC
    assert not udp.answer
    tcp_wire = authority.answer(query.to_wire(), "tcp", ("127.0.0.1", 50001))
    tcp = dns.message.from_wire(tcp_wire)
    assert tcp.id == query.id and tcp.question == query.question
    assert tcp.flags & dns.flags.AA
    assert not tcp.flags & dns.flags.RA
    assert not tcp.flags & dns.flags.TC
    assert {rrset.rdtype for rrset in tcp.answer} == {dns.rdatatype.A, dns.rdatatype.RRSIG}
    assert len(tcp_wire) > 1232
    events = [json.loads(line) for line in events_path.read_text().splitlines()]
    assert [event["transport"] for event in events] == ["udp", "tcp"]
    assert all(event["qname"] == name and event["qtype"] == "A" for event in events)
    assert all(base64.b64decode(event["response_wire_b64"]) in (udp_wire, tcp_wire)
               and hashlib.sha256(base64.b64decode(event["response_wire_b64"])).hexdigest()
               == event["response_sha256"] for event in events)


def test_authority_dnskey_rrset_contains_both_algorithms(tmp_path):
    fixture, records = build_fixture(AT)
    authority = Authority(records, tmp_path / "events.jsonl")
    query = dns.message.make_query(ZONE, "DNSKEY", want_dnssec=True, payload=1232)
    response = dns.message.from_wire(authority.answer(query.to_wire(), "tcp", ("127.0.0.1", 50002)))
    keys = next(rrset for rrset in response.answer if rrset.rdtype == dns.rdatatype.DNSKEY)
    signatures = next(rrset for rrset in response.answer if rrset.rdtype == dns.rdatatype.RRSIG)
    assert {key.algorithm for key in keys} == {13, 18}
    assert {signature.algorithm for signature in signatures} == {13, 18}
    assert len(fixture["dsrecords"]) == 2


def test_authority_proves_child_ds_absence(tmp_path):
    fixture, records = build_fixture(AT)
    authority = Authority(records, tmp_path / "events.jsonl")
    name = fixture["cases"]["expired_classical_bad_pq"]["qname"]
    query = dns.message.make_query(name, "DS", want_dnssec=True, payload=1232,
                                   flags=0)
    udp = dns.message.from_wire(authority.answer(query.to_wire(), "udp",
                                                 ("127.0.0.1", 50003)))
    assert udp.flags & dns.flags.TC
    assert not udp.authority
    response = dns.message.from_wire(authority.answer(query.to_wire(), "tcp",
                                                      ("127.0.0.1", 50003)))
    assert not response.answer
    assert {rrset.rdtype for rrset in response.authority} == {
        dns.rdatatype.SOA, dns.rdatatype.NSEC, dns.rdatatype.RRSIG
    }
    assert response.flags & dns.flags.AA
