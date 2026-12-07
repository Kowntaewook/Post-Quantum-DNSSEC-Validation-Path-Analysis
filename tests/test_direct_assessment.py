"""The iterative run must identify raw signed replies from authorities."""

import base64

import dns.flags
import dns.message

from lab.assess_recursor_direct import authoritative_signed_pairs


NAME = "valid.mldsa44.dnstest.dev."


def _capture(rd=False, aa=True, matched=True):
    query = dns.message.make_query(NAME, "A", use_edns=0, want_dnssec=True,
                                   flags=dns.flags.RD if rd else 0)
    return {"events": [
        {"event_id": "query", "is_response": False, "qname": NAME, "qtype": "A",
         "dst_ip": "192.0.2.53", "dns_wire_b64": base64.b64encode(query.to_wire()).decode()},
        {"event_id": "reply", "is_response": True, "qname": NAME, "qtype": "A",
         "src_ip": "192.0.2.53",
         "correlation": {"status": "matched", "query_event_id": "query"} if matched else {"status": "unmatched"},
         "dns_summary": {"rcode": "NOERROR", "flags": ["QR", "AA"] if aa else ["QR"],
                         "rrsets": [
                             {"section": "answer", "name": NAME, "type": "A", "records": []},
                             {"section": "answer", "name": NAME, "type": "RRSIG",
                              "records": [{"algorithm": 18, "covers": "A"}]},
                         ]}},
    ]}


def test_direct_authoritative_pair_needs_wire_evidence():
    assert len(authoritative_signed_pairs(_capture(), NAME, 18)) == 1
    assert not authoritative_signed_pairs(_capture(rd=True), NAME, 18)
    assert not authoritative_signed_pairs(_capture(aa=False), NAME, 18)
    assert not authoritative_signed_pairs(_capture(matched=False), NAME, 18)
