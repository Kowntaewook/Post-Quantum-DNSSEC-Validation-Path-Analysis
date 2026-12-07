import base64

import dns.flags
import dns.message

from lab.assess_recursor_lab import coherent_bogus_servfail_names, upstream_control


NAME = "invalid.mldsa44.dnstest.dev."


def _capture(correlation):
    query = dns.message.make_query(NAME, "A", use_edns=0, want_dnssec=True,
                                   flags=dns.flags.RD | dns.flags.CD)
    return {"events": [
        {"event_id": "query", "is_response": False, "qname": NAME, "qtype": "A",
         "dst_ip": "1.1.1.1", "dns_wire_b64": base64.b64encode(query.to_wire()).decode()},
        {"event_id": "reply", "is_response": True, "qname": NAME, "qtype": "A",
         "src_ip": "1.1.1.1", "correlation": correlation,
         "dns_summary": {"rcode": "NOERROR", "rrsets": [
             {"section": "answer", "name": NAME, "type": "A", "records": []},
             {"section": "answer", "name": NAME, "type": "RRSIG",
              "records": [{"algorithm": 18, "covers": "A"}]},
         ]}},
    ], "transactions": []}


def test_upstream_bogus_evidence_requires_correlated_cd_do_query():
    assert upstream_control(_capture({"status": "unmatched"}), NAME, 18)["correlated_cd_do_raw_signed_pairs"] == []
    matched = upstream_control(_capture({"status": "matched", "query_event_id": "query"}), NAME, 18)
    assert matched["correlated_cd_do_raw_signed_pairs"][0]["correlation_status"] == "matched"
    ambiguous = upstream_control(_capture({"status": "ambiguous", "query_event_ids": ["query"]}), NAME, 18)
    assert ambiguous["correlated_cd_do_raw_signed_pairs"][0]["correlation_status"] == "ambiguous"


def test_upstream_rrsig_must_cover_target_answer():
    capture = _capture({"status": "matched", "query_event_id": "query"})
    capture["events"][1]["dns_summary"]["rrsets"][1]["records"][0]["covers"] = "DNSKEY"
    assert upstream_control(capture, NAME, 18)["correlated_cd_do_raw_signed_pairs"] == []


def test_bogus_to_servfail_requires_one_coherent_join():
    log = {"events": [
        {"event_id": "bogus", "qname": NAME, "message": "Answer", "rcode": "NOERROR",
         "validation_state_reported": "Bogus - No valid RRSIG"},
        {"event_id": "secure", "qname": NAME, "message": "Answer", "rcode": "NOERROR",
         "validation_state_reported": "Secure"},
    ]}
    client = {"events": [
        {"event_id": "good", "dns_summary": {"rcode": "NOERROR"}},
        {"event_id": "failed", "dns_summary": {"rcode": "SERVFAIL"}},
    ]}
    joined = {"links": [
        {"status": "matched", "log_event_id": "bogus", "pcap_event_id": "good",
         "rcode_comparison": {"same": True}},
        {"status": "matched", "log_event_id": "secure", "pcap_event_id": "failed",
         "rcode_comparison": {"same": False}},
    ]}
    assert coherent_bogus_servfail_names(joined, log, client) == set()
    joined["links"][0]["pcap_event_id"] = "failed"
    joined["links"][0]["rcode_comparison"]["same"] = False
    assert coherent_bogus_servfail_names(joined, log, client) == {NAME}
