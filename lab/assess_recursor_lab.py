"""Check whether a live Recursor run supports its forensic claims."""

import base64
import hashlib
import json
import sys
from pathlib import Path

import dns.flags
import dns.message

from pqdnssec.probe import summarize_wire


def read_json(directory, name):
    return json.loads((directory / name).read_text())


def stats(directory, phase):
    return {key: int(value) for key, value in
            (line.split("\t", 1) for line in (directory / f"stats-{phase}.txt").read_text().splitlines())
            if value.lstrip("-").isdigit()}


def phase_result(directory, phase):
    observation = read_json(directory, f"cache-{phase}.json")["observation"]
    query_wire = base64.b64decode(observation["query_b64"], validate=True)
    assert hashlib.sha256(query_wire).hexdigest() == observation["query_sha256"]
    query = dns.message.from_wire(query_wire)
    attempt = observation["attempts"][-1]
    assert "error" not in attempt and not attempt["response"]["tc"]
    wire = base64.b64decode(attempt["response_b64"], validate=True)
    assert hashlib.sha256(wire).hexdigest() == attempt["response_sha256"]
    assert len(wire) == attempt["response_bytes"]
    assert summarize_wire(wire) == attempt["response"]
    response = dns.message.from_wire(wire)
    assert response.id == query.id and response.question == query.question
    summary = attempt["response"]
    rrsig_algorithms = [record["algorithm"] for rrset in summary["rrsets"]
                        if rrset["type"] == "RRSIG" for record in rrset["records"]]
    return {"rcode": summary["rcode"], "ad": summary["ad"],
            "rrsig_algorithms": rrsig_algorithms,
            "query_sha256": observation["query_sha256"]}


def upstream_control(capture, qname, algorithm):
    by_id = {event["event_id"]: event for event in capture["events"]}
    pairs = []
    for reply in capture["events"]:
        if (not reply.get("is_response") or reply.get("qname") != qname
                or reply.get("qtype") != "A" or reply["src_ip"] != "1.1.1.1"):
            continue
        summary = reply["dns_summary"]
        answer_rrsets = [rrset for rrset in summary["rrsets"]
                         if rrset["section"] == "answer" and rrset["name"].lower() == qname.lower()]
        has_a = any(rrset["type"] == "A" for rrset in answer_rrsets)
        has_sig = any(record["algorithm"] == algorithm and record["covers"] == "A"
                      for rrset in answer_rrsets if rrset["type"] == "RRSIG"
                      for record in rrset["records"])
        if summary["rcode"] != "NOERROR" or not (has_a and has_sig):
            continue
        correlation = reply.get("correlation", {})
        query_ids = ([correlation["query_event_id"]] if correlation.get("status") == "matched"
                     else correlation.get("query_event_ids", []) if correlation.get("status") == "ambiguous"
                     else [])
        for query_id in query_ids:
            query = by_id[query_id]
            if query.get("qname") != qname or query.get("qtype") != "A" or query["dst_ip"] != "1.1.1.1":
                continue
            wire = base64.b64decode(query["dns_wire_b64"], validate=True)
            message = dns.message.from_wire(wire)
            if (message.flags & dns.flags.CD) and (message.ednsflags & dns.flags.DO):
                pairs.append({"query_event_id": query_id, "response_event_id": reply["event_id"],
                              "correlation_status": correlation["status"]})
    return {"correlated_cd_do_raw_signed_pairs": pairs}


def coherent_bogus_servfail_names(joined, log, client):
    log_by_id = {event["event_id"]: event for event in log["events"]}
    client_by_id = {event["event_id"]: event for event in client["events"]}
    return {
        log_by_id[link["log_event_id"]]["qname"]
        for link in joined["links"] if link["status"] == "matched"
        and log_by_id[link["log_event_id"]]["message"] == "Answer"
        and (log_by_id[link["log_event_id"]].get("validation_state_reported") or "").startswith("Bogus")
        and log_by_id[link["log_event_id"]]["rcode"] == "NOERROR"
        and client_by_id[link["pcap_event_id"]]["dns_summary"]["rcode"] == "SERVFAIL"
        and link.get("rcode_comparison", {}).get("same") is False
    }


def assess(directory: Path):
    report = read_json(directory, "recursor-report.json")
    chain = read_json(directory, "recursor-chain-verification.json")
    client = read_json(directory, "client-events.json")
    upstream = read_json(directory, "upstream-events.json")
    log = read_json(directory, "recursor-log-events.json")
    joined = read_json(directory, "joined.json")
    phases = {name: phase_result(directory, name) for name in
              ("cold", "warm", "cold-after-wipe")}
    snapshots = {name: stats(directory, name) for name in
                 ("before", "after-cold", "after-warm", "after-wipe", "after-recold")}
    metrics = ("packetcache-hits", "packetcache-misses", "all-outqueries", "dnssec-validations")
    changes = {}
    for label, start, end in (
        ("cold", "before", "after-cold"),
        ("warm", "after-cold", "after-warm"),
        ("post_wipe", "after-wipe", "after-recold"),
    ):
        changes[label] = {metric: snapshots[end][metric] - snapshots[start][metric]
                          for metric in metrics}
    negative = {
        "invalid_pq": upstream_control(upstream, "invalid.mldsa44.dnstest.dev.", 18),
        "invalid_alg13": upstream_control(upstream, "invalid.alg13.dnstest.dev.", 13),
    }
    warm_queries = [event for event in client["events"]
                    if not event.get("is_response") and event.get("dns_wire_sha256") == phases["warm"]["query_sha256"]]
    warm_response_ids = {event["correlation"]["response_event_id"] for event in warm_queries
                         if event.get("correlation", {}).get("status") == "matched"}
    warm_cache_links = [link for link in joined["reported_packet_cache_hits"]
                        if link.get("pcap_event_id") in warm_response_ids]
    different_rcodes = [link for link in joined["links"]
                        if link.get("rcode_comparison", {}).get("same") is False]
    coherent_bogus_servfail = coherent_bogus_servfail_names(joined, log, client)
    expected_observed = {"valid_pq": "NOERROR AD", "invalid_pq": "SERVFAIL",
                         "downgrade": "NOERROR AD", "upgrade": "NOERROR AD",
                         "invalid_alg13": "SERVFAIL"}
    expected_signatures = {"valid_pq": "valid", "invalid_pq": "invalid",
                           "downgrade": "valid", "upgrade": "valid",
                           "invalid_alg13": "invalid"}
    checks = {
        "recursor_55_and_openssl_35": ("5.5.0-rc1" in (directory / "recursor-version.txt").read_text()
                                     and "OpenSSL 3.5" in (directory / "openssl-version.txt").read_text()),
        "algorithm_18_and_root_ksk": ("MLDSA44" in (directory / "dnssec-algorithms.txt").read_text()
                                       and "38696" in (directory / "trust-anchors.txt").read_text()),
        "five_control_outputs": (not report["warnings"] and
                                 {name: case["observed"] for name, case in report["cases"].items()} == expected_observed),
        "independent_chain_and_signatures": (
            all(link["state"] == "valid" for link in chain["links"])
            and {name: case["state"] for name, case in chain["cases"].items()} == expected_signatures),
        "raw_bogus_input_from_forwarder": all(
            item["correlated_cd_do_raw_signed_pairs"] for item in negative.values()),
        "local_bogus_reported_and_joined": {
            "invalid.mldsa44.dnstest.dev.", "invalid.alg13.dnstest.dev."
        } <= coherent_bogus_servfail,
        "valid_answers_all_phases": all(item["rcode"] == "NOERROR" and item["ad"] and
                                        18 in item["rrsig_algorithms"] for item in phases.values()),
        "cold_resolution_work": (changes["cold"]["packetcache-misses"] > 0 and
                                 changes["cold"]["all-outqueries"] > 0 and
                                 changes["cold"]["dnssec-validations"] > 0),
        "warm_packet_cache": (changes["warm"]["packetcache-hits"] > 0 and
                              changes["warm"]["all-outqueries"] == 0 and
                              changes["warm"]["dnssec-validations"] == 0 and
                              bool(warm_cache_links)),
        "post_wipe_resolution_work": (changes["post_wipe"]["packetcache-misses"] > 0 and
                                      changes["post_wipe"]["all-outqueries"] > 0 and
                                      changes["post_wipe"]["dnssec-validations"] > 0),
        "packet_log_join": (len([link for link in joined["links"] if link["status"] == "matched"]) > 0
                            and len([link for link in joined["reported_packet_cache_hits"]
                                     if link["status"] == "matched"]) > 0),
        "trace_recorded": ("Validating" in (directory / "trace.log").read_text()),
    }
    return {
        "kind": "live-recursor-lab-assessment", "schema_version": 1,
        "checks": checks,
        "cache_phases": phases,
        "cache_counter_changes": changes,
        "warm_reported_cache_hit_event_ids": [link["log_event_id"] for link in warm_cache_links],
        "upstream_negative_controls": negative,
        "client_packet_events": len(client["events"]),
        "upstream_packet_events": len(upstream["events"]),
        "log_events": len(log["events"]),
        "joined_links": len(joined["links"]),
        "joined_rcode_differences": different_rcodes,
        "limits": [
            "The upstream 1.1.1.1 resolver supplies recursive data; CD=1/DO=1 packets and raw signed replies show it did not simply supply the negative SERVFAIL results.",
            "The cache wipe targets dnstest.dev and descendants; ancestor data may remain cached.",
            "Packet-cache hit and validation states are PowerDNS-reported observations corroborated by counters and packets, not independent access to its internal key choice.",
            "Public test-zone records are fixed by their operator; this run does not demonstrate a controlled authoritative rollover or timed signature mutation.",
        ],
    }


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    result = assess(directory)
    (directory / "assessment.json").write_text(json.dumps(result, indent=2) + "\n")
    failed = [name for name, passed in result["checks"].items() if not passed]
    print(f"Recursor lab: {len(result['checks']) - len(failed)}/{len(result['checks'])} checks passed")
    if failed:
        raise SystemExit("failed checks: " + ", ".join(failed))
