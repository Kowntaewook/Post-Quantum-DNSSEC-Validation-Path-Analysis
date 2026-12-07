"""Assess direct iterative resolution with the target subtree wiped between probes."""

import base64
import json
import re
import sys
from pathlib import Path

import dns.flags
import dns.message

from lab.assess_recursor_lab import (coherent_bogus_servfail_names, phase_result,
                                     read_json, stats)


def authoritative_signed_pairs(capture, qname, algorithm):
    """Require a matched RD=0 query and AA=1 signed answer on the captured wire."""
    by_id = {event["event_id"]: event for event in capture["events"]}
    pairs = []
    for reply in capture["events"]:
        if (not reply.get("is_response") or reply.get("qname") != qname
                or reply.get("qtype") != "A"):
            continue
        summary = reply["dns_summary"]
        if summary["rcode"] != "NOERROR" or "AA" not in summary["flags"]:
            continue
        answers = [item for item in summary["rrsets"]
                   if item["section"] == "answer" and item["name"].lower() == qname.lower()]
        if not any(item["type"] == "A" for item in answers):
            continue
        if not any(record["algorithm"] == algorithm and record["covers"] == "A"
                   for item in answers if item["type"] == "RRSIG" for record in item["records"]):
            continue
        correlation = reply.get("correlation", {})
        if correlation.get("status") != "matched":
            continue
        query = by_id[correlation["query_event_id"]]
        if (query.get("qname") != qname or query.get("qtype") != "A"
                or query["dst_ip"] != reply["src_ip"]):
            continue
        request = dns.message.from_wire(base64.b64decode(query["dns_wire_b64"], validate=True))
        if request.flags & dns.flags.RD or not request.ednsflags & dns.flags.DO:
            continue
        pairs.append({"query_event_id": query["event_id"],
                      "response_event_id": reply["event_id"],
                      "authority_ip": reply["src_ip"]})
    return pairs


def assess(directory: Path):
    config = (directory / "recursor.yml").read_text()
    report = read_json(directory, "recursor-report.json")
    chain = read_json(directory, "recursor-chain-verification.json")
    client = read_json(directory, "client-events.json")
    upstream = read_json(directory, "upstream-events.json")
    log = read_json(directory, "recursor-log-events.json")
    joined = read_json(directory, "joined.json")
    phases = {name: phase_result(directory, name) for name in ("first", "repeat")}
    snapshots = {name: stats(directory, name) for name in
                 ("before", "after-first", "after-wipe", "after-repeat")}
    metrics = ("packetcache-hits", "cache-hits", "all-outqueries", "dnssec-validations")
    changes = {label: {key: snapshots[end][key] - snapshots[start][key] for key in metrics}
               for label, start, end in (("first", "before", "after-first"),
                                         ("repeat", "after-wipe", "after-repeat"))}
    wipes = {name: (directory / f"wipe-{name}.txt").read_text().strip()
             for name in ("before", "after-first")}
    wiped_records = re.search(r"wiped (\d+) records", wipes["after-first"])
    raw_pairs = {
        "valid_pq": authoritative_signed_pairs(upstream, "valid.mldsa44.dnstest.dev.", 18),
        "invalid_pq": authoritative_signed_pairs(upstream, "invalid.mldsa44.dnstest.dev.", 18),
        "invalid_alg13": authoritative_signed_pairs(upstream, "invalid.alg13.dnstest.dev.", 13),
    }
    destinations = sorted({event["dst_ip"] for event in upstream["events"]
                           if not event.get("is_response") and event.get("dst_port") == 53})
    expected = {"valid_pq": "NOERROR AD", "invalid_pq": "SERVFAIL",
                "downgrade": "NOERROR AD", "upgrade": "NOERROR AD",
                "invalid_alg13": "SERVFAIL"}
    signatures = {"valid_pq": "valid", "invalid_pq": "invalid",
                  "downgrade": "valid", "upgrade": "valid", "invalid_alg13": "invalid"}
    bogus_names = coherent_bogus_servfail_names(joined, log, client)
    checks = {
        "no_recursive_forwarder_configured": "forward_zones" not in config,
        "packet_and_nsec_cache_controls_configured": ("packetcache:\n  disable: true" in config
                                                       and "aggressive_nsec_cache_size: 0" in config),
        "recursor_and_pq_available": ("5.5.0-rc1" in (directory / "recursor-version.txt").read_text()
                                      and "MLDSA44" in (directory / "dnssec-algorithms.txt").read_text()),
        "five_public_controls": (not report["warnings"] and
                                 {key: item["observed"] for key, item in report["cases"].items()} == expected),
        "independent_chain_and_signatures": (
            all(item["state"] == "valid" for item in chain["links"])
            and {key: item["state"] for key, item in chain["cases"].items()} == signatures),
        "direct_authoritative_signed_answers": all(raw_pairs.values()) and len(destinations) > 1,
        "repeat_fetch_after_subtree_wipe": (wipes["before"].startswith("wiped ")
                                            and wiped_records is not None
                                            and int(wiped_records.group(1)) > 0
                                            and all(item["rcode"] == "NOERROR" and item["ad"]
                                                    and 18 in item["rrsig_algorithms"]
                                                    for item in phases.values())
                                            and all(change["packetcache-hits"] == 0
                                                    and change["all-outqueries"] > 0
                                                    and change["dnssec-validations"] > 0
                                                    for change in changes.values())
                                            and len(raw_pairs["valid_pq"]) >= 2),
        "bogus_log_joined_to_client_servfail": {
            "invalid.mldsa44.dnstest.dev.", "invalid.alg13.dnstest.dev."
        } <= bogus_names,
        "trace_recorded": "Validating" in (directory / "trace.log").read_text(),
    }
    return {"kind": "direct-iterative-recursor-assessment", "schema_version": 1,
            "checks": checks, "cache_counter_changes": changes, "cache_wipes": wipes,
            "repeat_phases": phases,
            "authoritative_signed_pairs": raw_pairs, "upstream_destinations": destinations,
            "client_packet_events": len(client["events"]),
            "upstream_packet_events": len(upstream["events"]),
            "joined_links": len(joined["links"]),
            "limits": [
                "No recursive forwarder is configured; matched upstream RD=0/AA=1 pairs and multiple destinations support direct authoritative resolution.",
                "The packet cache is disabled; the dnstest.dev record-cache subtree is wiped between probes. Ancestor records and internal memoization may remain cached.",
                "Mixed-zone acceptance is the expected RFC 6840 any-valid-path behavior; these observations do not reveal signature evaluation order.",
            ]}


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    result = assess(directory)
    (directory / "assessment-direct.json").write_text(json.dumps(result, indent=2) + "\n")
    failed = [name for name, passed in result["checks"].items() if not passed]
    print(f"Direct Recursor lab: {len(result['checks']) - len(failed)}/{len(result['checks'])} checks passed")
    if failed:
        raise SystemExit("failed checks: " + ", ".join(failed))
