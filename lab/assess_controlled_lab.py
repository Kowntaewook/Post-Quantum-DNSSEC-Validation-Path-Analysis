"""Assess the controlled authority's cryptography and the Recursor's observed replies."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from lab.controlled_authority import decode_rrset


def _verified_wire(encoded: str, digest: str) -> dns.message.Message:
    wire = base64.b64decode(encoded, validate=True)
    if hashlib.sha256(wire).hexdigest() != digest:
        raise ValueError("saved DNS wire hash mismatch")
    return dns.message.from_wire(wire)


def _signature_reason(rrset, signature, signer, keys, now: int) -> str:
    try:
        dns.dnssec.validate_rrsig(rrset, signature, {signer: keys}, now=now)
        return "valid"
    except dns.dnssec.UnsupportedAlgorithm:
        return "unsupported"
    except dns.dnssec.ValidationFailure as error:
        message = str(error)
        if message == "expired":
            return "expired"
        if message == "not yet valid":
            return "not_yet_valid"
        if message == "verify failure":
            return "bad_signature"
        return "invalid_other"


def assess_fixture(metadata: dict, now: int | None = None) -> dict:
    """Verify public fixture records independently of its declared labels."""
    now = int(datetime.now(timezone.utc).timestamp()) if now is None else now
    zone = dns.name.from_text(metadata["zone"])
    keys = decode_rrset(metadata["dnskey"])
    key_signatures = decode_rrset(metadata["dnskey_rrsig"])
    actual_ds = {dns.dnssec.make_ds(zone, key, "SHA256", validating=True).to_text()
                 for key in keys}
    saved_ds = set(metadata["dsrecords"])
    key_checks = {_key: _signature_reason(keys, sig, zone, keys, now)
                  for sig in key_signatures for _key in [str(sig.algorithm)]}
    cases = {}
    for case_id, item in metadata["cases"].items():
        answer = decode_rrset(item["answer"])
        signatures = decode_rrset(item["rrsig"])
        reasons = {}
        pure_faults = {}
        for sig in signatures:
            algorithm = str(sig.algorithm)
            reason = _signature_reason(answer, sig, zone, keys, now)
            reasons[algorithm] = reason
            if reason == "expired":
                # Verify the exact same signature before expiry. An altered signature
                # with an old timestamp must not be called an expiry-only fault.
                inside_window = sig.inception + 1
                pure_faults[algorithm] = (inside_window < sig.expiration
                                          and _signature_reason(answer, sig, zone, keys,
                                                                inside_window) == "valid")
            elif reason == "bad_signature":
                pure_faults[algorithm] = sig.inception <= now <= sig.expiration
            else:
                pure_faults[algorithm] = True
        cases[case_id] = {"qname": item["qname"], "signature_reasons": reasons,
                          "matches_fixture_intent": reasons == {
                              algorithm: "bad_signature" if condition == "bad" else condition
                              for algorithm, condition in item["expected_signatures"].items()
                          } and all(pure_faults.values()),
                          "fault_isolated": pure_faults,
                          "has_valid_signature": "valid" in reasons.values()}
    return {"ds_matches_keys": actual_ds == saved_ds and len(actual_ds) == 2,
            "dnskey_signature_reasons": key_checks, "cases": cases,
            "verification_at_utc": datetime.fromtimestamp(now, timezone.utc).isoformat()}


def _observation(observation: dict) -> dict:
    query = _verified_wire(observation["query_b64"], observation["query_sha256"])
    for attempt in reversed(observation["attempts"]):
        if "response_b64" not in attempt or attempt.get("error") or attempt["response"]["tc"]:
            continue
        response = _verified_wire(attempt["response_b64"], attempt["response_sha256"])
        if response.id != query.id or response.question != query.question or not response.flags & dns.flags.QR:
            raise ValueError("client response is not bound to saved question")
        algorithms = {sig.algorithm for rrset in response.answer
                      if rrset.rdtype == dns.rdatatype.RRSIG
                      for sig in rrset if sig.type_covered == dns.rdatatype.A}
        has_a = any(rrset.rdtype == dns.rdatatype.A and rrset.name == query.question[0].name
                    for rrset in response.answer)
        return {"rcode": dns.rcode.to_text(response.rcode()),
                "ad": bool(response.flags & dns.flags.AD), "has_a": has_a,
                "algorithms": sorted(int(value) for value in algorithms),
                "transport": attempt["transport"]}
    raise ValueError(f"no complete client response for {observation['case_id']} {observation['kind']}")


def _authority_events(path: Path) -> list[dict]:
    events = [json.loads(line) for line in path.read_text().splitlines() if line]
    for event in events:
        query = _verified_wire(event["request_wire_b64"], event["request_sha256"])
        response = _verified_wire(event["response_wire_b64"], event["response_sha256"])
        if (query.id != response.id or query.question != response.question
                or bool(query.flags & dns.flags.RD) != event["rd"]
                or bool(query.ednsflags & dns.flags.DO) != event["do"]
                or bool(response.flags & dns.flags.TC) != event["tc"]):
            raise ValueError("authority event metadata disagrees with saved wire")
        if event["transport"] == "udp" and event["tc"] and response.answer:
            raise ValueError("truncated UDP answer unexpectedly contains RRsets")
    return events


def _stats(path: Path) -> dict[str, int]:
    return {key: int(value) for line in path.read_text().splitlines()
            if "\t" in line
            for key, value in [line.split("\t", 1)] if value.lstrip("-").isdigit()}


def assess(directory: Path) -> dict:
    metadata = json.loads((directory / "zone.json").read_text())
    client = json.loads((directory / "client-probe.json").read_text())
    client_events = json.loads((directory / "client-events.json").read_text())
    log = json.loads((directory / "recursor-log-events.json").read_text())
    joined = json.loads((directory / "joined.json").read_text())
    auth = _authority_events(directory / "authority-events.jsonl")
    trace_lines = (directory / "trace.log").read_text().splitlines()
    config = (directory / "recursor.yml").read_text()
    before = _stats(directory / "stats-before.txt")
    after = _stats(directory / "stats-after.txt")
    cache_metrics = ("packetcache-hits", "cache-hits", "aggressive-nsec-cache-nsec-hits",
                     "aggressive-nsec-cache-nsec-wc-hits", "aggressive-nsec-cache-nsec3-hits",
                     "aggressive-nsec-cache-nsec3-wc-hits")
    cache_deltas = {metric: after[metric] - before[metric] for metric in cache_metrics}
    captured_at = datetime.fromisoformat(client["captured_at_utc"])
    if captured_at.tzinfo is None:
        raise ValueError("client capture time has no timezone")
    validation = assess_fixture(metadata, int(captured_at.timestamp()))
    observed = {(item["case_id"], item["kind"]): _observation(item)
                for item in client["observations"]}
    expected_ids = set(metadata["cases"])
    expected_names = {item["qname"] for item in metadata["cases"].values()}
    secure_ids = {case_id for case_id, case in validation["cases"].items()
                  if case["has_valid_signature"]}
    bogus_ids = expected_ids - secure_ids
    trace_failure_evidence = {}
    for case_id in bogus_ids:
        name = metadata["cases"][case_id]["qname"].rstrip(".") + ": "
        lines = [line for line in trace_lines if name in line]
        trace_failure_evidence[case_id] = {
            "expired_signature_lines": sum("Signature is expired" in line for line in lines),
            "bad_signature_lines": sum("signature invalid" in line for line in lines),
            "generic_bogus_lines": sum("Bogus - No valid RRSIG" in line for line in lines),
        }
    validators = {case_id: observed.get((case_id, "validator")) for case_id in expected_ids}
    evidence = {case_id: observed.get((case_id, "answer_evidence")) for case_id in expected_ids}
    logs_by_id = {event["event_id"]: event for event in log["events"]}
    packets_by_id = {event["event_id"]: event for event in client_events["events"]}
    matched_bogus_servfail = {
        logs_by_id[link["log_event_id"]]["qname"] for link in joined["links"]
        if link["status"] == "matched"
        and (logs_by_id[link["log_event_id"]].get("validation_state_reported") or "").startswith("Bogus")
        and packets_by_id[link["pcap_event_id"]]["dns_summary"]["rcode"] == "SERVFAIL"
    }
    auth_by_name = {name: [event for event in auth if event["qname"] == name
                           and event["qtype"] == "A"] for name in expected_names}
    checks = {
        "packet_and_nsec_cache_controls_configured": ("  aggressive_nsec_cache_size: 0\n" in config
                                                       and "packetcache:\n  disable: true\n" in config),
        "subtree_wiped_before_each_probe": (len(client["observations"]) == 2 * len(expected_ids)
                                              and all(item.get("preceding_cache_wipe", "").startswith("wiped ")
                                                      for item in client["observations"])),
        "zero_packet_cache_hits": cache_deltas["packetcache-hits"] == 0,
        "public_ds_matches_both_dnskeys": validation["ds_matches_keys"],
        "dnskey_rrset_signed_by_both": validation["dnskey_signature_reasons"] == {"13": "valid", "18": "valid"},
        "mixed_signature_reasons": all(case["matches_fixture_intent"] for case in validation["cases"].values()),
        "all_client_cases_present": set(validators) == expected_ids and all(validators.values())
                                    and all(evidence.values()),
        "secure_and_bogus_client_outputs": all(
            validators[case_id]["rcode"] == "NOERROR" and validators[case_id]["ad"]
            for case_id in secure_ids) and all(
            validators[case_id]["rcode"] == "SERVFAIL" for case_id in bogus_ids),
        "cd_evidence_preserves_signed_answers": all(
            item["rcode"] == "NOERROR" and item["has_a"] and {13, 18} <= set(item["algorithms"])
            for item in evidence.values()),
        "authoritative_rd0_do1_for_all": all(
            any(not event["rd"] and event["do"] for event in auth_by_name[name])
            for name in expected_names),
        "pq_udp_truncation_and_tcp_answer": any(event["transport"] == "udp" and event["tc"]
                                                 for event in auth)
                                            and any(event["transport"] == "tcp" and not event["tc"]
                                                    and event["qtype"] == "A" for event in auth),
        "bogus_logged_and_correlated": {metadata["cases"][case_id]["qname"] for case_id in bogus_ids}
                                       <= matched_bogus_servfail,
        "distinct_signature_failures_visible_in_trace": all(
            all(count > 0 for count in item.values())
            for item in trace_failure_evidence.values()),
        "structured_log_uses_generic_bogus_state": all(
            any(event.get("qname") == metadata["cases"][case_id]["qname"]
                and event.get("validation_state_reported") == "Bogus - No valid RRSIG"
                for event in log["events"])
            for case_id in bogus_ids),
    }
    return {"kind": "controlled-mixed-dnssec-lab-assessment", "schema_version": 1,
            "checks": checks, "signature_verification": validation,
            "client_observed": {case_id: {"validator": validators[case_id],
                                          "answer_evidence": evidence[case_id]}
                                for case_id in sorted(expected_ids)},
            "authority_event_count": len(auth), "recursor_log_event_count": len(log["events"]),
            "cache_counter_changes": cache_deltas,
            "trace_failure_evidence": trace_failure_evidence,
            "limits": ["A local DS trust anchor replaces a public parent delegation in this experiment.",
                       "The packet cache is disabled and the controlled zone's record-cache subtree is wiped before each probe; other internal cache entries may persist.",
                       "AD/SERVFAIL, upstream wire and Recursor logs do not expose the Recursor's exact internal signature path.",
                       "The independent verifier classifies each signature at assessment time; the fixture has one-hour valid windows."]}


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    result = assess(directory)
    (directory / "assessment.json").write_text(json.dumps(result, indent=2) + "\n")
    failures = [name for name, passed in result["checks"].items() if not passed]
    print(f"Controlled lab: {len(result['checks']) - len(failures)}/{len(result['checks'])} checks passed")
    if failures:
        raise SystemExit("failed checks: " + ", ".join(failures))
