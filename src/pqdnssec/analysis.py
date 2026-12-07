"""Replay saved wire evidence and derive conservative, policy-aware findings."""

from __future__ import annotations

import base64
import hashlib
import json

import dns.flags
import dns.message
import dns.name
import dns.rdatatype

from .probe import CASES, summarize_wire


KINDS = {
    "validator": ("A", False),
    "answer_evidence": ("A", True),
    "ds_evidence": ("DS", True),
    "dnskey_evidence": ("DNSKEY", True),
}


def _decode_checked(encoded: str, digest: str, label: str) -> bytes:
    try:
        wire = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ValueError(f"{label}: invalid base64") from error
    if hashlib.sha256(wire).hexdigest() != digest:
        raise ValueError(f"{label}: SHA-256 mismatch")
    return wire


def verify_capture(capture: dict) -> None:
    """Detect malformed or inconsistent captures before deriving any conclusion."""
    version = capture.get("schema_version")
    if version not in (1, 2):
        raise ValueError("unsupported evidence schema version")
    if not isinstance(capture.get("observations"), list):
        raise ValueError("observations must be a list")
    seen = set()
    for index, observation in enumerate(capture["observations"]):
        label = f"observation {index}"
        case_id = observation.get("case_id")
        kind = observation.get("kind")
        if case_id not in CASES or kind not in KINDS:
            raise ValueError(f"{label}: unknown case or query kind")
        if (case_id, kind) in seen:
            raise ValueError(f"{label}: duplicate case and query kind")
        seen.add((case_id, kind))
        qtype, cd = KINDS[kind]
        if (
            observation.get("qname") != CASES[case_id]
            or observation.get("qtype") != qtype
            or observation.get("cd") is not cd
        ):
            raise ValueError(f"{label}: query metadata does not match the test case")
        query_wire = _decode_checked(
            observation["query_b64"], observation["query_sha256"], f"{label} query"
        )
        query = dns.message.from_wire(query_wire)
        if len(query.question) != 1 or query.question[0].name.to_text() != CASES[case_id]:
            raise ValueError(f"{label}: wire query name mismatch")
        if query.question[0].rdtype != dns.rdatatype.from_text(qtype):
            raise ValueError(f"{label}: wire query type mismatch")
        if bool(query.flags & dns.flags.CD) != cd or not (query.ednsflags & dns.flags.DO):
            raise ValueError(f"{label}: wire query flags mismatch")
        attempts = observation.get("attempts")
        if not isinstance(attempts, list) or not attempts:
            raise ValueError(f"{label}: no network attempt recorded")
        if [a.get("transport") for a in attempts] not in (["udp"], ["udp", "tcp"]):
            raise ValueError(f"{label}: unexpected transport sequence")
        for attempt_number, attempt in enumerate(attempts):
            item = f"{label} attempt {attempt_number}"
            if "response_b64" not in attempt:
                if "error" not in attempt:
                    raise ValueError(f"{item}: missing response and error")
                continue
            wire = _decode_checked(attempt["response_b64"], attempt["response_sha256"], item)
            if attempt.get("response_bytes") != len(wire):
                raise ValueError(f"{item}: response byte count mismatch")
            if "response" in attempt:
                extracted = summarize_wire(wire)
                if version == 1:
                    for rrset in extracted["rrsets"]:
                        if rrset["type"] == "RRSIG":
                            for record in rrset["records"]:
                                record.pop("signer", None)
                if attempt["response"] != extracted:
                    raise ValueError(f"{item}: extracted fields differ from the wire")
            if "error" in attempt:
                continue
            parsed = dns.message.from_wire(wire)
            if parsed.id != query.id or not (parsed.flags & dns.flags.QR):
                raise ValueError(f"{item}: response ID or QR flag mismatch")
            if parsed.question != query.question:
                raise ValueError(f"{item}: response question mismatch")
            if "response" not in attempt:
                raise ValueError(f"{item}: parsed response is missing")
        if len(attempts) == 2 and not (
            attempts[0].get("error") or attempts[0]["response"]["tc"]
        ):
            raise ValueError(f"{label}: TCP retry without UDP failure or truncation")


def _final_response(observation: dict | None) -> dict | None:
    if observation is None:
        return None
    last = observation["attempts"][-1]
    if "error" in last or last["response"]["tc"]:
        return None
    return summarize_wire(base64.b64decode(last["response_b64"]))


def _same_dns_name(left: str, right: str) -> bool:
    return dns.name.from_text(left).canonicalize() == dns.name.from_text(right).canonicalize()


def _records(
    response: dict | None, rrtype: str, section: str = "answer", name: str | None = None
) -> list[dict]:
    if response is None:
        return []
    return [
        record
        for rrset in response["rrsets"]
        if rrset["section"] == section
        and rrset["type"] == rrtype
        and (name is None or _same_dns_name(rrset["name"], name))
        for record in rrset["records"]
    ]


def _candidate_algorithms(case: dict[str, dict]) -> list[int]:
    """Find DS→DNSKEY→RRSIG links by key tag and digest, without verifying signatures."""
    if not case:
        return []
    zone = next(iter(case.values()))["qname"]
    ds = _records(_final_response(case.get("ds_evidence")), "DS", name=zone)
    dnskey_response = _final_response(case.get("dnskey_evidence"))
    keys = _records(dnskey_response, "DNSKEY", name=zone)
    key_signatures = [
        r
        for r in _records(dnskey_response, "RRSIG", name=zone)
        if r["covers"] == "DNSKEY" and _same_dns_name(r["signer"], zone)
    ]
    answer_signatures = [
        r
        for r in _records(_final_response(case.get("answer_evidence")), "RRSIG", name=zone)
        if r["covers"] == "A" and _same_dns_name(r["signer"], zone)
    ]
    owner_wire = dns.name.from_text(zone).canonicalize().to_wire()
    digests = {1: "sha1", 2: "sha256", 4: "sha384"}
    candidates = set()
    for delegation in ds:
        hash_name = digests.get(delegation["digest_type"])
        if hash_name is None:
            continue
        for key in keys:
            if (key["algorithm"], key["key_tag"]) != (
                delegation["algorithm"],
                delegation["key_tag"],
            ):
                continue
            key_wire = base64.b64decode(key["dnskey_wire_b64"])
            digest = hashlib.new(hash_name, owner_wire + key_wire).hexdigest()
            if digest.lower() != delegation["digest_hex"].lower():
                continue
            if not any(
                (signature["algorithm"], signature["key_tag"])
                == (key["algorithm"], key["key_tag"])
                for signature in key_signatures
            ):
                continue
            if any(
                signature["algorithm"] == key["algorithm"]
                and any(
                    (answer_key["algorithm"], answer_key["key_tag"])
                    == (signature["algorithm"], signature["key_tag"])
                    for answer_key in keys
                )
                for signature in answer_signatures
            ):
                candidates.add(key["algorithm"])
    return sorted(candidates)


def _observed(response: dict | None) -> str:
    if response is None:
        return "NO_RESPONSE"
    suffix = " AD" if response["ad"] else ""
    return response["rcode"] + suffix


def _record_fingerprint(case: dict[str, dict]) -> str | None:
    """Hash stable RDATA; exclude TTL, which changes naturally in caches."""
    records = []
    for kind in ("answer_evidence", "ds_evidence", "dnskey_evidence"):
        response = _final_response(case.get(kind))
        if response is None:
            continue
        for rrset in response["rrsets"]:
            if rrset["section"] != "answer" or rrset["type"] not in ("DS", "DNSKEY", "RRSIG"):
                continue
            for record in rrset["records"]:
                records.append((kind, rrset["name"], rrset["type"], record["text"]))
    if not records:
        return None
    content = json.dumps(sorted(records), ensure_ascii=True, separators=(",", ":")).encode()
    return hashlib.sha256(content).hexdigest()


def analyze_capture(capture: dict) -> dict:
    verify_capture(capture)
    grouped: dict[str, dict] = {}
    transport = []
    for observation in capture["observations"]:
        case_id = observation["case_id"]
        grouped.setdefault(case_id, {})[observation["kind"]] = observation
        attempts = observation["attempts"]
        if len(attempts) > 1:
            reason = "udp_error" if "error" in attempts[0] else "udp_truncated"
            transport.append(
                {
                    "case_id": case_id,
                    "kind": observation["kind"],
                    "reason": reason,
                    "tcp_succeeded": _final_response(observation) is not None,
                }
            )
    cases = {}
    warnings = []
    for case_id, observations in grouped.items():
        validator = _final_response(observations.get("validator"))
        if validator and ("RA" not in validator["flags"] or "AA" in validator["flags"]):
            warnings.append(
                f"{case_id}: response lacks expected recursive-resolver flags (RA or AA); "
                "possible interception or wrong endpoint"
            )
        cases[case_id] = {
            "qname": CASES[case_id],
            "observed": _observed(validator),
            "rcode": validator["rcode"] if validator else None,
            "ad": validator["ad"] if validator else None,
            "candidate_algorithms": _candidate_algorithms(observations),
            "rrset_fingerprint_sha256": _record_fingerprint(observations),
        }
    def is_status(case_id: str, rcode: str, ad: bool | None = None) -> bool:
        case = cases.get(case_id)
        return bool(case and case["rcode"] == rcode and (ad is None or case["ad"] is ad))

    def has_a_with_signatures(case_id: str, kind: str, algorithms: set[int]) -> bool:
        observation = grouped.get(case_id, {}).get(kind)
        response = _final_response(observation)
        if response is None or response["rcode"] != "NOERROR":
            return False
        if "RA" not in response["flags"] or "AA" in response["flags"]:
            return False
        name = CASES[case_id]
        if not _records(response, "A", name=name):
            return False
        signatures = {
            record["algorithm"]
            for record in _records(response, "RRSIG", name=name)
            if record["covers"] == "A" and _same_dns_name(record["signer"], name)
        }
        return algorithms <= signatures

    baseline = (
        not warnings
        and is_status("invalid_alg13", "SERVFAIL")
        and has_a_with_signatures("invalid_alg13", "answer_evidence", {13})
    )
    pq_supported = (
        baseline
        and is_status("valid_pq", "NOERROR", True)
        and has_a_with_signatures("valid_pq", "validator", {18})
        and is_status("invalid_pq", "SERVFAIL")
        and has_a_with_signatures("invalid_pq", "answer_evidence", {18})
    )
    if pq_supported:
        pq_finding = "ML-DSA-44 validation behavior is consistent with published test-zone controls"
    elif warnings:
        pq_finding = "inconclusive: responses do not look like recursive-resolver replies"
    elif "invalid_alg13" not in cases:
        pq_finding = "inconclusive: classical DNSSEC validation control was not run"
    elif not baseline:
        pq_finding = "inconclusive: classical DNSSEC control response or CD=1 data was insufficient"
    else:
        pq_finding = "inconclusive: post-quantum control response or CD=1 data was insufficient"
    if not pq_supported:
        downgrade = "inconclusive: post-quantum controls were not established"
    elif not has_a_with_signatures("downgrade", "answer_evidence", {13, 18}):
        downgrade = "inconclusive: downgrade zone CD=1 data was unavailable or changed"
    elif is_status("downgrade", "SERVFAIL"):
        downgrade = ("observed SERVFAIL is compatible with a stricter local PQ-required policy; "
                     "the output alone does not establish that policy")
    elif is_status("downgrade", "NOERROR", True) and has_a_with_signatures(
        "downgrade", "validator", {13}
    ):
        downgrade = ("NOERROR AD is the expected any-valid-path control result when the "
                     "classical signature is valid; it does not reveal internal key choice")
    else:
        downgrade = "inconclusive: downgrade response was not authenticated or available"
    upgrade = (
        "NOERROR AD is the expected any-valid-path control result when the PQ signature is valid"
        if pq_supported
        and is_status("upgrade", "NOERROR", True)
        and has_a_with_signatures("upgrade", "validator", {18})
        else "inconclusive: upgrade response or A/RRSIG evidence was insufficient"
    )
    return {
        "captured_at": capture.get("captured_at"),
        "resolver": capture.get("resolver"),
        "cases": cases,
        "transport_events": transport,
        "warnings": warnings,
        "findings": {"pq_validation": pq_finding, "downgrade": downgrade, "upgrade": upgrade},
        "limits": [
            "Candidate algorithms are structural links, not cryptographic signature verification.",
            "AD and RCODE show resolver output; wire evidence does not reveal the internal path chosen.",
            "A resolver's cache, local policy and network interception may affect observed behavior.",
        ],
    }


def timeline(captures: list[dict]) -> list[dict]:
    """Show observed changes; do not attribute them to key rollover or attack."""
    reports = sorted((analyze_capture(c) for c in captures), key=lambda r: r["captured_at"])
    events = []
    previous = {}
    for report in reports:
        for case_id, case in report["cases"].items():
            current = (
                case["observed"],
                tuple(case["candidate_algorithms"]),
                case["rrset_fingerprint_sha256"],
            )
            old = previous.get((report["resolver"], case_id))
            if old is not None and old != current:
                events.append(
                    {
                        "at": report["captured_at"],
                        "resolver": report["resolver"],
                        "case_id": case_id,
                        "before": {
                            "observed": old[0],
                            "candidate_algorithms": list(old[1]),
                            "rrset_fingerprint_sha256": old[2],
                        },
                        "after": {
                            "observed": current[0],
                            "candidate_algorithms": list(current[1]),
                            "rrset_fingerprint_sha256": current[2],
                        },
                    }
                )
            previous[(report["resolver"], case_id)] = current
    return events
