"""Independent, capture-time DNSSEC verification from a pinned root anchor."""

from __future__ import annotations

import base64
import hashlib
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path

import dns.dnssec
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .probe import CASES, probe_query, utc_now


ANCHOR_SHA256 = "3ccaab38830025ee0a0f6c1f25769427544f81ea2865aa860468f3ef5278b908"
ANCHOR = Path(__file__).resolve().parents[2] / "trust-anchors" / "root-anchors.xml"


def collect_chain(resolver: str, port: int = 53, timeout: float = 3.0) -> dict:
    names = {".", "dev.", "dnstest.dev."}
    for qname in CASES.values():
        name = dns.name.from_text(qname)
        while name != dns.name.root:
            names.add(name.to_text())
            name = name.parent()
    ordered = sorted(names, key=lambda name: (len(dns.name.from_text(name).labels), name))
    observations = []
    for name in ordered:
        for qtype in (("DNSKEY",) if name == "." else ("DS", "DNSKEY")):
            observations.append(probe_query(resolver, port, timeout, name, qtype, True))
    return {"schema_version": 1, "kind": "chain-capture", "captured_at": utc_now(),
            "resolver": resolver, "port": port, "observations": observations}


def _responses(*captures: dict) -> dict:
    result = {}
    for capture in captures:
        for observation in capture["observations"]:
            for attempt in reversed(observation["attempts"]):
                if "response_b64" not in attempt or attempt.get("error") or attempt["response"]["tc"]:
                    continue
                message = dns.message.from_wire(base64.b64decode(attempt["response_b64"]))
                if message.rcode() != 0:
                    continue
                key = (dns.name.from_text(observation["qname"]).canonicalize(),
                       dns.rdatatype.from_text(observation["qtype"]))
                result[key] = (message, attempt)
                break
    return result


def _rrset(responses: dict, name: dns.name.Name, rdtype: int):
    item = responses.get((name, rdtype))
    if item is None:
        raise ValueError(f"missing response: {name} {dns.rdatatype.to_text(rdtype)}")
    message, attempt = item
    rrset = next((rr for rr in message.answer if rr.name == name and rr.rdtype == rdtype), None)
    sigs = next((rr for rr in message.answer if rr.name == name and rr.rdtype == dns.rdatatype.RRSIG), None)
    if rrset is None or sigs is None:
        raise ValueError(f"missing signed RRset: {name} {dns.rdatatype.to_text(rdtype)}")
    at = datetime.fromisoformat(attempt["started_at"])
    at += timedelta(milliseconds=attempt["elapsed_ms"])
    return rrset, [sig for sig in sigs if sig.type_covered == rdtype], int(at.timestamp())


def _check_sigs(rrset, sigs, signer_name, signer_keys, at):
    checks = []
    for sig in sigs:
        state = "valid"
        error = None
        try:
            dns.dnssec.validate_rrsig(rrset, sig, {signer_name: signer_keys}, now=at)
        except dns.dnssec.UnsupportedAlgorithm as exc:
            state = "unsupported"
            error = f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            state = "invalid"
            error = f"{type(exc).__name__}: {exc}"
        checks.append({"algorithm": sig.algorithm, "key_tag": sig.key_tag,
                       "state": state, "error": error})
    return checks


def _anchor_keys(path: Path, at: int):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != ANCHOR_SHA256:
        raise ValueError("root trust-anchor snapshot digest mismatch")
    root = ET.fromstring(data)
    keys = []
    for item in root.findall("KeyDigest"):
        public = item.findtext("PublicKey")
        if not public:
            continue
        start = datetime.fromisoformat(item.attrib["validFrom"]).timestamp()
        end_text = item.attrib.get("validUntil")
        end = datetime.fromisoformat(end_text).timestamp() if end_text else float("inf")
        if not start <= at < end:
            continue
        flags = int(item.findtext("Flags"))
        algorithm = int(item.findtext("Algorithm"))
        key = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY,
                                  f"{flags} 3 {algorithm} {public}")
        if dns.dnssec.key_id(key) != int(item.findtext("KeyTag")):
            raise ValueError("root trust-anchor key-tag mismatch")
        ds = dns.dnssec.make_ds(dns.name.root, key, int(item.findtext("DigestType")), validating=True)
        if ds.digest.hex().upper() != item.findtext("Digest"):
            raise ValueError("root trust-anchor DS digest mismatch")
        keys.append(key)
    if not keys:
        raise ValueError("no valid pinned root trust anchor at capture time")
    return keys, digest


def verify_chain(capture: dict, chain_capture: dict, anchor: Path = ANCHOR) -> dict:
    if capture["resolver"] != chain_capture["resolver"] or capture["port"] != chain_capture["port"]:
        raise ValueError("capture resolver and chain resolver differ")
    responses = _responses(chain_capture, capture)
    root_rrset, root_sigs, root_at = _rrset(responses, dns.name.root, dns.rdatatype.DNSKEY)
    anchor_keys, anchor_digest = _anchor_keys(anchor, root_at)
    present = [key for key in anchor_keys if key in root_rrset]
    root_checks = _check_sigs(root_rrset, root_sigs, dns.name.root,
                               dns.rrset.from_rdata_list(dns.name.root, root_rrset.ttl, present), root_at)
    if not present or not any(check["state"] == "valid" for check in root_checks):
        raise ValueError("root DNSKEY RRset did not validate against pinned anchor")
    trusted = {dns.name.root: root_rrset}
    links = [{"zone": ".", "dnskey_signatures": root_checks, "state": "valid"}]
    zones = set()
    for qname in CASES.values():
        name = dns.name.from_text(qname)
        while name != dns.name.root:
            zones.add(name.canonicalize())
            name = name.parent()
    for name in sorted(zones, key=lambda value: (len(value.labels), value.to_text())):
        parent = name.parent()
        if parent not in trusted:
            links.append({"zone": name.to_text(), "state": "unverified_parent"})
            continue
        try:
            ds_rrset, ds_sigs, ds_at = _rrset(responses, name, dns.rdatatype.DS)
            ds_checks = _check_sigs(ds_rrset, ds_sigs, parent, trusted[parent], ds_at)
            if not any(item["state"] == "valid" for item in ds_checks):
                raise ValueError("parent-signed DS RRset failed validation")
            key_rrset, key_sigs, key_at = _rrset(responses, name, dns.rdatatype.DNSKEY)
            matched = []
            for key in key_rrset:
                for ds in ds_rrset:
                    if key.algorithm != ds.algorithm or dns.dnssec.key_id(key) != ds.key_tag:
                        continue
                    try:
                        if dns.dnssec.make_ds(name, key, ds.digest_type, validating=True) == ds:
                            matched.append(key)
                    except Exception:
                        pass
            if not matched:
                raise ValueError("no DNSKEY matches a validated parent DS")
            key_checks = _check_sigs(key_rrset, key_sigs, name,
                                      dns.rrset.from_rdata_list(name, key_rrset.ttl, matched), key_at)
            if not any(item["state"] == "valid" for item in key_checks):
                raise ValueError("DNSKEY RRset failed validation with DS-matched key")
            trusted[name] = key_rrset
            links.append({"zone": name.to_text(), "state": "valid", "ds_signatures": ds_checks,
                          "dnskey_signatures": key_checks,
                          "ds_matched_key_tags": sorted({dns.dnssec.key_id(key) for key in matched})})
        except ValueError as exc:
            links.append({"zone": name.to_text(), "state": "invalid_or_missing", "error": str(exc)})
    cases = {}
    for case_id, qname in CASES.items():
        name = dns.name.from_text(qname).canonicalize()
        if name not in trusted:
            cases[case_id] = {"state": "unverified_chain", "answer_signatures": []}
            continue
        try:
            answer, sigs, at = _rrset(responses, name, dns.rdatatype.A)
            checks = _check_sigs(answer, sigs, name, trusted[name], at)
            cases[case_id] = {"state": "valid" if any(x["state"] == "valid" for x in checks) else "invalid",
                              "answer_signatures": checks}
        except ValueError as exc:
            cases[case_id] = {"state": "missing", "error": str(exc), "answer_signatures": []}
    return {"kind": "independent-dnssec-chain-verification", "schema_version": 1,
            "resolver": capture["resolver"], "root_anchor_sha256": anchor_digest,
            "links": links, "cases": cases,
            "limits": ["Verification uses captured recursive responses and a pinned root anchor at response time.",
                       "A valid path through classical root and ancestor zones is not end-to-end post-quantum security.",
                       "A recursive resolver's internal validation path and cache remain unobservable from these captures."]}
