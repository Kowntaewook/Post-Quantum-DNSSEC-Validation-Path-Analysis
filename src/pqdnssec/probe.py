"""Collect DNS wire evidence while keeping validator and evidence queries separate."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import socket
import struct
import time
from datetime import datetime, timezone

import dns.edns
import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype


CASES = {
    "valid_pq": "valid.mldsa44.dnstest.dev.",
    "invalid_pq": "invalid.mldsa44.dnstest.dev.",
    "downgrade": "downgrade.mldsa44.dnstest.dev.",
    "upgrade": "upgrade.mldsa44.dnstest.dev.",
    "invalid_alg13": "invalid.alg13.dnstest.dev.",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def summarize_wire(wire: bytes) -> dict:
    """Extract observable DNS fields; no signature validation is performed."""
    message = dns.message.from_wire(wire)
    rrsets = []
    for section_name in ("answer", "authority", "additional"):
        for rrset in getattr(message, section_name):
            records = []
            for rdata in rrset:
                record = {"text": rdata.to_text()}
                if rrset.rdtype == dns.rdatatype.DS:
                    record.update(
                        algorithm=rdata.algorithm,
                        key_tag=rdata.key_tag,
                        digest_type=rdata.digest_type,
                        digest_hex=rdata.digest.hex(),
                    )
                elif rrset.rdtype == dns.rdatatype.DNSKEY:
                    record.update(
                        algorithm=rdata.algorithm,
                        key_tag=dns.dnssec.key_id(rdata),
                        flags=rdata.flags,
                        protocol=rdata.protocol,
                        dnskey_wire_b64=base64.b64encode(rdata.to_wire()).decode("ascii"),
                    )
                elif rrset.rdtype == dns.rdatatype.RRSIG:
                    record.update(
                        algorithm=rdata.algorithm,
                        key_tag=rdata.key_tag,
                        covers=dns.rdatatype.to_text(rdata.type_covered),
                        signer=rdata.signer.to_text(),
                        inception=rdata.inception,
                        expiration=rdata.expiration,
                    )
                records.append(record)
            rrsets.append(
                {
                    "section": section_name,
                    "name": rrset.name.to_text(),
                    "type": dns.rdatatype.to_text(rrset.rdtype),
                    "ttl": rrset.ttl,
                    "records": records,
                }
            )
    ede = []
    for option in message.options:
        if isinstance(option, dns.edns.EDEOption):
            ede.append({"code": int(option.code), "text": option.text})
    return {
        "id": message.id,
        "rcode": dns.rcode.to_text(message.rcode()),
        "flags": dns.flags.to_text(message.flags).split(),
        "ad": bool(message.flags & dns.flags.AD),
        "tc": bool(message.flags & dns.flags.TC),
        "cd": bool(message.flags & dns.flags.CD),
        "edns_payload": message.payload if message.edns >= 0 else None,
        "ede": ede,
        "rrsets": rrsets,
    }


def _receive_exact(connection: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise ConnectionError("TCP connection closed before the DNS message completed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def exchange(wire: bytes, resolver: str, port: int, timeout: float, transport: str) -> bytes:
    address = ipaddress.ip_address(resolver)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    destination = (resolver, port)
    if transport == "udp":
        with socket.socket(family, socket.SOCK_DGRAM) as connection:
            connection.settimeout(timeout)
            connection.connect(destination)
            connection.send(wire)
            return connection.recv(65535)
    if transport == "tcp":
        with socket.create_connection(destination, timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(struct.pack("!H", len(wire)) + wire)
            length = struct.unpack("!H", _receive_exact(connection, 2))[0]
            return _receive_exact(connection, length)
    raise ValueError(f"unsupported transport: {transport}")


def _attempt(wire: bytes, resolver: str, port: int, timeout: float, transport: str) -> dict:
    started_at = utc_now()
    start = time.monotonic()
    result = {"transport": transport, "started_at": started_at}
    try:
        response_wire = exchange(wire, resolver, port, timeout, transport)
        result.update(
            response_b64=base64.b64encode(response_wire).decode("ascii"),
            response_sha256=hashlib.sha256(response_wire).hexdigest(),
            response_bytes=len(response_wire),
        )
        response = summarize_wire(response_wire)
        result["response"] = response
        request = dns.message.from_wire(wire)
        reply = dns.message.from_wire(response_wire)
        if response["id"] != request.id:
            raise ValueError("response ID does not match the query")
        if not (reply.flags & dns.flags.QR) or reply.question != request.question:
            raise ValueError("response QR flag or question does not match the query")
    except (OSError, ValueError, dns.exception.DNSException) as error:
        result["error"] = f"{type(error).__name__}: {error}"
    result["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
    return result


def probe_query(resolver: str, port: int, timeout: float, qname: str, qtype: str, cd: bool) -> dict:
    flags = dns.flags.RD | (dns.flags.CD if cd else 0)
    query = dns.message.make_query(
        qname, qtype, use_edns=0, want_dnssec=True, payload=1232, flags=flags
    )
    wire = query.to_wire()
    observation = {
        "qname": qname,
        "qtype": qtype,
        "cd": cd,
        "query_b64": base64.b64encode(wire).decode("ascii"),
        "query_sha256": hashlib.sha256(wire).hexdigest(),
        "attempts": [],
    }
    udp = _attempt(wire, resolver, port, timeout, "udp")
    observation["attempts"].append(udp)
    # A TC response requires a TCP retry. A UDP failure also gets a TCP attempt,
    # but its cause remains recorded as an error rather than inferred truncation.
    if udp.get("error") or udp["response"]["tc"]:
        observation["attempts"].append(_attempt(wire, resolver, port, timeout, "tcp"))
    return observation


def capture(resolver: str, port: int = 53, timeout: float = 3.0, case_ids=None) -> dict:
    ipaddress.ip_address(resolver)
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    selected = list(CASES) if case_ids is None else list(dict.fromkeys(case_ids))
    captured_at = utc_now()
    observations = []
    for case_id in selected:
        if case_id not in CASES:
            raise ValueError(f"unknown case: {case_id}")
        qname = CASES[case_id]
        for kind, qtype, cd in (
            ("validator", "A", False),
            ("answer_evidence", "A", True),
            ("ds_evidence", "DS", True),
            ("dnskey_evidence", "DNSKEY", True),
        ):
            observation = probe_query(resolver, port, timeout, qname, qtype, cd)
            observation.update(case_id=case_id, kind=kind)
            observations.append(observation)
    return {
        "schema_version": 2,
        "captured_at": captured_at,
        "resolver": resolver,
        "port": port,
        "test_suite": "dnstest.dev/post-quantum",
        "observations": observations,
    }
