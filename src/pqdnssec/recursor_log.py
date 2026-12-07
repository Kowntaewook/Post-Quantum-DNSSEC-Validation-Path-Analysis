"""Preserve and normalize PowerDNS Recursor structured log lines."""

from __future__ import annotations

import hashlib
import ipaddress
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dns.name
import dns.exception
import dns.rcode


def _remote(value: str | None) -> tuple[str | None, int | None]:
    if not value or ":" not in value:
        return None, None
    host, port = value.rsplit(":", 1)
    try:
        return str(ipaddress.ip_address(host.strip("[]"))), int(port)
    except ValueError:
        return None, None


def _rcode(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return dns.rcode.to_text(int(value))
    except ValueError:
        return value.upper()


def import_recursor_log(
    path: str,
    resolver_id: str,
    resolver_address: str,
    resolver_version: str,
    clock_source: str,
    clock_offset_ms: float = 0,
    clock_uncertainty_ms: float | None = None,
) -> dict:
    source = Path(path)
    if not source.is_file():
        raise ValueError(f"log file not found: {source}")
    if not resolver_id or not resolver_version or not clock_source:
        raise ValueError("resolver ID, version and clock source are required")
    resolver_address = str(ipaddress.ip_address(resolver_address))
    if clock_uncertainty_ms is not None and clock_uncertainty_ms < 0:
        raise ValueError("clock uncertainty must be nonnegative")
    content = source.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    events = []
    unparsed = []
    for line_number, raw_line in enumerate(content.decode("utf-8", errors="replace").splitlines(), 1):
        try:
            fields = dict(
                token.split("=", 1)
                for token in shlex.split(raw_line)
                if "=" in token
            )
            timestamp = datetime.fromtimestamp(float(fields["ts"]), timezone.utc)
        except (ValueError, KeyError):
            unparsed.append({"line_number": line_number, "raw_line": raw_line})
            continue
        observed = timestamp + timedelta(milliseconds=clock_offset_ms)
        client_ip, client_port = _remote(fields.get("remote"))
        qname = fields.get("qname")
        if qname:
            try:
                qname = dns.name.from_text(qname).canonicalize().to_text()
            except dns.exception.DNSException:
                qname = None
        event = {
            "event_id": f"recursor-log:{digest[:16]}:{line_number}",
            "line_number": line_number,
            "raw_line": raw_line,
            "timestamp_original": fields["ts"],
            "observed_at_utc": observed.isoformat(),
            "message": fields.get("msg"),
            "thread_id": fields.get("tid"),
            "message_id": fields.get("mtid"),
            "qname": qname,
            "qtype": fields.get("qtype"),
            "transport": fields.get("proto"),
            "client_ip": client_ip,
            "client_port": client_port,
            "rcode": _rcode(fields.get("rcode")),
            "validation_state_reported": fields.get("validationState"),
            "fields": fields,
        }
        events.append(event)
    events.sort(key=lambda event: (event["observed_at_utc"], event["line_number"]))
    return {
        "kind": "powerdns-recursor-log-events",
        "schema_version": 1,
        "source": {
            "file": str(source),
            "sha256": digest,
            "resolver_id": resolver_id,
            "resolver_address": resolver_address,
            "resolver_version": resolver_version,
            "clock_source": clock_source,
            "clock_offset_ms": clock_offset_ms,
            "clock_uncertainty_ms": clock_uncertainty_ms,
        },
        "events": events,
        "unparsed_lines": unparsed,
        "limits": [
            "validation_state_reported is the resolver's log claim, not independent DNSSEC verification.",
            "An absent trace line cannot prove that no validation occurred; packet-cache hits may bypass trace output.",
            "Fields such as into-packetcache describe cache insertion, not a confirmed cache hit.",
        ],
    }
