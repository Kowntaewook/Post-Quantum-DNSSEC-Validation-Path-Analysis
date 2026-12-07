"""Serve a locally signed mixed ECDSA/ML-DSA DNSSEC test zone over UDP and TCP."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import socketserver
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, mldsa


ZONE = dns.name.from_text("mixed.pqdnssec.test.")
TTL = 60
ADDRESS = "192.0.2.17"
WRONG_ADDRESS = "192.0.2.18"
CASES = {
    "both_valid": ("valid", "valid"),
    "expired_classical_valid_pq": ("expired", "valid"),
    "valid_classical_bad_pq": ("valid", "bad",),
    "expired_classical_bad_pq": ("expired", "bad"),
    "bad_classical_expired_pq": ("bad", "expired"),
}


def encode_rrset(rrset: dns.rrset.RRset) -> dict:
    return {"name": rrset.name.to_text(), "ttl": rrset.ttl,
            "type": dns.rdatatype.to_text(rrset.rdtype),
            "records": [record.to_text() for record in rrset]}


def decode_rrset(data: dict) -> dns.rrset.RRset:
    return dns.rrset.from_text_list(data["name"], data["ttl"], "IN", data["type"], data["records"])


def _signature(answer, private, dnskey, condition: str, now: int):
    if condition == "expired":
        inception, expiration = now - 7200, now - 3600
        signed_answer = answer
    else:
        inception, expiration = now - 60, now + 3600
        signed_answer = (dns.rrset.from_text(answer.name, TTL, "IN", "A", WRONG_ADDRESS)
                         if condition == "bad" else answer)
    return dns.dnssec.sign(signed_answer, private, ZONE, dnskey,
                           inception=inception, expiration=expiration, verify=True)


def build_fixture(now: int | None = None) -> tuple[dict, dict]:
    """Return public fixture metadata and in-memory RRsets; private keys never leave here."""
    now = int(time.time()) if now is None else now
    classic_private = ec.generate_private_key(ec.SECP256R1())
    pq_private = mldsa.MLDSA44PrivateKey.generate()
    classic_key = dns.dnssec.make_dnskey(classic_private.public_key(), 13, flags=257)
    pq_key = dns.dnssec.make_dnskey(pq_private.public_key(), 18, flags=257)
    dnskeys = dns.rrset.from_rdata_list(ZONE, TTL, [classic_key, pq_key])
    key_signatures = dns.rrset.from_rdata_list(ZONE, TTL, [
        dns.dnssec.sign(dnskeys, private, ZONE, key, inception=now - 60,
                         expiration=now + 3600, verify=True)
        for private, key in ((classic_private, classic_key), (pq_private, pq_key))
    ])
    records = {(ZONE, dns.rdatatype.DNSKEY): (dnskeys, key_signatures)}
    nameserver = dns.name.from_text("ns." + ZONE.to_text())
    soa = dns.rrset.from_text(ZONE, TTL, "IN", "SOA",
                              f"{nameserver} hostmaster.{ZONE} 1 3600 600 86400 60")
    for rrset in (
        dns.rrset.from_text(ZONE, TTL, "IN", "NS", nameserver.to_text()),
        soa,
        dns.rrset.from_text(nameserver, TTL, "IN", "A", ADDRESS),
    ):
        signatures = dns.rrset.from_rdata_list(rrset.name, TTL, [
            dns.dnssec.sign(rrset, private, ZONE, key, inception=now - 60,
                             expiration=now + 3600, verify=True)
            for private, key in ((classic_private, classic_key), (pq_private, pq_key))
        ])
        records[(rrset.name, rrset.rdtype)] = (rrset, signatures)
    cases = {}
    for case_id, (classic_condition, pq_condition) in CASES.items():
        name = dns.name.from_text(case_id.replace("_", "-") + "." + ZONE.to_text())
        answer = dns.rrset.from_text(name, TTL, "IN", "A", ADDRESS)
        signatures = dns.rrset.from_rdata_list(name, TTL, [
            _signature(answer, classic_private, classic_key, classic_condition, now),
            _signature(answer, pq_private, pq_key, pq_condition, now),
        ])
        records[(name, dns.rdatatype.A)] = (answer, signatures)
        # If validation cannot find a valid A signature, Recursor checks for a
        # delegation cut at this owner. Prove that no DS exists here so the
        # original signature failure can be classified as Bogus.
        nsec = dns.rrset.from_text(name, TTL, "IN", "NSEC",
                                   f"zzzz.{ZONE} A RRSIG NSEC")
        nsec_signatures = dns.rrset.from_rdata_list(name, TTL, [
            dns.dnssec.sign(nsec, private, ZONE, key, inception=now - 60,
                            expiration=now + 3600, verify=True)
            for private, key in ((classic_private, classic_key), (pq_private, pq_key))
        ])
        soa_rrset, soa_signatures = records[(ZONE, dns.rdatatype.SOA)]
        records[(name, dns.rdatatype.DS)] = (None, (soa_rrset, soa_signatures,
                                                   nsec, nsec_signatures))
        cases[case_id] = {"qname": name.to_text(),
                          "expected_signatures": {"13": classic_condition, "18": pq_condition},
                          "answer": encode_rrset(answer), "rrsig": encode_rrset(signatures)}
    dsrecords = [dns.dnssec.make_ds(ZONE, key, "SHA256", validating=True).to_text()
                 for key in (classic_key, pq_key)]
    metadata = {
        "kind": "controlled-mixed-dnssec-zone", "schema_version": 1,
        "zone": ZONE.to_text(), "generated_at_utc": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "verification_at_epoch": now, "ttl": TTL, "dsrecords": dsrecords,
        "dnskey": encode_rrset(dnskeys), "dnskey_rrsig": encode_rrset(key_signatures),
        "cases": cases,
        "limits": ["Keys are generated for each run; only public DNS records and DS anchors are saved.",
                   "A test-zone trust anchor is local to the Recursor and is not a public DNS delegation."],
    }
    return metadata, records


class Authority:
    def __init__(self, records: dict, events_path: Path):
        self.records = records
        self.events_path = events_path
        self.lock = threading.Lock()

    def answer(self, request_wire: bytes, transport: str, peer: tuple) -> bytes:
        request = dns.message.from_wire(request_wire)
        response = dns.message.make_response(request)
        response.flags |= dns.flags.AA
        response.flags &= ~dns.flags.RA
        question = request.question[0] if len(request.question) == 1 else None
        match = (self.records.get((question.name, question.rdtype)) if question is not None else None)
        if match is None:
            response.set_rcode(dns.rcode.REFUSED)
        elif match[0] is None:
            response.authority.append(match[1][0])
            if request.ednsflags & dns.flags.DO:
                response.authority.extend(match[1][1:])
        else:
            response.answer.append(match[0])
            if request.ednsflags & dns.flags.DO:
                response.answer.append(match[1])
        limit = min(request.payload, 1232) if request.edns >= 0 else 512
        full_wire = response.to_wire(max_size=65535)
        if transport == "udp" and len(full_wire) > limit:
            response.answer.clear()
            response.authority.clear()
            response.additional.clear()
            response.flags |= dns.flags.TC
            full_wire = response.to_wire()
        event = {
            "observed_at_utc": datetime.now(timezone.utc).isoformat(),
            "transport": transport, "peer": [str(peer[0]), int(peer[1])],
            "qname": question.name.to_text() if question is not None else None,
            "qtype": dns.rdatatype.to_text(question.rdtype) if question is not None else None,
            "rd": bool(request.flags & dns.flags.RD),
            "do": bool(request.ednsflags & dns.flags.DO),
            "rcode": dns.rcode.to_text(response.rcode()),
            "tc": bool(response.flags & dns.flags.TC),
            "request_wire_b64": base64.b64encode(request_wire).decode("ascii"),
            "request_sha256": hashlib.sha256(request_wire).hexdigest(),
            "response_wire_b64": base64.b64encode(full_wire).decode("ascii"),
            "response_sha256": hashlib.sha256(full_wire).hexdigest(),
        }
        with self.lock, self.events_path.open("a") as output:
            output.write(json.dumps(event, sort_keys=True) + "\n")
        return full_wire


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            wire, connection = self.request
            connection.sendto(self.server.authority.answer(wire, "udp", self.client_address),
                              self.client_address)
        except Exception as error:
            self.server.authority.log_error(error)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while True:
                prefix = _read_exact(self.request, 2)
                if prefix is None:
                    return
                length = struct.unpack("!H", prefix)[0]
                wire = _read_exact(self.request, length)
                if wire is None:
                    return
                response = self.server.authority.answer(wire, "tcp", self.client_address)
                self.request.sendall(struct.pack("!H", len(response)) + response)
        except Exception as error:
            self.server.authority.log_error(error)


def _read_exact(connection, length: int) -> bytes | None:
    value = bytearray()
    while len(value) < length:
        part = connection.recv(length - len(value))
        if not part:
            return None
        value.extend(part)
    return bytes(value)


def serve(output_dir: Path, host: str = "127.0.0.1", port: int = 5301):
    output_dir.mkdir(parents=True, exist_ok=True)
    metadata, records = build_fixture()
    events_path = output_dir / "authority-events.jsonl"
    events_path.write_text("")
    (output_dir / "zone.json").write_text(json.dumps(metadata, indent=2) + "\n")
    authority = Authority(records, events_path)
    authority.log_error = lambda error: print(f"authority error: {error}", flush=True)
    with UDPServer((host, port), UDPHandler) as udp, TCPServer((host, port), TCPHandler) as tcp:
        udp.authority = tcp.authority = authority
        thread = threading.Thread(target=tcp.serve_forever, daemon=True)
        thread.start()
        print(f"controlled authority ready on {host}:{port}", flush=True)
        udp.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5301)
    args = parser.parse_args()
    serve(args.output_dir, args.host, args.port)
