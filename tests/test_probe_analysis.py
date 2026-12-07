import base64
import hashlib
import json
import socket
import struct
import threading

import dns.dnssec
import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from pqdnssec.analysis import analyze_capture, timeline
from pqdnssec.cli import main
from pqdnssec.probe import CASES, capture, probe_query, summarize_wire


def _fake_exchange(fallback=False, records=False):
    def exchange(wire, resolver, port, timeout, transport):
        query = dns.message.from_wire(wire)
        response = dns.message.make_response(query)
        response.flags |= dns.flags.RA
        qname = query.question[0].name.to_text()
        qtype = query.question[0].rdtype
        cd = bool(query.flags & dns.flags.CD)
        if qtype == dns.rdatatype.A and not cd:
            if qname in (CASES["invalid_pq"], CASES["invalid_alg13"]):
                response.set_rcode(dns.rcode.SERVFAIL)
            elif qname == CASES["downgrade"] and not fallback:
                response.set_rcode(dns.rcode.SERVFAIL)
            else:
                response.flags |= dns.flags.AD
        if records and qname == CASES["downgrade"] and cd:
            key_data = base64.b64encode(b"\x01" * 64).decode()
            key_rrset = dns.rrset.from_text(qname, 60, "IN", "DNSKEY", f"257 3 13 {key_data}")
            key = next(iter(key_rrset))
            tag = dns.dnssec.key_id(key)
            digest = hashlib.sha256(
                query.question[0].name.canonicalize().to_wire() + key.to_wire()
            ).hexdigest()
            signature = base64.b64encode(b"\x02" * 64).decode()
            if qtype == dns.rdatatype.DS:
                response.answer.append(
                    dns.rrset.from_text(qname, 60, "IN", "DS", f"{tag} 13 2 {digest}")
                )
            elif qtype == dns.rdatatype.DNSKEY:
                response.answer.append(key_rrset)
                response.answer.append(
                    dns.rrset.from_text(
                        qname, 60, "IN", "RRSIG",
                        f"DNSKEY 13 4 60 20300101000000 20260101000000 {tag} {qname} {signature}",
                    )
                )
            elif qtype == dns.rdatatype.A:
                response.answer.append(dns.rrset.from_text(qname, 60, "IN", "A", "192.0.2.1"))
                response.answer.append(
                    dns.rrset.from_text(
                        qname, 60, "IN", "RRSIG",
                        f"A 13 4 60 20300101000000 20260101000000 {tag} {qname} {signature}",
                    )
                )
        return response.to_wire()

    return exchange


def test_policy_findings_and_replay(monkeypatch):
    monkeypatch.setattr("pqdnssec.probe.exchange", _fake_exchange())
    evidence = capture("127.0.0.1")
    report = analyze_capture(evidence)
    assert "established" in report["findings"]["pq_validation"]
    assert "PQ-required" in report["findings"]["downgrade"]
    assert report["cases"]["valid_pq"]["observed"] == "NOERROR AD"

    monkeypatch.setattr("pqdnssec.probe.exchange", _fake_exchange(fallback=True))
    second = capture("127.0.0.1")
    second["captured_at"] = "2099-01-01T00:00:00+00:00"
    assert "classical fallback" in analyze_capture(second)["findings"]["downgrade"]
    changes = timeline([evidence, second])
    assert [event["case_id"] for event in changes] == ["downgrade"]


def test_structural_candidate_is_not_called_verified(monkeypatch):
    monkeypatch.setattr("pqdnssec.probe.exchange", _fake_exchange(records=True))
    evidence = capture("127.0.0.1", case_ids=["downgrade"])
    report = analyze_capture(evidence)
    assert report["cases"]["downgrade"]["candidate_algorithms"] == [13]
    assert "not cryptographic signature verification" in report["limits"][0]

    monkeypatch.setattr("pqdnssec.probe.exchange", _fake_exchange())
    without_records = capture("127.0.0.1", case_ids=["downgrade"])
    without_records["captured_at"] = "2099-01-01T00:00:00+00:00"
    change = timeline([evidence, without_records])[0]
    assert change["before"]["rrset_fingerprint_sha256"] is not None
    assert change["after"]["rrset_fingerprint_sha256"] is None


def test_changed_wire_rejected(monkeypatch):
    monkeypatch.setattr("pqdnssec.probe.exchange", _fake_exchange())
    evidence = capture("127.0.0.1", case_ids=["valid_pq"])
    evidence["observations"][0]["attempts"][0]["response_b64"] = base64.b64encode(b"changed").decode()
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        analyze_capture(evidence)


def test_cli_capture_and_offline_analysis(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("pqdnssec.probe.exchange", _fake_exchange())
    evidence_path = tmp_path / "run.json"
    assert main(["probe", "--resolver", "127.0.0.1", "--output", str(evidence_path)]) == 0
    assert len(json.loads(evidence_path.read_text())["observations"]) == 20
    capsys.readouterr()
    assert main(["analyze", str(evidence_path)]) == 0
    assert "PQ-required policy observed" in capsys.readouterr().out


def test_non_recursive_response_is_inconclusive(monkeypatch):
    def authoritative(wire, resolver, port, timeout, transport):
        response = dns.message.make_response(dns.message.from_wire(wire))
        response.flags |= dns.flags.AA
        return response.to_wire()

    monkeypatch.setattr("pqdnssec.probe.exchange", authoritative)
    report = analyze_capture(capture("127.0.0.1", case_ids=["valid_pq"]))
    assert report["warnings"]
    assert "inconclusive" in report["findings"]["pq_validation"]


def test_extended_dns_error_extracted():
    query = dns.message.make_query(CASES["invalid_pq"], "A", want_dnssec=True)
    response = dns.message.make_response(query)
    response.set_rcode(dns.rcode.SERVFAIL)
    response.use_edns(options=[dns.edns.EDEOption(6, "DNSSEC Bogus")])
    assert summarize_wire(response.to_wire())["ede"] == [{"code": 6, "text": "DNSSEC Bogus"}]


def test_real_udp_truncation_then_tcp_retry():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    port = udp.getsockname()[1]
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("127.0.0.1", port))
    tcp.listen(1)
    udp.settimeout(3)
    tcp.settimeout(3)
    errors = []

    def udp_server():
        try:
            wire, address = udp.recvfrom(65535)
            response = dns.message.make_response(dns.message.from_wire(wire))
            response.flags |= dns.flags.TC
            udp.sendto(response.to_wire(), address)
        except Exception as error:  # propagated through the assertion below
            errors.append(error)
        finally:
            udp.close()

    def tcp_server():
        try:
            connection, _ = tcp.accept()
            with connection:
                size = struct.unpack("!H", connection.recv(2))[0]
                wire = bytearray()
                while len(wire) < size:
                    wire.extend(connection.recv(size - len(wire)))
                response = dns.message.make_response(dns.message.from_wire(bytes(wire)))
                response.flags |= dns.flags.AD
                payload = response.to_wire()
                connection.sendall(struct.pack("!H", len(payload)) + payload)
        except Exception as error:
            errors.append(error)
        finally:
            tcp.close()

    workers = [threading.Thread(target=udp_server, daemon=True), threading.Thread(target=tcp_server, daemon=True)]
    for worker in workers:
        worker.start()
    result = probe_query("127.0.0.1", port, 2, CASES["valid_pq"], "A", False)
    for worker in workers:
        worker.join(timeout=3)
    assert not errors
    assert not any(worker.is_alive() for worker in workers)
    assert [attempt["transport"] for attempt in result["attempts"]] == ["udp", "tcp"]
    assert result["attempts"][0]["response"]["tc"] is True
    assert result["attempts"][1]["response"]["ad"] is True
