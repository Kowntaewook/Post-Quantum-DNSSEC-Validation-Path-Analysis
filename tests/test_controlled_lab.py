"""Locally signed controls for algorithm migration, rollover, and RRSIG time."""

import dns.dnssec
import dns.name
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from pqdnssec.chain import _check_sigs


ZONE = dns.name.from_text("controlled.example.")
AT = 1796600000


def _pair(algorithm):
    private = (mldsa.MLDSA44PrivateKey.generate() if algorithm == 18
               else ec.generate_private_key(ec.SECP256R1()))
    return private, dns.dnssec.make_dnskey(private.public_key(), algorithm)


def _sign(answer, private, key, inception=AT - 60, expiration=AT + 60):
    return dns.dnssec.sign(answer, private, ZONE, key, inception=inception,
                           expiration=expiration, verify=True)


def _states(answer, signatures, keys, at=AT):
    keyset = dns.rrset.from_rdata_list(ZONE, 60, keys)
    return {item["algorithm"]: item["state"] for item in
            _check_sigs(answer, signatures, ZONE, keyset, at)}


def test_algorithm_migration_and_tamper_controls():
    classic_private, classic_key = _pair(13)
    pq_private, pq_key = _pair(18)
    answer = dns.rrset.from_text(ZONE, 60, "IN", "A", "192.0.2.17")
    classic_sig = _sign(answer, classic_private, classic_key)
    pq_sig = _sign(answer, pq_private, pq_key)
    keys = [classic_key, pq_key]
    assert _states(answer, [classic_sig, pq_sig], keys) == {13: "valid", 18: "valid"}

    # A DNSKEY algorithm's presence does not prove its answer signature works.
    pq_changed = dns.rrset.from_text(ZONE, 60, "IN", "A", "192.0.2.18")
    assert _states(pq_changed, [pq_sig], keys) == {18: "invalid"}
    assert _states(answer, [classic_sig], keys) == {13: "valid"}
    assert _states(answer, [pq_sig], keys) == {18: "valid"}


def test_capture_time_and_pq_key_rollover_controls():
    old_private, old_key = _pair(18)
    new_private, new_key = _pair(18)
    answer = dns.rrset.from_text(ZONE, 60, "IN", "A", "192.0.2.31")
    old_sig = _sign(answer, old_private, old_key)
    new_sig = _sign(answer, new_private, new_key)
    assert _states(answer, [old_sig], [old_key], AT) == {18: "valid"}
    assert _states(answer, [old_sig], [new_key], AT) == {18: "invalid"}
    assert _states(answer, [new_sig], [new_key], AT) == {18: "valid"}
    assert _states(answer, [old_sig], [old_key], AT - 61) == {18: "invalid"}
    assert _states(answer, [old_sig], [old_key], AT + 61) == {18: "invalid"}
