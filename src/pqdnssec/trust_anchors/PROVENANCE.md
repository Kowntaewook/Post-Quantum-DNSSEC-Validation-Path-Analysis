# Pinned IANA root trust anchor

`root-anchors.xml` and `root-anchors.p7s` were fetched from
`https://data.iana.org/root-anchors/` on 2026-12-07. The detached S/MIME
signature was verified with IANA's `get-trust-anchor` v0.3 tool (source commit
`0f5f7f27dc1c4e80f9d2baa7936c2d8ae71b0154`), which reported:
"Validation of the signature over the file succeeded."

The verifier pins the XML SHA-256
`3ccaab38830025ee0a0f6c1f25769427544f81ea2865aa860468f3ef5278b908`.
The detached signature SHA-256 is
`644e0e22842c6b7a57fda13d286941fd7449a179f0a3763578fa9a251d307dd1`.
The snapshot includes both the 2017 and 2024 KSKs. The verifier checks each
key's valid time, key tag, and DS digest before using it.
