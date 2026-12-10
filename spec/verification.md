# SHA/HMAC verification status

## Executed regressions

| Check | Command | Result |
|---|---|---|
| Complete digest/HMAC sweep | `bash sha/tests/sha2-hmac/run.sh` | PASS: 161 digest and 945 HMAC vectors |
| Streaming adapter | `python3 sha/tests/streaming/run.py` | PASS: 8 vectors, including zero, partial, and 4097-byte input; alternate vectors restart from `done` or `clear` first |
| KDF Python references | `python3 sha/tests/kdf/run_python.py` | PASS: SHA/HMAC, HKDF, PBKDF2, TLS-PRF reference vectors |
| KDF BSV/Verilator | `python3 sha/tests/kdf/run_hdl.py` | PASS: HKDF, PBKDF2, TLS-PRF |

The digest/HMAC runner generates expected values with Python `hashlib` and
`hmac`, then compiles the BSV adapters and upstream `prim_sha2_32` RTL with
Verilator. The streaming and KDF runners independently compare hardware
results against Python-generated vectors.

## Coverage matrix

| Requirement | Buffered adapter | Streaming/KDF path | Status |
|---|---:|---:|---|
| SHA-1 | Full vector sweep | 257-byte stream | PASS |
| SHA-224 | Full vector sweep | 255-byte and zero stream | PASS |
| SHA-256 | Full vector sweep | 4097-byte stream | PASS |
| SHA-384 | Full vector sweep | 257-byte stream | PASS |
| SHA-512 | Full vector sweep | 1025-byte stream | PASS |
| SHA-512/224 | Full vector sweep | 129-byte stream | PASS |
| SHA-512/256 | Full vector sweep | 513-byte stream | PASS |
| HMAC long-key normalization | Keys through 256 bytes | Included in HMAC sweep | PASS |
| Zero-length and partial final word | Digest/HMAC vectors | Zero and masked stream | PASS |
| HKDF | Python reference | BSV/Verilator | PASS |
| PBKDF2 | Python reference | BSV/Verilator | PASS |
| TLS 1.2 PRF | Python reference | BSV/Verilator | PASS |
| Length overflow rejection | Admission logic | Streaming boundary logic | Implemented; targeted negative-vector expansion remains useful |
| Vault handles/protected paths | Not applicable | Not implemented | Integration scope |

## Standards and reference sources

The digest modes follow FIPS 180-4. HMAC vectors are based on the FIPS/RFC
test conventions; HKDF follows RFC 5869, PBKDF2 vectors follow RFC 6070, and
the TLS PRF reference follows TLS 1.2 P_hash semantics from RFC 5246.

Passing simulation demonstrates the tested bounded interfaces and mode
framing. It does not by itself prove physical side-channel resistance or the
security of a future vault/DASH integration.
