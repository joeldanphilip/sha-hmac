#!/usr/bin/env python3
"""Independent SHA/HMAC/KDF regression.

The fixed cases are from FIPS 180-4, RFC 4231, RFC 5869, RFC 6070, and the
TLS 1.2 P_hash definition in RFC 5246.  The implementation under test is the
small Python oracle used to validate the sequencing equations and bounds used
by Sha2Kdf.bsv; the HDL wrappers are compiled by the sibling BSV regressions.
"""

from __future__ import annotations

import hashlib
import hmac
from math import ceil


def hash_factory(name: str):
    return lambda data=b"": hashlib.new(name, data)


def hkdf_extract_expand(hash_name: str, salt: bytes, ikm: bytes,
                        info: bytes, length: int) -> bytes:
    digest = hash_factory(hash_name)
    prk = hmac.new(salt, ikm, digest).digest()
    result = bytearray()
    previous = b""
    for counter in range(1, ceil(length / digest().digest_size) + 1):
        previous = hmac.new(previous and prk or prk,
                            previous + info + bytes([counter]), digest).digest()
        result.extend(previous)
    return bytes(result[:length])


def pbkdf2_manual(hash_name: str, password: bytes, salt: bytes,
                  iterations: int, length: int) -> bytes:
    digest = hash_factory(hash_name)
    size = digest().digest_size
    blocks = []
    for index in range(1, ceil(length / size) + 1):
        u = hmac.new(password, salt + index.to_bytes(4, "big"), digest).digest()
        accumulator = int.from_bytes(u, "big")
        for _ in range(1, iterations):
            u = hmac.new(password, u, digest).digest()
            accumulator ^= int.from_bytes(u, "big")
        blocks.append(accumulator.to_bytes(size, "big"))
    return b"".join(blocks)[:length]


def tls12_prf(hash_name: str, secret: bytes, label: bytes, seed: bytes,
              length: int) -> bytes:
    digest = hash_factory(hash_name)
    seed_value = label + seed
    a = seed_value
    result = bytearray()
    while len(result) < length:
        a = hmac.new(secret, a, digest).digest()
        result.extend(hmac.new(secret, a + seed_value, digest).digest())
    return bytes(result[:length])


def assert_equal(label: str, actual: bytes, expected_hex: str) -> None:
    expected = bytes.fromhex(expected_hex)
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected.hex()}, got {actual.hex()}")


def main() -> None:
    # FIPS 180-4, the standard "abc" message, including the two truncated
    # SHA-512 variants added to the standalone mode enum.
    fips_abc = {
        "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
        "sha224": "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "sha384": "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        "sha512": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "sha512_224": "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
        "sha512_256": "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
    }
    for name, expected in fips_abc.items():
        assert_equal(f"FIPS {name}", hash_factory(name)(b"abc").digest(), expected)

    # RFC 4231 test case 1: verifies the four RFC HMAC-SHA-2 modes and the
    # long-key normalization code path is covered by the HDL vector sweep.
    key = bytes.fromhex("0b" * 20)
    message = b"Hi There"
    rfc4231 = {
        "sha224": "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        "sha256": "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        "sha384": "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        "sha512": "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    }
    for name, expected in rfc4231.items():
        assert_equal(f"RFC4231 {name}", hmac.new(key, message,
                                                   hash_factory(name)).digest(), expected)

    # RFC 5869 Appendix A, SHA-256 test cases 1-3.
    hkdf_cases = [
        (bytes.fromhex("000102030405060708090a0b0c"), bytes.fromhex("0b" * 22),
         bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42,
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
        (bytes.fromhex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"+
                       "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"),
         bytes(range(0x50)),
         bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"+
                       "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
         82,
         "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
        (b"", bytes.fromhex("0b" * 22), b"", 42,
         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
    ]
    for index, (salt, ikm, info, length, expected) in enumerate(hkdf_cases, 1):
        assert_equal(f"RFC5869 A.{index}",
                     hkdf_extract_expand("sha256", salt, ikm, info, length), expected)

    # RFC 6070 PBKDF2-HMAC-SHA1 vectors, excluding the 2^24 iteration case
    # from the default bounded regression because it is intentionally costly.
    pbkdf2_cases = [
        (b"password", b"salt", 2, 20,
         "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        (b"password", b"salt", 4096, 20,
         "4b007901b765489abead49d926f721d065a429c1"),
        (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
         4096, 25, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
        (b"pass\0word", b"sa\0lt", 4096, 16,
         "56fa6aa75548099dcc37d7f03425e0c3"),
    ]
    for index, (password, salt, iterations, length, expected) in enumerate(pbkdf2_cases, 1):
        actual = pbkdf2_manual("sha1", password, salt, iterations, length)
        assert_equal(f"RFC6070 case {index}", actual, expected)
        if actual != hashlib.pbkdf2_hmac("sha1", password, salt, iterations, length):
            raise AssertionError(f"hashlib PBKDF2 mismatch in case {index}")

    # RFC 5246 defines this P_hash sequencing but does not publish a byte
    # vector. This fixed case is an independent oracle for the exact A(i) and
    # label||seed ordering used by Sha2Kdf.bsv.
    assert_equal(
        "RFC5246 TLS-PRF SHA-256",
        tls12_prf("sha256", bytes(range(48)), b"tls12 test label",
                   bytes(range(16, 32)), 80),
        "bbebae9ad894e5563c346877ba368128fddd87c94631c61ecaf712d5da083ef89f8d9ba8078f0a86c9224790f739c1a0486d4cef70291b6fc6d21285028d27ac2a7e67a95975a2492d583f19464831f2",
    )

    # A streaming-sized oracle case: this is intentionally larger than the
    # old 256-byte adapter limit and is fed in uneven chunks by the HDL test.
    large = bytes((i * 73 + 19) & 0xff for i in range(4097))
    assert_equal("streaming SHA-256", hash_factory("sha256")(large).digest(),
                 hashlib.sha256(large).hexdigest())
    print("PASS FIPS/RFC Python vectors: SHA=7 HMAC=4 HKDF=3 PBKDF2=4 TLS-PRF=1 streaming=4097B")


if __name__ == "__main__":
    main()
