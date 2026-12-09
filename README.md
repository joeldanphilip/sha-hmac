# Standalone SHA/HMAC package

This directory is the standalone SHA/HMAC hardware package. It contains the
32-bit-input multimode SHA datapath, digest and HMAC adapters, a byte-streaming
front end, and hardware KDF sequencers. It is not wired into the SoC or DASH
hierarchy yet.

## Architecture at a glance

```mermaid
flowchart LR
    IN["Byte/word input"]
    STREAM["Streaming adapter<br/>fixed length at admission"]
    DIGEST["Digest adapter<br/>bounded message buffer"]
    HMAC["HMAC adapter<br/>key normalization + two passes"]
    KDF["HKDF • PBKDF2<br/>TLS 1.2 PRF"]
    CORE["prim_sha2_32<br/>one 32-bit input datapath"]
    PAD["Mode-aware padding<br/>64/128-byte blocks"]
    OUT["Canonical digest/output blocks"]

    IN --> STREAM
    IN --> DIGEST
    IN --> HMAC
    HMAC --> KDF
    STREAM --> CORE
    DIGEST --> CORE
    HMAC --> CORE
    CORE --> PAD
    PAD --> CORE
    CORE --> OUT

    style CORE fill:#225ea8,color:#fff,stroke:#163d6b
    style PAD fill:#4a90c2,color:#fff,stroke:#225ea8
    style OUT fill:#eef5ff,stroke:#225ea8
```

The compression engine is the existing `prim_sha2_32` multimode RTL. SHA-384
and SHA-512 use its multi-cycle 64-bit-word path as two 32-bit halves; the
standalone package does not instantiate a second 64-bit compression core.

## Supported algorithms

| Family | Modes | Digest bytes | Block bytes |
|---|---|---:|---:|
| SHA-1 | SHA-1 | 20 | 64 |
| SHA-2/32 | SHA-224, SHA-256 | 28, 32 | 64 |
| SHA-2/64 | SHA-384, SHA-512 | 48, 64 | 128 |
| SHA-2 truncated | SHA-512/224, SHA-512/256 | 28, 32 | 128 |

HMAC is available for all seven modes. Keys longer than the selected block
size are hashed first; shorter keys are zero-padded to the block size. HMAC
then performs the inner and outer passes through the same SHA engine.

## Interfaces and boundaries

- `IfcSha2Digest` accepts a packed 2048-bit message and a byte length. The
  legacy buffered adapter bounds a message at 256 bytes and supports zero and
  partial-word messages.
- `IfcSha2Hmac` accepts packed 2048-bit key/message values. Keys and messages
  are each bounded at 256 bytes, including long-key normalization.
- `IfcSha2Streaming` fixes the complete byte length at `start`, accepts 32-bit
  words with masks `F`, `E`, `C`, or `8`, and streams without the legacy
  256-byte message buffer. The length is checked before operation state is
  admitted.
- `IfcSha2Kdf` sequences HKDF, PBKDF2-HMAC, and the TLS 1.2 PRF. It emits one
  digest-sized output block at a time through `block`/`next`.

The detailed lifecycle and framing architecture is in
[`spec/architecture.md`](spec/architecture.md). Executed evidence is in
[`spec/verification.md`](spec/verification.md), and method-level contracts are
in [`spec/interface.md`](spec/interface.md).

## Input and output conventions

The first byte of a 32-bit input word is `data[31:24]`. A mask of `4'hf`
represents four bytes; `4'he`, `4'hc`, and `4'h8` represent three, two, and
one final bytes. Digests are returned in canonical big-endian byte order,
top-aligned in the 512-bit result bus.

The algorithm and message length are captured at operation admission. Invalid
masks, incomplete messages, output/iteration bounds, or a length conversion
that would overflow the 64-bit bit-length port fail closed.

## Layout

```text
Sha2Bsv.bsv          SHA modes, digest sizes, and BVI interface
Sha2Adapters.bsv     Buffered digest and HMAC controllers
Sha2Streaming.bsv    Length-admitted streaming controller
Sha2Kdf.bsv          HKDF, PBKDF2, and TLS 1.2 PRF sequencer
rtl/                 prim_sha2_32 and padding/compression dependencies
tests/               Python, BSV, Verilator, and KDF regressions
spec/                SHA architecture and verification documentation
```

## Build and verification

```sh
bash sha/tests/sha2-hmac/run.sh
python3 sha/tests/streaming/run.py
python3 sha/tests/kdf/run_python.py
python3 sha/tests/kdf/run_hdl.py
```

The package is standalone source and is not a claim that vault key handles,
protected paths, ECFeed, MExtend, or DASH ownership have been integrated.

Source provenance: `warden/sha/sha2` and
`warden/vendor-sources/trusted_soc-13/hw/otbn/prim/rtl`.
