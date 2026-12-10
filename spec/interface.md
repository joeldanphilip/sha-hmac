# SHA/HMAC standalone interface contract

## Mode selection

`Sha2Mode` is captured when an operation is admitted:

```text
Sha1Mode, Sha224Mode, Sha256Mode, Sha384Mode,
Sha512Mode, Sha512_224Mode, Sha512_256Mode
```

The selected mode cannot change while the operation is busy.

## Buffered digest and HMAC

`IfcSha2Digest`:

| Method | Contract |
|---|---|
| `configure(mode, message, messageBytes)` | Load a packed message and byte length |
| `start` | Validate the 256-byte bound and begin hashing |
| `busy` / `done` / `error` | Operation lifecycle |
| `digest` | Canonical top-aligned 512-bit digest bus |
| `cycles` | Completed controller cycle count |

`IfcSha2Hmac` has the same lifecycle and adds packed key/key length fields to
`configure`. It applies HMAC long-key hashing, block-size normalization, and
the inner/outer passes internally.

The buffered interfaces accept zero-length messages and partial final words.
Their packed byte convention is byte zero in bits `[2047:2040]` for messages
and keys.

## Streaming digest

`IfcSha2Streaming` uses a fixed-length admission followed by backpressured
words:

| Method/signal | Meaning |
|---|---|
| `start(mode, messageBytes)` | Capture mode and complete byte length |
| `inputReady` | A word can be accepted |
| `put(data, mask)` | Submit one word; first byte is `data[31:24]` |
| `finish` | Assert only after exactly `messageBytes` are accepted |
| `acceptedBytes` | Count of consumed message bytes |
| `done` / `error` | Terminal status |
| `digest` | Canonical top-aligned digest |
| `clear` | From `done`/`error`: scrub digest and counters, return to idle |

`start` is accepted when idle and also directly from `done` or `error`, so one
instance can be reused without `clear`. `clear` is for callers that must scrub
the previous digest before the next operation (e.g. the DASH hub).

Legal masks are `4'hf` (4 bytes), `4'he` (3), `4'hc` (2), and `4'h8` (1).
The partial mask is only legal for the final word. A length whose conversion
from bytes to the 64-bit bit-length input would overflow is rejected at
`start`.

## HMAC KDF interface

`IfcSha2Kdf` provides three admission methods:

- `startHkdf(mode, salt, saltBytes, ikm, ikmBytes, info, infoBytes, outputBytes)`
- `startPbkdf2(mode, password, passwordBytes, salt, saltBytes, iterations, outputBytes)`
- `startTls12Prf(mode, secret, secretBytes, label, labelBytes, seed, seedBytes, outputBytes)`

The sequencer reports `busy`, `blockReady`, `done`, and `error`. When
`blockReady` is asserted, `block` contains the next digest-sized output prefix
and `blockBytes` gives its meaningful length. `next` acknowledges that block.

Current controller limits are 256-byte HMAC input components, nonzero PBKDF2
iterations up to 1,000,000, and a maximum output interface bound of 16,320
bytes. HKDF output is additionally limited to 255 digest blocks.

## Reset and failure rules

An error result is not a digest result. Callers must stop feeding data, observe
`error`, and reset or retire the failed operation before reuse. A successful
result is consumed only after `done` or `blockReady` is asserted.

The interface intentionally has no vault handle type, protected key channel,
or DASH ownership signal. Those controls belong to a future integration
wrapper.
