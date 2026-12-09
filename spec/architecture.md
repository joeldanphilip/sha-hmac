# SHA/HMAC standalone architecture

## Scope

The package supplies digest, HMAC, and HMAC-based KDF engines as reusable BSV
components around one `prim_sha2_32` compression datapath. It does not contain
the vault, DRBG, ECFeed, MExtend, AXI, or DASH policy logic.

## Compression datapath

The BVI interface accepts a 32-bit word plus a four-bit byte mask. The core
selects the algorithm at `hash_start`, receives the total message bit length,
and drives mode-aware padding. SHA-1, SHA-224, and SHA-256 use 64-byte blocks;
SHA-384, SHA-512, SHA-512/224, and SHA-512/256 use 128-byte blocks.

For the 64-bit family, each 64-bit operation is carried over the 32-bit input
path and takes multiple cycles with the core's carry propagation. The
truncated SHA-512 modes use their own mode-specific initial values and digest
selection; they are not implemented as a post-hash truncation of SHA-512.

## Digest lifecycle

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> START: configure + start
    START --> FEED: mode admitted
    FEED --> FLUSH: final word or finish
    FLUSH --> CAPTURE: hash_done
    CAPTURE --> DONE: canonicalize digest
    IDLE --> ERROR: length overflow
    FEED --> ERROR: invalid mask / count
```

The buffered digest adapter copies a bounded message into its request state.
The streaming adapter instead stores one pending word and applies backpressure
until the core accepts it. In both cases the declared algorithm and complete
length are fixed when the operation starts.

## HMAC sequencing

`mkSha2Hmac` performs the following sequence on one engine:

1. If the key exceeds the algorithm block size, hash the key.
2. Normalize the resulting key to the block size with zero padding.
3. Hash `K xor ipad || message`.
4. Hash `K xor opad || inner_digest`.
5. Return the digest in canonical order.

The adapter uses zero-length and partial final-word handling in every phase.
The standalone buffered interface bounds the original key and message at 256
bytes; the stream interface is the path for messages larger than that legacy
buffer.

## KDF sequencing

`mkSha2Kdf` treats each protocol as a sequence of ordinary HMAC operations:

- HKDF performs Extract, then Expand blocks with the previous block, `info`,
  and a one-byte counter.
- PBKDF2 computes `U1` and XOR-accumulates the requested number of `Ui`
  values for each four-byte big-endian block index.
- TLS 1.2 PRF computes the P_hash `A(i)` chain and emits each output block.

The controller emits one block at a time. `next` acknowledges that block and
advances the sequence, so the entire derived output need not be buffered.

Current bounds are:

| Resource | Bound |
|---|---:|
| Buffered digest/HMAC key and message | 256 bytes each |
| KDF HMAC input components | 256 bytes each |
| KDF output | 16,320 bytes maximum interface bound |
| PBKDF2 iterations | 1,000,000 maximum; nonzero |
| HKDF output | 255 digest blocks maximum |
| Streaming message length | 64-bit byte length whose conversion to bits does not overflow |

The KDF validates widened intermediate lengths before accepting concatenations,
so label+seed, salt+counter, and digest+info calculations cannot wrap a
16-bit length field into an apparently valid request.

## Error and reset behavior

Invalid masks, incomplete input, overflowing lengths, zero PBKDF2 iterations,
and out-of-bound KDF requests enter an error state. The caller must retire or
reset the failed operation before reuse. A digest or HMAC result is only valid
when its `done` indication is asserted.

The standalone package does not claim non-exportability: its key ports carry
raw packed values. Vault handles, protected key paths, private ECFeed/MExtend
operation ownership, and a separate DRBG HMAC core remain integration work.
