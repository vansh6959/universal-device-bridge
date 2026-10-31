# 2. Length-prefixed binary framing over TLS

Date: 2026-11-01
Status: accepted

## Context
We need one transport that carries both small JSON control messages and large
binary file chunks, resumably, with bounded memory.

## Decision
Frame = `u32 payload_len (BE) | u8 kind | payload`. `kind` 0x01 = control
(JSON envelope), 0x02 = data (chunk). Control ≤ 1 MiB, data ≤ 8 MiB. Chunks carry
`stream_id, seq, offset, final, sha256, data`.

## Consequences
Trivial to mirror in Kotlin and Rust; constant memory per frame; resume is just
an offset. Requires strict size validation (implemented) to avoid allocation
abuse.
