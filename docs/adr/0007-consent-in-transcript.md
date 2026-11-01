# 7. Consent and identity are inside the pairing transcript

Date: 2026-11-01
Status: accepted

## Context
A pairing protocol that authenticates a secret but not the *people* is only half
the job. We need (a) each side's user to approve the specific device it is now
talking to, and (b) proof that the peer owns the long-lived Ed25519 identity it
advertised, on this exact connection.

## Decision
Order the exchange so consent is a *cryptographic input*, not a UI afterthought
(see PROTOCOL.md for the 12-message table): both `identity_offer`s and both
`pair_approve`s are frames 2–5, and the SPAKE2+ context is frozen over exactly
those frames plus the channel binding and both identity keys. Consequences:

- A man in the middle cannot complete pairing while one user's approval is
  missing, because dropping or reordering an approval changes the frozen context
  and key confirmation fails. Consent is not merely displayed, it is bound.
- The SPAKE2+ context excludes the ephemeral shares (SPAKE2+ folds them into `T`
  itself) so both peers derive identical bytes despite computing at different
  moments; this was found by test, not by inspection.
- After confirmation, each side signs a `binding_blob` over
  `SHA-256(frozen_context || SHA-256(K_shared))`, its own key, the peer's key and
  the one-time `sid`. Verifying recomputes it from the *peer's* perspective.
  Because it includes `K_shared`, the signature proves participation in this
  exact PAKE run and cannot be replayed into another session or attributed to
  another device.

## Rejected alternatives
- Asking for consent after the PAKE completes: the peer would already be trusted
  by the crypto while the user has seen nothing.
- Signing only the session id: replayable across pairings with the same id.
- Keeping every frame in one running transcript: asymmetric by construction (each
  side notes its own frames at different instants), which produced a
  `transcript_mismatch` failure before the freeze was introduced.

## Consequences
Established sessions use the same pattern in miniature: `hello` (nonce A) →
`hello_ok` (session id) → `identity_auth` over both nonces plus the channel
binding, so a session is only `Connected` when the pinned TLS peer also owns the
identity we stored. Revocation deletes the pin, so the next handshake fails at
TLS rather than at the application layer.
