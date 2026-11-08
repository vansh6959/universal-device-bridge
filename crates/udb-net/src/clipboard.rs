//! The clipboard sync rules, with no operating system in sight.
//!
//! Everything here is decided from a digest, a count and a counter. The text is
//! carried through the payload only so it can be handed to a bridge: it is never
//! written to disk, never placed in an event, and never interpolated into a log
//! line — `clip_log_line` is the only formatter and it has no text parameter.
//!
//! That is only true of a formatter if every string a peer can put into it is
//! one the peer has to mean. The digest slot is such a string, so it is shape
//! checked on the way in — `is_sha256_hex`, applied by `classify_clip_receive`,
//! which is the only thing the wire path asks before it logs or emits.
//!
//! This is the one place the three load-bearing properties can be established,
//! because the rules are written twice — here and in Kotlin's `ClipboardState.kt`
//! — and only one of the two platforms can be tested against a real clipboard
//! during this plan. `protocol/vectors/clipboard.json` is what keeps them
//! agreeing; the vectors, not the unit tests, are the contract.

use std::collections::VecDeque;

use sha2::{Digest, Sha256};

use udb_proto::messages::ClipboardSetPayload;

/// The largest clipboard text M6 will put on the wire.
///
/// Deliberately far below `MAX_CONTROL_FRAME` (1 MiB): an oversized clipboard must
/// be an application-level refusal the peer can read, not a framing error that
/// ends the session. `bytes` in the payload lets a receiver refuse before it has
/// measured anything it would rather not hold.
pub const CLIPBOARD_TEXT_MAX: u64 = 65_536;

/// How long a SHA-256 digest is when it is written in hex, which is how it is
/// written on this wire.
const SHA256_HEX_LEN: usize = 64;

/// Whether a peer's `sha256` claim has the shape of the thing it claims to be.
///
/// This is what makes the module header's promise true for every field of a
/// clipboard line rather than only for the obvious one. `clip_log_line` has no
/// text parameter, so `text` cannot reach a log; but `sha` does, and it is a
/// string the peer types. Without a shape check here, the invariant that content
/// never appears in a log line is defeatable through the field whose declared
/// purpose is integrity metadata: a claim containing a newline makes one payload
/// into two log lines, the second entirely the peer's invention, and the same
/// string then rides the event a renderer will later draw.
///
/// Exactly 64 hex characters, and nothing else. The byte length is what is
/// measured, so a multi-byte character cannot smuggle itself in beside a
/// hex-looking remainder.
///
/// Deliberately a shape check and not a recomputation: the wire path does not hand
/// this code the text it would run the digest over, and what Task 4's event
/// reports is a peer's claim. Verifying the claim against the content belongs with
/// the core's gates, which is the wiring task's job — this function only makes
/// sure a claim can be logged and displayed safely whichever way it then decides.
pub fn is_sha256_hex(claim: &str) -> bool {
    claim.len() == SHA256_HEX_LEN && claim.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What the wire path may do with one payload it has already parsed.
///
/// The receive-side validation lives here, in a function that turns the peer's
/// JSON into the finished log line plus an optional event, because the two
/// properties worth having — a refusal echoes nothing the peer wrote, and a
/// refusal emits nothing — are only proved against the code that actually
/// produces them. A test that re-types the format string proves nothing about a
/// field the format string forgot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipReceive {
    /// Admissible. `sha256` is the peer's claim *after* the shape check, so it is
    /// safe both to write into the log and to hand to a renderer.
    Publish {
        rev: u64,
        sha256: String,
        bytes: u64,
        sensitive: bool,
    },
    /// Refused. `line` is the whole and only thing this payload produces: no
    /// event, and none of the offending value in it.
    Refused { line: String },
}

/// Decide what a parsed clipboard payload may be logged and emitted as.
///
/// The digest claim is judged first, above the size bound, because both branches
/// write a line and only the shape of the digest is unsafe to write: an
/// over-bound payload whose digest is a real digest still gets the digest in its
/// refusal, which is what makes the existing `too_large` line readable. A
/// malformed *payload* cannot reach this function — there is nothing to parse it
/// into — and its caller marks it `malformed` with the same `-` placeholder used
/// here.
pub fn classify_clip_receive(
    now_ms: u64,
    sid: &str,
    peer: &str,
    p: &ClipboardSetPayload,
) -> ClipReceive {
    if !is_sha256_hex(&p.sha256) {
        return ClipReceive::Refused {
            line: clip_log_line(
                now_ms,
                sid,
                peer,
                "refused",
                p.rev,
                p.bytes,
                "-",
                Some("bad_digest"),
            ),
        };
    }
    // Both the claim and the body are measured: `bytes` so a receiver can refuse
    // without holding what it would rather not, the text because the text is what
    // would actually be handed on. A peer that understates its count must not slip
    // an oversized body through. Kotlin measures both; the two must agree.
    if p.bytes > CLIPBOARD_TEXT_MAX || p.text.len() as u64 > CLIPBOARD_TEXT_MAX {
        return ClipReceive::Refused {
            line: clip_log_line(
                now_ms,
                sid,
                peer,
                "refused",
                p.rev,
                p.bytes,
                &p.sha256,
                Some("too_large"),
            ),
        };
    }
    ClipReceive::Publish {
        rev: p.rev,
        sha256: p.sha256.clone(),
        bytes: p.bytes,
        sensitive: p.sensitive,
    }
}

/// Parse one received payload with the same strictness on both platforms.
///
/// serde already rejects a negative `rev`/`bytes` (they are `u64`), a wrong-typed
/// `sensitive`, and a missing required field. What it does not reject is a literal
/// above the signed 64-bit range, which the Kotlin side cannot represent; both
/// platforms therefore refuse that range as malformed rather than one applying
/// what the other calls broken. The core's `ADOPTED_REV_MAX` clamp stays as
/// defence-in-depth for revisions constructed in-process.
pub fn parse_clipboard_receive(value: &serde_json::Value) -> Option<ClipboardSetPayload> {
    let p: ClipboardSetPayload = serde_json::from_value(value.clone()).ok()?;
    if p.rev > i64::MAX as u64 || p.bytes > i64::MAX as u64 {
        return None;
    }
    Some(p)
}

/// The only kind M6 defines. A later media milestone adds kinds; it must not need
/// a schema change to do it.
pub const CLIPBOARD_KIND_TEXT: &str = "text";

/// The largest revision this device lets a peer's claim put into its arithmetic.
///
/// `rev` is a peer-supplied JSON number with no range check anywhere on the way in,
/// and the floor rises on a refused receipt, so one malformed frame is enough to
/// define this device's clock as `u64::MAX`. The next local copy is then an addition
/// at the top of the range, which panics in a debug build — every test build, and
/// the app's own self-test path — and wraps to zero in a release one, collapsing the
/// floor and re-opening exactly the staleness hole the floor exists to close. A
/// quarter of `u64` is astronomically more revisions than a clipboard session can
/// produce (one increment per copy, ever), and it leaves the upper three quarters as
/// headroom, so no addition here has an overflow to find.
///
/// Receiver-side arithmetic only: the payload keeps its `u64` and no sender is told
/// about the bound, because a claim outside it costs the peer nothing it did not
/// already have — the item applies, or loses, exactly as it would have. Both sides
/// clamp identically, so a tie cannot be decided differently at the two ends of a
/// session: `claimed` is the one revision value this device adopts, remembers,
/// reports and compares, and `held.rev` never holds a number this device could not
/// itself have produced.
const ADOPTED_REV_MAX: u64 = u64::MAX >> 2;

/// How many envelope ids one peer's state remembers. Bounded, because a long-lived
/// session cannot grow a set without limit.
const SEEN_IDS_MAX: usize = 32;

/// What a device can do to its own clipboard. The two real implementations (a
/// Win32 listener, an Android `ClipboardManager`) live in Plan B; keeping this
/// small is what lets the whole rule set be tested without either.
pub trait ClipboardBridge: Send {
    /// The current text, or `None` when there is nothing readable.
    fn read(&self) -> Option<String>;

    /// Put `text` on the clipboard, marked as written by `origin`.
    ///
    /// `origin` is the id of the device that performed *this* write, not the id of
    /// whoever last copied the text: a UDB apply marks with our own device id, so
    /// the notification it provokes is recognisable as ours. Both real bridges
    /// carry the marker out-of-band from the text — a private clipboard format on
    /// Windows, the `ClipData` label on Android — which is what makes the loop
    /// defence deterministic rather than time-based.
    fn write(&self, text: &str, origin: &str);

    /// Whose write the current content is, as marked when it was written. `None`
    /// when the last change came from somewhere that does not mark.
    fn origin(&self) -> Option<String>;
}

/// The clip this device currently believes is current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldClip {
    pub rev: u64,
    /// Computed from the text on the side that holds it, never taken on trust from
    /// a peer's claim.
    pub sha256: String,
    /// The device whose clipboard this is — ours, or the peer we received it from.
    /// This is the value the tie-break sorts against, so the marker and the owner
    /// are deliberately different things.
    pub owner: String,
}

/// What this device decided about an item that arrived from a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteDecision {
    /// Written to the local clipboard.
    Applied {
        rev: u64,
    },
    /// Identical content already held, or the same envelope id seen before.
    SkippedDuplicate,
    /// Sync is off for this peer, so nothing was consulted and nothing was applied.
    /// Distinct from `SkippedStale` because the UI has to be able to say "paused by
    /// the other device" rather than imply the item lost a race it never entered.
    SkippedDisabled,
    /// Not newer than what this device holds, under the resolution rule.
    SkippedStale,
    /// The sender marked it sensitive; it is neither shown nor placed.
    SkippedSensitive,
    RefusedKind,
    RefusedTooLarge,
    RefusedEmpty,
}

impl RemoteDecision {
    /// The wire string name for each decision variant.
    pub fn wire_name(&self) -> &'static str {
        match self {
            RemoteDecision::Applied { .. } => "applied",
            RemoteDecision::SkippedDuplicate => "skipped_duplicate",
            RemoteDecision::SkippedDisabled => "skipped_disabled",
            RemoteDecision::SkippedStale => "skipped_stale",
            RemoteDecision::SkippedSensitive => "skipped_sensitive",
            RemoteDecision::RefusedKind => "refused_kind",
            RemoteDecision::RefusedTooLarge => "refused_too_large",
            RemoteDecision::RefusedEmpty => "refused_empty",
        }
    }

    /// Every variant of `RemoteDecision` as an exemplar, used to derive coverage
    /// directly from the enum itself rather than maintaining a separate list.
    pub const ALL_VARIANTS: &'static [RemoteDecision] = &[
        RemoteDecision::Applied { rev: 0 },
        RemoteDecision::SkippedDuplicate,
        RemoteDecision::SkippedDisabled,
        RemoteDecision::SkippedStale,
        RemoteDecision::SkippedSensitive,
        RemoteDecision::RefusedKind,
        RemoteDecision::RefusedTooLarge,
        RemoteDecision::RefusedEmpty,
    ];
}

/// The sync state for one peer.
///
/// `lamport` is the shared maximum both devices have ever *seen*, which is what
/// makes a concurrent edit resolvable without trusting either clock.
/// `last_sent_sha` is the dedupe against unchanged content — the reason a clipboard
/// that re-notifies does not put the same text on the wire twice.
pub struct ClipboardState<B: ClipboardBridge> {
    bridge: B,
    me: String,
    enabled: bool,
    lamport: u64,
    held: Option<HeldClip>,
    last_sent_sha: Option<String>,
    seen_ids: VecDeque<String>,
}

impl<B: ClipboardBridge> ClipboardState<B> {
    /// A fresh session with one peer. Sync starts off: the grant comes from the
    /// `settings` table and a device that has never been enabled must not receive
    /// or transmit content just because a process started.
    pub fn new(me: &str, bridge: B) -> Self {
        Self {
            bridge,
            me: me.to_string(),
            enabled: false,
            lamport: 0,
            held: None,
            last_sent_sha: None,
            seen_ids: VecDeque::new(),
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn held(&self) -> Option<&HeldClip> {
        self.held.as_ref()
    }

    /// A local copy happened. Returns the item to send, or `None` when there is
    /// nothing worth sending — and every `None` here is a reason the wire stays
    /// quiet.
    pub fn note_local_change(&mut self) -> Option<ClipboardSetPayload> {
        if !self.enabled {
            return None;
        }
        // Defence one against a loop: a change carrying this device's own marker was
        // written by us when we applied the peer's item. It is not a new copy. This
        // gate precedes `read()`, so an echo never even has its content measured.
        if self.bridge.origin().as_deref() == Some(self.me.as_str()) {
            return None;
        }
        let text = self.bridge.read()?;
        // `String::len` is a UTF-8 byte count, which is the unit the bound is in.
        let bytes = text.len() as u64;
        if bytes == 0 || bytes > CLIPBOARD_TEXT_MAX {
            return None;
        }
        let sha = sha256_hex(text.as_bytes());
        if self.last_sent_sha.as_deref() == Some(sha.as_str()) {
            return None;
        }
        // `lamport` already carries the highest revision ever seen, remote items
        // included, so the next send cannot look older than anything either side
        // holds. See `accept_remote`, which raises the same counter on sight and
        // bounds what it merges in. Saturating because this is the only addition in
        // the module and an overflow here is a panic in a debug build and a clock
        // reset in a release one; `ADOPTED_REV_MAX` keeps that edge unreachable, and
        // this keeps it harmless even if something later makes it reachable.
        self.lamport = self.lamport.saturating_add(1);
        let rev = self.lamport;
        self.last_sent_sha = Some(sha.clone());
        self.held = Some(HeldClip {
            rev,
            sha256: sha.clone(),
            owner: self.me.clone(),
        });
        Some(ClipboardSetPayload {
            rev,
            kind: CLIPBOARD_KIND_TEXT.to_string(),
            text,
            sha256: sha,
            bytes,
            sensitive: false,
        })
    }

    /// A peer's item arrived. Decide, and if it wins, write it.
    ///
    /// The rule is last-writer-wins on a Lamport counter with a device-id
    /// tie-break, evaluated identically on both devices. That guarantees both
    /// converge to one value and neither re-sends it. It does not guarantee the
    /// winner is the copy the user wanted, and this design does not claim that.
    ///
    /// The clock is raised on receipt, above every gate including the grant, so it
    /// is true of every item that reaches this function whatever it then decides: a
    /// revision this device has seen is a revision it has seen, and no refusal is
    /// allowed to forget one. Spec §7.2 keeps the two concerns apart — the
    /// observation happens "on receiving a peer's clip", while §7.3 decides whether
    /// to apply it.
    ///
    /// Because the floor rises even for an item that is refused, the resolution rule
    /// reads the floor and not only `held`: a device that has refused everything so
    /// far holds nothing yet has seen plenty, and an item older than what it has
    /// seen is stale for it exactly as it is for the peer that applied that item.
    /// Answering the two differently is a divergence neither side can send away.
    pub fn accept_remote(&mut self, from: &str, p: &ClipboardSetPayload) -> RemoteDecision {
        // The clock advances on what we have seen, not on what we are about to send:
        // a lost item still raises the floor, so a later send cannot look older
        // than something the peer already holds. Raising a counter is not consent,
        // not storage, and not transmission — no content is looked at here, and
        // every gate below still refuses, for its own reason.
        //
        // `seen_before` is that floor as this device knew it *before* this receipt,
        // which is the number the resolution rule needs when it holds nothing: after
        // the next line `lamport` no longer distinguishes "never saw anything" from
        // "saw rev 50 and refused it".
        let seen_before = self.lamport;
        // The peer's claim is bounded on the way in, because this is the only place a
        // number the peer typed enters this device's arithmetic. See
        // `ADOPTED_REV_MAX`; `claimed` rather than `p.rev` is what the rule below
        // weighs and what this device adopts, so nothing here ever weighs a bounded
        // quantity against an unbounded one, and no addition can find an overflow.
        let claimed = p.rev.min(ADOPTED_REV_MAX);
        self.lamport = self.lamport.max(claimed);
        // The grant is checked next, before any content is looked at: a peer that
        // is not synced costs this device nothing, not even a digest.
        if !self.enabled {
            return RemoteDecision::SkippedDisabled;
        }
        if p.kind != CLIPBOARD_KIND_TEXT {
            return RemoteDecision::RefusedKind;
        }
        // An empty item is refused on the text as much as on the claimed count: a
        // payload that says twelve bytes and carries none must not clear the local
        // clipboard, and a count is only ever a peer's assertion.
        if p.bytes == 0 || p.text.is_empty() {
            return RemoteDecision::RefusedEmpty;
        }
        // The bound is checked against both for the same reason — `bytes` so a
        // receiver can refuse without measuring what it would rather not hold, the
        // text because the text is what would actually land. Strictly greater: text
        // of exactly `CLIPBOARD_TEXT_MAX` is within the bound, and the vectors say so.
        if p.bytes > CLIPBOARD_TEXT_MAX || p.text.len() as u64 > CLIPBOARD_TEXT_MAX {
            return RemoteDecision::RefusedTooLarge;
        }
        if p.sensitive {
            return RemoteDecision::SkippedSensitive;
        }

        let wins = match self.held.as_ref() {
            // Holding nothing is not the same as having seen nothing. A device whose
            // grant was off, or which refused every item so far, has an empty `held`
            // and a floor it has to respect: answering `true` here would write an
            // out-of-order rev 3 for this device while its peer, which applied the
            // rev 50 that arrived first, refused that very item — two clipboards, and
            // neither one sends again. A genuinely fresh device has a floor of zero,
            // so its first item at rev 1 still applies.
            None => claimed > seen_before,
            Some(h) if claimed > h.rev => true,
            // The same revision seen from the two sides must resolve the same way on
            // both, which is why the comparison is against the *routed* peer id and
            // not against anything a payload claims.
            Some(h) if claimed == h.rev => from < h.owner.as_str(),
            Some(_) => false,
        };
        if !wins {
            return RemoteDecision::SkippedStale;
        }
        let sha = sha256_hex(p.text.as_bytes());
        if self.held.as_ref().is_some_and(|h| h.sha256 == sha) {
            // Same bytes already held under a different claim: nothing to write, and
            // writing it would fire a local change we would then have to suppress.
            // This is defence two, and it is what stops an echo when the origin
            // marker has been stripped by a third-party application.
            return RemoteDecision::SkippedDuplicate;
        }
        self.bridge.write(&p.text, &self.me);
        // What this device remembers and reports is the bounded claim, so `held` can
        // never carry a revision this device could not have produced itself.
        self.held = Some(HeldClip {
            rev: claimed,
            sha256: sha,
            owner: from.to_string(),
        });
        self.last_sent_sha = None;
        RemoteDecision::Applied { rev: claimed }
    }

    /// Remember an envelope id; report whether it was already seen. Bounded, so a
    /// long-lived session cannot grow a set without limit.
    pub fn note_envelope_id(&mut self, id: &str) -> bool {
        if self.seen_ids.iter().any(|s| s == id) {
            return true;
        }
        if self.seen_ids.len() == SEEN_IDS_MAX {
            self.seen_ids.pop_front();
        }
        self.seen_ids.push_back(id.to_string());
        false
    }
}

/// The digest of one item's text, computed locally rather than taken from a claim.
///
/// Local to this module on purpose: `transfer.rs` has an identical helper, and
/// borrowing it would couple the clipboard rules to the transfer engine, which M6
/// leaves frozen.
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The only log formatter for this feature. It takes a digest and a count and has
/// no parameter through which text could be passed, which is the point.
///
/// `reason` is one of the machine names this module's decisions map to — `kind`,
/// `too_large`, `empty`, `locked`, `malformed`, `bad_digest`, `no_subscriber` —
/// never a quotation of the content, and never a string built from it. The `-`
/// that a refusal of an unparseable or misshapen payload puts in the `sha` slot
/// is what keeps this true when the payload itself is the thing that is wrong.
#[allow(clippy::too_many_arguments)] // one argument per field of the line, none of them text
pub fn clip_log_line(
    now_ms: u64,
    sid: &str,
    peer: &str,
    ev: &str,
    rev: u64,
    bytes: u64,
    sha: &str,
    reason: Option<&str>,
) -> String {
    match reason {
        Some(r) => format!(
            "udb-clip ts={now_ms} sid={sid} peer={peer} ev={ev} rev={rev} bytes={bytes} \
             sha={sha} reason={r}"
        ),
        None => format!(
            "udb-clip ts={now_ms} sid={sid} peer={peer} ev={ev} rev={rev} bytes={bytes} sha={sha}"
        ),
    }
}
