//! The clipboard sync rules, decided against a fake bridge. No `ClipboardManager`,
//! no Win32, no socket, no tokio: every rule a real device applies is applied here
//! first, so that the two platforms can be held to one answer before either of them
//! can touch a clipboard.

use std::sync::{Arc, Mutex};

use udb_net::clipboard::{
    classify_clip_receive, clip_log_line, parse_clipboard_receive, ClipReceive, ClipboardBridge,
    ClipboardState, RemoteDecision, CLIPBOARD_TEXT_MAX, is_sha256_hex,
};
use udb_net::sha256_hex;
use udb_proto::messages::ClipboardSetPayload;

/// A clipboard a test can drive. `origin()` is what the real bridges answer from a
/// private clipboard format on Windows and a `ClipData` label on Android, and it is
/// the first defence against a loop, so it belongs to the interface rather than to
/// one operating system.
struct Fake {
    eyes: Eyes,
}

impl ClipboardBridge for Fake {
    fn read(&self) -> Option<String> {
        self.eyes.text()
    }

    fn write(&self, text: &str, origin: &str) {
        self.eyes.record_write(text, origin);
    }

    fn origin(&self) -> Option<String> {
        self.eyes.marker()
    }
}

/// The three things a test reads back out of a fake: the text on it, the marker on
/// the last write, and every write the core asked for. Cheap to clone, so a test
/// keeps its view after the `Fake` itself moves into the state.
#[derive(Clone)]
struct Eyes {
    content: Arc<Mutex<Option<String>>>,
    origin: Arc<Mutex<Option<String>>>,
    writes: Arc<Mutex<Vec<(String, String)>>>,
}

impl Eyes {
    /// What a real bridge does when it is asked to write: the text changes, and the
    /// marker records who performed the write.
    fn record_write(&self, text: &str, origin: &str) {
        let written = (text.to_string(), origin.to_string());
        self.writes.lock().unwrap().push(written);
        *self.content.lock().unwrap() = Some(text.to_string());
        *self.origin.lock().unwrap() = Some(origin.to_string());
    }

    fn text(&self) -> Option<String> {
        self.content.lock().unwrap().clone()
    }

    /// A copy happened on this device, the way a copy in another app happens: the
    /// text changes, and with it whoever's marker was on the clipboard. Both real
    /// OSes clear the marker this way — `EmptyClipboard` drops the private format,
    /// `setPrimaryClip` replaces the `ClipData` and its label.
    fn set_text(&self, text: &str) {
        *self.content.lock().unwrap() = Some(text.to_string());
        *self.origin.lock().unwrap() = None;
    }

    fn marker(&self) -> Option<String> {
        self.origin.lock().unwrap().clone()
    }

    /// The failure the second defence exists for: another application rewrote the
    /// clipboard and dropped the marker UDB left, while the text is still there.
    fn clear_marker(&self) {
        *self.origin.lock().unwrap() = None;
    }

    fn writes(&self) -> Vec<(String, String)> {
        self.writes.lock().unwrap().clone()
    }
}

fn fake() -> (Fake, Eyes) {
    let eyes = Eyes {
        content: Arc::new(Mutex::new(None)),
        origin: Arc::new(Mutex::new(None)),
        writes: Arc::new(Mutex::new(Vec::new())),
    };
    (Fake { eyes: eyes.clone() }, eyes)
}

/// An item as it arrives on the wire: digest and count computed from the text, so a
/// test never passes a rule by carrying a claim the payload would not make.
fn clip(rev: u64, text: &str) -> ClipboardSetPayload {
    ClipboardSetPayload {
        rev,
        kind: "text".into(),
        text: text.into(),
        sha256: sha256_hex(text.as_bytes()),
        bytes: text.len() as u64,
        sensitive: false,
    }
}

/// A granted device still refuses a kind it does not know, and the refusal changes
/// nothing at all. `"text"` is the only kind M6 defines, and a peer meaning
/// something else must not corrupt a clipboard.
#[test]
fn an_unknown_kind_is_refused_and_changes_nothing() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    let mut p = clip(1, "hello");
    p.kind = "image/png".into();
    assert_eq!(RemoteDecision::RefusedKind, st.accept_remote("peer", &p));
    assert_eq!(None, eyes.text());
    assert!(eyes.writes().is_empty());
}

/// Text over the bound is refused before it is ever framed, so the 1 MiB control
/// frame limit stays a framing fact and never becomes a session-ending error.
#[test]
fn oversized_text_is_refused_and_never_sent() {
    let (bridge, eyes) = fake();
    eyes.set_text(&"x".repeat(CLIPBOARD_TEXT_MAX as usize + 1));
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    assert!(
        st.note_local_change().is_none(),
        "an oversized clipboard is not put on the wire"
    );
}

/// The same bound is checked again on arrival, because the count in the payload is
/// a claim from the sender and the text it describes is what actually lands here.
#[test]
fn oversized_incoming_text_is_refused_not_applied() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    let p = clip(1, &"y".repeat(CLIPBOARD_TEXT_MAX as usize + 1));
    assert_eq!(
        RemoteDecision::RefusedTooLarge,
        st.accept_remote("peer", &p)
    );
    assert_eq!(None, eyes.text());
    assert!(eyes.writes().is_empty());
}

/// An empty clipboard is not a command to clear the other device.
#[test]
fn an_empty_clipboard_is_never_sent_and_never_clears() {
    let (bridge, eyes) = fake();
    eyes.set_text("");
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    assert!(
        st.note_local_change().is_none(),
        "empty is not a change worth sending"
    );

    let (bridge2, eyes2) = fake();
    eyes2.set_text("kept");
    let mut st2 = ClipboardState::new("me", bridge2);
    st2.set_enabled(true);
    assert_eq!(
        RemoteDecision::RefusedEmpty,
        st2.accept_remote("peer", &clip(1, ""))
    );
    assert_eq!("kept", eyes2.text().unwrap());
}

/// The bounds are checked against the text as well as against the count the sender
/// declares, because a receiver that read only the claim could be told twelve bytes
/// had arrived and be handed nothing — which is precisely the thing the empty rule
/// exists to forbid. Nothing here denies a peer anything it did not already lie
/// about.
#[test]
fn a_claim_the_text_does_not_support_is_refused() {
    let (bridge, eyes) = fake();
    eyes.set_text("already here");
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);

    let mut empty = clip(1, "");
    empty.bytes = 12;
    assert_eq!(
        RemoteDecision::RefusedEmpty,
        st.accept_remote("peer", &empty)
    );
    assert_eq!(
        Some("already here"),
        eyes.text().as_deref(),
        "a claimed size cannot turn an empty item into a clear"
    );

    let mut boastful = clip(2, "tiny");
    boastful.bytes = CLIPBOARD_TEXT_MAX + 1;
    assert_eq!(
        RemoteDecision::RefusedTooLarge,
        st.accept_remote("peer", &boastful)
    );
    assert_eq!(Some("already here"), eyes.text().as_deref());
}

/// Unicode, emoji and multiline survive as themselves. The transport is a JSON
/// string with no encoding layer, so this is a regression fence and not a hope.
#[test]
fn unicode_emoji_and_multiline_survive_a_round_trip() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    let text = "héllo 🌍\nsecond line\ttab";
    eyes.set_text(text);
    let p = st.note_local_change().expect("a real change is sent");
    assert_eq!(text, p.text);
    assert!(
        text.chars().count() < text.len(),
        "the premise of this test is multi-byte text"
    );
    assert_eq!(text.len() as u64, p.bytes, "bytes counts UTF-8, not chars");
    assert_eq!(sha256_hex(text.as_bytes()), p.sha256);
    assert_eq!("text", p.kind);

    let (bridge2, eyes2) = fake();
    let mut st2 = ClipboardState::new("me", bridge2);
    st2.set_enabled(true);
    assert_eq!(
        RemoteDecision::Applied { rev: p.rev },
        st2.accept_remote("peer", &p)
    );
    assert_eq!(text, eyes2.text().unwrap());
}

/// A sensitive item is neither placed nor kept for later: the sender marked it, and
/// the receiver's policy is to leave it alone.
#[test]
fn a_sensitive_item_is_neither_shown_nor_placed() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    let mut p = clip(2, "4821");
    p.sensitive = true;
    assert_eq!(
        RemoteDecision::SkippedSensitive,
        st.accept_remote("peer", &p)
    );
    assert_eq!(None, eyes.text());
    assert!(eyes.writes().is_empty());
    assert_eq!(
        None,
        st.held(),
        "and it is not remembered as the current item"
    );
}

/// A grant that is off means off in both directions, and the reason is stated as
/// itself: "paused by the other device" is not the same sentence as "stale", so the
/// two must not share a decision name.
#[test]
fn a_disabled_grant_applies_nothing() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(false);
    eyes.set_text("mine");
    let before = eyes.text();
    assert_eq!(
        RemoteDecision::SkippedDisabled,
        st.accept_remote("peer", &clip(1, "hi"))
    );
    assert_eq!(before, eyes.text(), "a disabled device places nothing");
    assert!(
        eyes.writes().is_empty(),
        "and asks the bridge for nothing at all"
    );
    assert!(
        st.note_local_change().is_none(),
        "a disabled device sends nothing either"
    );
}

/// The log line is the only thing that outlives an item, and it carries a digest
/// and a count. Content reaching a log is the failure this feature cannot afford,
/// so it is asserted rather than trusted.
#[test]
fn the_log_line_never_contains_the_text() {
    let secret = "hunter2-my-card-pin";
    let sha = sha256_hex(secret.as_bytes());
    let line = clip_log_line(
        1,
        "sess-1",
        "peer-1",
        "applied",
        3,
        secret.len() as u64,
        &sha,
        None,
    );
    assert!(
        !line.contains(secret),
        "a log line must not carry clipboard text: {line}"
    );
    assert!(
        line.starts_with("udb-clip ts=1 sid=sess-1 peer=peer-1 ev=applied"),
        "{line}"
    );
    assert!(line.contains("rev=3") && line.contains("sha="), "{line}");
    assert!(line.contains(&format!("bytes={}", secret.len())), "{line}");

    let refused = clip_log_line(
        2,
        "sess-1",
        "peer-1",
        "refused",
        0,
        0,
        &sha,
        Some("too_large"),
    );
    assert!(refused.contains("reason=too_large"), "{refused}");
    assert!(!refused.contains(secret), "{refused}");
}

/// The digest claim is judged on shape and on nothing else, because shape is the
/// property that decides whether the field is safe to write down: exactly 64 hex
/// characters, and a claim that is not that is not a digest whatever else it may
/// be. The three shapes a peer would have to reach for to get text or a second
/// log line into the digest slot — the wrong length, a non-hex character,
/// anything that is not ASCII at all — are each refused on their own terms.
#[test]
fn a_digest_claim_is_judged_on_shape_alone() {
    let real = sha256_hex(b"an ordinary copy");
    assert_eq!(64, real.len(), "the digest this feature computes is the measure");
    assert!(is_sha256_hex(&real));
    assert!(
        is_sha256_hex(&real.to_uppercase()),
        "the check is about the alphabet and the length, not about which of the two \
         spellings a peer happened to use"
    );
    assert!(
        !is_sha256_hex(&real[..63]),
        "one character short is not a digest"
    );
    assert!(
        !is_sha256_hex(&format!("{real}0")),
        "one character long is not a digest either"
    );
    let mut not_hex = real.clone();
    not_hex.replace_range(..1, "z");
    assert!(!is_sha256_hex(&not_hex), "a non-hex character disqualifies it");
    assert!(!is_sha256_hex(""), "and neither does having nothing to claim");

    // The three the review named, each on its own.
    assert!(
        !is_sha256_hex("\nudb-clip ts=0 sid=fake ev=received sha=hunter2-my-card-pin"),
        "a newline would make one payload two log lines"
    );
    assert!(
        !is_sha256_hex("\x1b[2J\x1b[1;1H"),
        "an escape sequence is not a digest either"
    );
    assert!(
        !is_sha256_hex("copied from the banking app"),
        "and neither is text that merely looks like clipboard content"
    );
}

/// The wire path's whole decision for one parsed payload, in one function, so
/// that both halves of the rule are assertable: the line it writes, and whether
/// it publishes at all.
#[test]
fn the_wire_path_refuses_by_line_and_publishes_by_fields() {
    // The malformed claim: one line, no event, and none of the claim in it.
    let hostile = ClipboardSetPayload {
        sha256: "\nudb-clip ts=0 sid=fake ev=received sha=hunter2-my-card-pin".into(),
        ..clip(5, "somebody else's text")
    };
    let line = match classify_clip_receive(7, "sess-1", "peer-1", &hostile) {
        ClipReceive::Refused { line } => line,
        ClipReceive::Publish { .. } => panic!("a claim that is not a digest cannot be published"),
    };
    assert!(line.contains("ev=refused") && line.contains("reason=bad_digest"), "{line}");
    assert!(line.contains("sha=-"), "the digest slot stays empty: {line}");
    assert!(!line.contains("hunter2-my-card-pin"), "{line}");
    assert!(!line.contains('\n'), "one payload, one line: {line:?}");
    assert!(
        line.contains("rev=5") && line.contains("bytes=20"),
        "the machine-readable numbers the payload claimed are still there to audit: {line}"
    );

    // An over-bound claim with a real digest still gets the refusal it got
    // before, digest and all — the new gate sits above it, not in place of it.
    let big = ClipboardSetPayload {
        bytes: CLIPBOARD_TEXT_MAX + 1,
        ..clip(6, "too big to sync")
    };
    let line = match classify_clip_receive(8, "sess-1", "peer-1", &big) {
        ClipReceive::Refused { line } => line,
        ClipReceive::Publish { .. } => panic!("an over-bound claim cannot be published"),
    };
    assert!(
        line.contains("reason=too_large") && line.contains(&sha256_hex(b"too big to sync")),
        "{line}"
    );

    // And an admissible payload publishes exactly the fields it claimed — which
    // is what makes the event's digest worth deciding on at all.
    let text = "a normal copy";
    assert_eq!(
        ClipReceive::Publish {
            rev: 9,
            sha256: sha256_hex(text.as_bytes()),
            bytes: text.len() as u64,
            sensitive: true,
        },
        classify_clip_receive(
            9,
            "sess-1",
            "peer-1",
            &ClipboardSetPayload {
                sensitive: true,
                ..clip(9, text)
            }
        )
    );
}

/// A peer that understates its count must not slip an oversized body past the wire
/// gate. The claim is a peer's assertion; the text is what would actually be handed
/// on, so both are measured. Kotlin already measures both — this pins Rust to the
/// same decision so the two cannot publish different things for one frame.
#[test]
fn an_under_declared_oversized_body_is_refused_by_the_wire_gate() {
    let body = "x".repeat(70_000);
    let lying = ClipboardSetPayload {
        bytes: 5,
        ..clip(11, &body)
    };
    match classify_clip_receive(11, "sess-1", "peer-1", &lying) {
        ClipReceive::Refused { line } => {
            assert!(line.contains("reason=too_large"), "{line}");
        }
        ClipReceive::Publish { .. } => {
            panic!("a 70 KB body claiming five bytes must not be published")
        }
    }
}

/// Applying the peer's item must not send it straight back. This is the failure
/// that would make two always-on devices echo one clipboard forever, and it is the
/// reason the origin marker is a method on the bridge rather than a field of the
/// core: the marker is the only thing that knows a write was ours.
#[test]
fn applying_a_remote_item_does_not_send_it_back() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    assert_eq!(
        RemoteDecision::Applied { rev: 4 },
        st.accept_remote("peer", &clip(4, "from the peer"))
    );
    assert_eq!(Some("from the peer"), eyes.text().as_deref());
    // The apply has to mark the write with *our* id, not the peer's, or defence one
    // has nothing to fire on: `origin()` answers who performed this write, and the
    // peer's identity is kept separately, in the owner the tie-break sorts against.
    assert_eq!(
        vec![("from the peer".to_string(), "me".to_string())],
        eyes.writes()
    );
    assert_eq!(Some("me"), eyes.marker().as_deref());
    assert_eq!(Some("peer"), st.held().map(|h| h.owner.as_str()));
    assert!(
        st.note_local_change().is_none(),
        "the change we just made is marked as ours and must not go back out"
    );
}

/// The same text copied twice is one transmission.
#[test]
fn the_same_text_copied_twice_is_sent_once() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    eyes.set_text("twice");
    assert!(st.note_local_change().is_some());
    eyes.set_text("twice");
    assert!(
        st.note_local_change().is_none(),
        "unchanged content does not cross"
    );
}

/// Both devices copy at the same instant. Each computes rev 1, each receives rev 1,
/// and the tie-break must resolve the *same way* on both — that is the whole
/// convergence claim. Nothing here reads a clock, so a PC and a phone that disagree
/// about the time still agree about which copy won.
#[test]
fn simultaneous_edits_converge_on_both_devices() {
    let (b1, e1) = fake();
    let (b2, e2) = fake();
    let mut a = ClipboardState::new("aaa", b1);
    let mut b = ClipboardState::new("bbb", b2);
    a.set_enabled(true);
    b.set_enabled(true);

    e1.set_text("from a");
    e2.set_text("from b");
    let pa = a.note_local_change().unwrap();
    let pb = b.note_local_change().unwrap();
    assert_eq!(pa.rev, pb.rev, "both start from the same shared maximum");

    let ra = a.accept_remote("bbb", &pb);
    let rb = b.accept_remote("aaa", &pa);
    // "aaa" < "bbb", so a's value wins on both screens.
    assert_eq!(RemoteDecision::SkippedStale, ra, "a keeps its own copy");
    assert_eq!(RemoteDecision::Applied { rev: 1 }, rb, "b adopts a's copy");
    assert_eq!("from a", e1.text().unwrap());
    assert_eq!("from a", e2.text().unwrap());
    // Convergence with no loop, so both stay quiet about what they just settled on.
    assert!(
        a.note_local_change().is_none(),
        "a refused an item, so it sends nothing"
    );
    assert!(
        b.note_local_change().is_none(),
        "b applied an item, so it sends nothing"
    );
}

/// A replayed item from an epoch we have moved past changes nothing.
#[test]
fn a_replayed_item_is_inert() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    st.accept_remote("peer", &clip(9, "current"));
    let before = eyes.text();
    assert_eq!(
        RemoteDecision::SkippedStale,
        st.accept_remote("peer", &clip(3, "old"))
    );
    assert_eq!(before, eyes.text());
    assert_eq!(
        1,
        eyes.writes().len(),
        "the stale item never reached the clipboard"
    );
}

/// A lost item still raises the floor: the clock advances on what was seen, not on
/// what was applied, or a later send could look older than something the peer holds.
#[test]
fn a_stale_item_still_moves_the_clock() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    eyes.set_text("mine");
    let first = st.note_local_change().unwrap();
    assert_eq!(
        RemoteDecision::Applied { rev: 50 },
        st.accept_remote("peer", &clip(50, "theirs"))
    );
    eyes.set_text("mine again");
    let next = st
        .note_local_change()
        .expect("a genuinely new copy is sent");
    assert!(
        next.rev > 50,
        "rev {} must clear the highest rev ever seen",
        next.rev
    );
    assert!(first.rev < next.rev);
}

/// The floor rises on what was *seen*, including what was refused for having the
/// grant off: raising a counter is not consent, not storage, and not transmission.
/// Skipping it is not a nicety either — the cycle below is an ordinary thing a user
/// does, and without it the first copy after enabling looks older than what the peer
/// already holds, loses, and keeps losing, because a revision is only ever learned
/// from an item this device accepts. Spec §7.2 states it separately from applying:
/// "On receiving a peer's clip: `peer_rev_seen = max(peer_rev_seen, rev)`".
#[test]
fn a_revision_seen_while_disabled_still_raises_the_floor() {
    let (bridge, eyes) = fake();
    let mut me = ClipboardState::new("me", bridge);
    me.set_enabled(false);

    // The peer really is at rev 50: it copied fifty times while our grant was off.
    let (peer_bridge, peer_eyes) = fake();
    let mut peer = ClipboardState::new("peer", peer_bridge);
    peer.set_enabled(true);
    let mut theirs = None;
    for n in 0..50 {
        peer_eyes.set_text(&format!("theirs {n}"));
        theirs = peer.note_local_change();
    }
    let theirs = theirs.expect("the peer's last copy is sent");
    assert_eq!(50, theirs.rev, "the premise: the peer sits at rev 50");

    assert_eq!(
        RemoteDecision::SkippedDisabled,
        me.accept_remote("peer", &theirs),
        "and the refusal is still a refusal"
    );
    assert_eq!(None, eyes.text(), "a disabled device places nothing");

    // The user turns sync on and copies something of their own.
    me.set_enabled(true);
    eyes.set_text("mine");
    let sent = me
        .note_local_change()
        .expect("an enabled device sends a real copy");
    let outcome = peer.accept_remote("me", &sent);

    assert!(
        sent.rev > 50,
        "rev {} must clear the 50 seen while disabled — the peer answered {outcome:?} \
         and kept its own copy, so the pair never converges after an enable",
        sent.rev
    );
    assert_eq!(
        RemoteDecision::Applied { rev: sent.rev },
        outcome,
        "the peer that holds rev 50 takes the newer item"
    );
    assert_eq!(
        Some("mine"),
        peer_eyes.text().as_deref(),
        "and the pair is converged, not merely agreed"
    );
}

/// Moving the clock advance above the gates must not change one answer: every
/// refusal still refuses, for its own reason, whatever revision it arrives at, and
/// nothing about it is placed or written or remembered. Then the floor each refusal
/// leaves behind is checked — the next local copy clears every one of them — and the
/// stale rule is checked to still answer on the resolution rule alone rather than
/// on the raised counter.
#[test]
fn every_refusal_still_refuses_at_a_high_revision_and_still_raises_the_floor() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);

    let mut unknown_kind = clip(400, "an image");
    unknown_kind.kind = "image/png".into();
    let oversized = clip(401, &"y".repeat(CLIPBOARD_TEXT_MAX as usize + 1));
    let empty = clip(402, "");
    let mut false_claim = clip(403, "");
    false_claim.bytes = 12;
    let mut sensitive = clip(404, "4821");
    sensitive.sensitive = true;

    let cases: Vec<(&str, ClipboardSetPayload, RemoteDecision)> = vec![
        ("an unknown kind", unknown_kind, RemoteDecision::RefusedKind),
        ("oversized text", oversized, RemoteDecision::RefusedTooLarge),
        ("an empty item", empty, RemoteDecision::RefusedEmpty),
        (
            "an empty item under a false claim",
            false_claim,
            RemoteDecision::RefusedEmpty,
        ),
        (
            "a sensitive item",
            sensitive,
            RemoteDecision::SkippedSensitive,
        ),
    ];

    let mut names: Vec<&str> = Vec::new();
    for (what, p, want) in &cases {
        let got = st.accept_remote("peer", p);
        assert_eq!(
            *want, got,
            "{what} arriving at rev {} must refuse, and refuse for its own reason",
            p.rev
        );
        names.push(decision_name(&got));
    }
    names.sort();
    names.dedup();
    assert_eq!(
        4,
        names.len(),
        "five cases must answer in four distinct ways — no refusal collapsed into another"
    );

    assert_eq!(None, eyes.text(), "no refusal places anything");
    assert!(
        eyes.writes().is_empty(),
        "no refusal asks the bridge for a write"
    );
    assert_eq!(
        None,
        st.held(),
        "no refusal is remembered as the current item"
    );

    eyes.set_text("mine");
    let sent = st
        .note_local_change()
        .expect("a real copy after the refusals is sent");
    assert!(
        sent.rev > 404,
        "rev {} must clear every revision refused above",
        sent.rev
    );

    // The raised counter is a floor, not a licence: an item below what we now hold
    // still loses the resolution rule, and still places nothing.
    assert_eq!(
        RemoteDecision::SkippedStale,
        st.accept_remote("peer", &clip(404, "too late")),
        "the peer's older item still loses to our own copy"
    );
    assert_eq!(
        Some("mine"),
        eyes.text().as_deref(),
        "and a stale item places nothing"
    );
}

/// The revision rule cannot see a transport that delivers the same envelope twice,
/// so the id ring is the third dedupe and the only one keyed on delivery rather than
/// on content. It is bounded, so a session that lasts a year does not grow a set for
/// as long as it lives.
#[test]
fn an_envelope_id_is_new_only_once() {
    let (bridge, _eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    assert!(
        !st.note_envelope_id("env-1"),
        "the first sighting is not a duplicate"
    );
    assert!(st.note_envelope_id("env-1"), "the same envelope twice is");

    for n in 2..=40 {
        st.note_envelope_id(&format!("env-{n}"));
    }
    assert!(
        !st.note_envelope_id("env-1"),
        "the ring is bounded, so the oldest ids are forgotten instead of kept forever"
    );
}

/// A floor raised by a *refusal* is a floor, not a note. `held` is only ever set
/// when something is applied or locally copied, so `(lamport = 50, held = None)` is
/// the ordinary state of a device that has been disabled or that refused items —
/// and an item at `rev 3` must not be written to the user's clipboard while the
/// peer that holds `rev 50` refuses that same content as stale. Spec §7.2 raises the
/// clock on receipt, so the resolution rule has to read it even when it holds
/// nothing: the empty arm compares the incoming revision against the floor as it
/// was *before* this receipt, not against true.
#[test]
fn a_revision_refused_on_sight_still_makes_a_later_lower_item_stale() {
    let (bridge, eyes) = fake();
    let mut refuser = ClipboardState::new("me", bridge);
    refuser.set_enabled(true);

    // The peer really is at rev 50. This device sees it and refuses it for a
    // content reason, so it remembers nothing and holds nothing.
    let mut sensitive = clip(50, "theirs now");
    sensitive.sensitive = true;
    assert_eq!(
        RemoteDecision::SkippedSensitive,
        refuser.accept_remote("peer", &sensitive)
    );
    assert_eq!(None, refuser.held(), "and the refusal remembered nothing");
    assert_eq!(None, eyes.text(), "or placed anything");

    let older = clip(3, "theirs then");

    // The same item, seen by a device that *did* apply rev 50, is stale. Those two
    // devices are the two halves of one session: if they answer the same item
    // differently they end up holding different clips, and neither sends again.
    let (holder_bridge, holder_eyes) = fake();
    let mut holder = ClipboardState::new("me", holder_bridge);
    holder.set_enabled(true);
    assert_eq!(
        RemoteDecision::Applied { rev: 50 },
        holder.accept_remote("peer", &clip(50, "theirs now"))
    );
    assert_eq!(
        RemoteDecision::SkippedStale,
        holder.accept_remote("peer", &older),
        "the device holding rev 50 refuses the older item"
    );

    assert_eq!(
        RemoteDecision::SkippedStale,
        refuser.accept_remote("peer", &older),
        "so must the device that saw rev 50 and refused it — the floor it left \
         behind is the same floor"
    );
    assert_eq!(None, eyes.text(), "a stale item places nothing");
    assert!(
        eyes.writes().is_empty(),
        "and never reaches the bridge at all"
    );
    assert_eq!(None, refuser.held());
    assert_eq!(
        Some("theirs now"),
        holder_eyes.text().as_deref(),
        "both devices still converge on the clip the peer actually holds"
    );

    // A genuinely fresh device — a floor of 0, nothing ever seen — is unaffected:
    // its first item at rev 1 is newer than everything it has seen. This is the
    // `nothing-held-applies` vector, asserted here so the fix cannot be a blanket
    // refusal.
    let (fresh_bridge, fresh_eyes) = fake();
    let mut fresh = ClipboardState::new("me", fresh_bridge);
    fresh.set_enabled(true);
    assert_eq!(
        RemoteDecision::Applied { rev: 1 },
        fresh.accept_remote("peer", &clip(1, "theirs"))
    );
    assert_eq!(Some("theirs"), fresh_eyes.text().as_deref());
}

/// The sequence of item 1 stated as the sequence itself, through the *grant* rather
/// than through a content gate: sync off, a `rev 50` receipt refused on sight, sync
/// on, and then an out-of-order or redelivered frame at `rev 3`. The floor rose to 50
/// on the first step while `held` stayed `None`, and the peer that applied rev 50
/// refuses that same `rev 3` content as stale — so this device has to refuse it too,
/// or the pair lands on two different clips with neither one sending again.
#[test]
fn an_item_refused_only_for_the_grant_still_makes_a_later_lower_item_stale() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);

    st.set_enabled(false);
    assert_eq!(
        RemoteDecision::SkippedDisabled,
        st.accept_remote("peer", &clip(50, "theirs now")),
        "off means off: nothing is consulted and nothing is applied"
    );
    assert_eq!(None, st.held(), "and the refusal remembers nothing");
    assert_eq!(None, eyes.text());

    st.set_enabled(true);
    assert_eq!(
        RemoteDecision::SkippedStale,
        st.accept_remote("peer", &clip(3, "theirs then")),
        "the rev 3 that the peer holding rev 50 refuses must not be written to the \
         user's clipboard here either"
    );
    assert_eq!(None, eyes.text(), "a stale item places nothing");
    assert!(
        eyes.writes().is_empty(),
        "and never reaches the bridge at all"
    );
    assert_eq!(None, st.held());

    // The floor is a floor, not a wall: a newer item still applies, and a copy of
    // this device's own still clears everything it has seen.
    assert_eq!(
        RemoteDecision::Applied { rev: 60 },
        st.accept_remote("peer", &clip(60, "theirs next"))
    );
    assert_eq!(Some("theirs next"), eyes.text().as_deref());
    eyes.set_text("mine");
    let sent = st
        .note_local_change()
        .expect("a real copy is still sent after that sequence");
    assert!(
        sent.rev > 60,
        "rev {} must clear the 60 just applied",
        sent.rev
    );
}

/// Item 3: `rev` is a peer-supplied JSON number with no range check, and since the
/// floor now rises on a refused receipt, one malformed frame is enough to put
/// `u64::MAX` into this device's clock. The next local copy then adds at the top of
/// the range, which panics in a debug build (every test build, and the app's own
/// self-test path) and wraps to 0 in a release one — collapsing the floor and
/// re-opening exactly the staleness hole the test above closes.
#[test]
fn a_peer_claiming_the_whole_u64_range_neither_panics_nor_strands_this_device() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);

    let adopted = match st.accept_remote("peer", &clip(u64::MAX, "theirs")) {
        RemoteDecision::Applied { rev } => rev,
        other => panic!("a valid item still applies, whatever it claims: {other:?}"),
    };

    // The arithmetic that used to overflow: the copy straight after the wild claim.
    eyes.set_text("mine");
    let sent = st
        .note_local_change()
        .expect("a local copy after a wild claim is still sent");
    assert!(
        sent.rev > adopted,
        "rev {} must clear the {adopted} adopted above, rather than wrap towards \
         zero and make this device the oldest thing in the session",
        sent.rev
    );
    assert!(
        adopted < u64::MAX,
        "the claimed revision is clamped on the way in, not adopted whole: {adopted}"
    );
    assert!(
        sent.rev < u64::MAX,
        "and the clock leaves headroom, so the next copy is an ordinary addition"
    );

    // The refused path is equally harmless: a wild claim carried by an item this
    // device refuses cannot strand the clock either, because a refusal still raises
    // a bounded floor.
    let mut boastful = clip(u64::MAX, "an image");
    boastful.kind = "image/png".into();
    assert_eq!(
        RemoteDecision::RefusedKind,
        st.accept_remote("peer", &boastful),
        "and the refusal is still a refusal"
    );
    eyes.set_text("mine again");
    let again = st
        .note_local_change()
        .expect("a copy after a refused wild claim is still sent");
    assert!(
        again.rev > sent.rev,
        "the clock keeps rising rather than sticking: {} then {}",
        sent.rev,
        again.rev
    );

    assert_eq!(
        vec![("theirs".to_string(), "me".to_string())],
        eyes.writes(),
        "the wild claim applied once, and the refused one wrote nothing"
    );
    assert_eq!(Some("mine again"), eyes.text().as_deref());
}

/// Defence two, first half: with the marker gone, the revision rule alone still
/// refuses the same item. `accept_remote` never looks at the marker, so a replay
/// that defence one would have caught is caught twice over — and the tie-break is
/// strict, which is what makes a redelivery from the device we already follow lose
/// on sight rather than by luck.
#[test]
fn the_revision_rule_stops_a_replay_with_the_marker_stripped() {
    let (bridge, eyes) = fake();
    let mut st = ClipboardState::new("me", bridge);
    st.set_enabled(true);
    assert_eq!(
        RemoteDecision::Applied { rev: 9 },
        st.accept_remote("peer", &clip(9, "current"))
    );
    eyes.clear_marker();
    assert_eq!(
        None,
        eyes.marker(),
        "the item is still here, the claim is not"
    );
    let before = eyes.writes();
    assert_eq!(
        RemoteDecision::SkippedStale,
        st.accept_remote("peer", &clip(9, "current")),
        "the same revision from the same peer cannot win twice"
    );
    assert_eq!(
        before,
        eyes.writes(),
        "an inert replay must not touch the clipboard"
    );
}

/// Defence two, second half: a marker-stripped echo really does go back out — the
/// marker was the only gate that could stop it at the source — and the loop dies at
/// the far end instead, because the peer already holds exactly those bytes. One
/// redundant transmission, no second write, nothing to send on from there.
#[test]
fn a_stripped_marker_echoes_once_and_dies_at_the_peer() {
    let (b1, e1) = fake();
    let (b2, e2) = fake();
    let mut a = ClipboardState::new("aaa", b1);
    let mut b = ClipboardState::new("bbb", b2);
    a.set_enabled(true);
    b.set_enabled(true);

    e1.set_text("mine");
    let first = a.note_local_change().unwrap();
    assert_eq!(
        RemoteDecision::Applied { rev: 1 },
        b.accept_remote("aaa", &first)
    );
    assert_eq!(Some("mine"), e2.text().as_deref());

    // Something rewrote b's clipboard and dropped the marker, leaving the text a
    // sent. b now has nothing but the content to decide with.
    e2.clear_marker();
    let echo = b
        .note_local_change()
        .expect("without the marker, b does re-send once");
    assert_eq!("mine", echo.text);
    assert!(
        echo.rev > first.rev,
        "and it carries a higher revision than the original"
    );

    // Which is exactly why the receiver decides on the digest it computes itself.
    assert_eq!(
        RemoteDecision::SkippedDuplicate,
        a.accept_remote("bbb", &echo)
    );
    assert!(
        e1.writes().is_empty(),
        "a never writes the echo to its clipboard"
    );
    assert_eq!(Some("mine"), e1.text().as_deref());
    assert_eq!(
        None,
        a.note_local_change(),
        "and a has nothing to send back"
    );
}

/// The snake-case name the shared vectors use for a decision. A `match` with no
/// A decision variant's wire string name, derived directly from `RemoteDecision::wire_name`.
fn decision_name(d: &RemoteDecision) -> &'static str {
    d.wire_name()
}

/// The clauses the vector harness reads, at each level of a vector, and nothing
/// else. Item 4: `if let Some(_)` cannot tell "absent" from "spelled wrongly", so a
/// clause nobody reads has to fail the run rather than pass it quietly — a rule that
/// is in the file and not in a harness is exactly a rule that is not tested. Task 5's
/// Kotlin harness understands this same list, key for key, and nothing more.
const VECTOR_KEYS: &[&str] = &[
    "name", "me", "enabled", "held", "from", "incoming", "want", "then",
];
const HELD_KEYS: &[&str] = &["owner", "rev", "text"];
const INCOMING_KEYS: &[&str] = &["rev", "text", "kind", "bytes", "sensitive"];
const THEN_KEYS: &[&str] = &["enable", "copy"];

/// The text an `incoming` clause carries when it does not say: a clip that no rule in
/// this file has any reason to refuse, so a vector about `kind`, `bytes` or
/// `sensitive` states only the one field it is about.
const DEFAULT_INCOMING_TEXT: &str = "theirs";

/// Fail closed on a clause this harness does not read, rather than skip it.
fn assert_only_keys(obj: &serde_json::Value, allowed: &[&str], context: &str) {
    let map = obj
        .as_object()
        .unwrap_or_else(|| panic!("{context} must be an object"));
    for key in map.keys() {
        assert!(
            allowed.contains(&key.as_str()),
            "{context}: `{key}` is a clause the Rust harness does not read, so \
             nothing in either language would assert it. Keys understood here: \
             {allowed:?}"
        );
    }
}

/// The readers below exist so that a missing or mistyped clause names the vector it
/// came from. A bare `unwrap()` on the `Null` that indexing a missing key returns
/// says only "panicked at the harness line", which is how a contract file ends up
/// reading as a bug in the test rather than in itself. A clause that is present with
/// the wrong type is the same class of failure, so it panics too rather than reading
/// as absent.
fn req_str(obj: &serde_json::Value, key: &str, context: &str) -> String {
    let value = obj
        .get(key)
        .unwrap_or_else(|| panic!("{context}: `{key}` is required"));
    value
        .as_str()
        .unwrap_or_else(|| panic!("{context}: `{key}` is a string, found {value}"))
        .to_string()
}

fn req_u64(obj: &serde_json::Value, key: &str, context: &str) -> u64 {
    let value = obj
        .get(key)
        .unwrap_or_else(|| panic!("{context}: `{key}` is required"));
    let n = value
        .as_u64()
        .unwrap_or_else(|| panic!("{context}: `{key}` is a non-negative integer within signed 64-bit range, found {value}"));
    if n > i64::MAX as u64 {
        panic!("{context}: `{key}` must be within signed 64-bit range (<= i64::MAX), found {n}");
    }
    n
}

fn req_bool(obj: &serde_json::Value, key: &str, context: &str) -> bool {
    let value = obj
        .get(key)
        .unwrap_or_else(|| panic!("{context}: `{key}` is required"));
    value
        .as_bool()
        .unwrap_or_else(|| panic!("{context}: `{key}` is a bool, found {value}"))
}

fn opt_str(obj: &serde_json::Value, key: &str, context: &str) -> Option<String> {
    obj.get(key).map(|value| {
        value
            .as_str()
            .unwrap_or_else(|| panic!("{context}: `{key}` is a string when present, found {value}"))
            .to_string()
    })
}

fn opt_u64(obj: &serde_json::Value, key: &str, context: &str) -> Option<u64> {
    obj.get(key).map(|value| {
        let n = value.as_u64().unwrap_or_else(|| {
            panic!("{context}: `{key}` is a non-negative integer within signed 64-bit range when present, found {value}")
        });
        if n > i64::MAX as u64 {
            panic!("{context}: `{key}` must be within signed 64-bit range (<= i64::MAX), found {n}");
        }
        n
    })
}

fn opt_bool(obj: &serde_json::Value, key: &str, context: &str) -> Option<bool> {
    obj.get(key).map(|value| {
        value
            .as_bool()
            .unwrap_or_else(|| panic!("{context}: `{key}` is a bool when present, found {value}"))
    })
}

/// An `incoming` clause as a payload. `rev` is required; `text`, `kind`, `bytes` and
/// `sensitive` are overrides applied *instead of* what a well-formed item carries, so
/// an absent one means today's behaviour exactly — kind `"text"`, a byte count taken
/// from the text, `sensitive` false, and the text the vector names.
///
/// Without them the schema could only ever describe an item that passes every content
/// gate, which is to say the four gates the vectors exist to pin could not be put in
/// the contract at all, and `skipped_duplicate` could not be put in it either.
///
/// The digest is deliberately not an override. It is what the second defence decides
/// on, it is computed from the text here exactly as the module computes it from the
/// text there, and a vector able to state a digest independently of the text it
/// describes would be describing a payload no sender ever builds — including the one
/// that hides a deleted digest check.
fn incoming_item(v: &serde_json::Value, context: &str) -> ClipboardSetPayload {
    let text = opt_str(v, "text", context).unwrap_or_else(|| DEFAULT_INCOMING_TEXT.to_string());
    let sha256 = sha256_hex(text.as_bytes());
    let bytes = opt_u64(v, "bytes", context).unwrap_or(text.len() as u64);
    ClipboardSetPayload {
        rev: req_u64(v, "rev", context),
        kind: opt_str(v, "kind", context).unwrap_or_else(|| "text".to_string()),
        text,
        sha256,
        bytes,
        sensitive: opt_bool(v, "sensitive", context).unwrap_or(false),
    }
}

/// How a failure names a vector: by the `name` it carries when it carries a readable
/// one, and by its position when it does not, so the first message about a broken
/// vector is never itself unreadable.
fn vector_label(v: &serde_json::Value, index: usize) -> String {
    match v.get("name").and_then(|n| n.as_str()) {
        Some(name) => format!("vector `{name}`"),
        None => format!("vector #{index}"),
    }
}

/// The rule is written twice, once per platform, exactly as the migrations are.
/// These vectors are what stop the two engines from disagreeing quietly, so each one
/// is read twice: the decision it names, and the content that decision claims.
/// `tie-goes-to-lower-id` and `tie-wins-for-lower-id` are the same incoming revision
/// seen from opposite sides — that pair is the entire convergence claim, and no
/// wall-clock value is anywhere in either half of it. A vector may also carry a
/// `then` step, the sequence the single calls above cannot express; both languages
/// must walk it, or the sequence rule is prose.
#[test]
fn the_resolution_vectors_are_the_rule() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/clipboard.json",
    ))
    .expect("protocol/vectors/clipboard.json");
    let doc: serde_json::Value =
        serde_json::from_str(&raw).expect("protocol/vectors/clipboard.json is valid JSON");
    let vectors = doc
        .get("resolution")
        .and_then(|v| v.as_array())
        .expect("`resolution` is an array");
    assert!(
        !vectors.is_empty(),
        "the resolution vectors are the contract"
    );

    let mut decisions_seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for (index, v) in vectors.iter().enumerate() {
        let context = vector_label(v, index);
        assert_only_keys(v, VECTOR_KEYS, &context);
        req_str(v, "name", &context);

        let (bridge, eyes) = fake();
        let mut st = ClipboardState::new(&req_str(v, "me", &context), bridge);
        st.set_enabled(req_bool(v, "enabled", &context));

        // `held` is reached through the public rules rather than a test-only
        // mutator, so a vector can only assert about a state a device can be in.
        let mut expect: Option<String> = None;
        if let Some(h) = v.get("held") {
            let at = format!("{context} `held`");
            assert_only_keys(h, HELD_KEYS, &at);
            let seeded_text = req_str(h, "text", &at);
            let seeded = st.accept_remote(
                &req_str(h, "owner", &at),
                &clip(req_u64(h, "rev", &at), &seeded_text),
            );
            assert_eq!(
                "applied",
                decision_name(&seeded),
                "{context} cannot reach its own premise"
            );
            expect = Some(seeded_text);
        }

        let at = format!("{context} `incoming`");
        let incoming = v
            .get("incoming")
            .unwrap_or_else(|| panic!("{context}: `incoming` is required"));
        assert_only_keys(incoming, INCOMING_KEYS, &at);
        let item = incoming_item(incoming, &at);
        let from = req_str(v, "from", &context);
        let want = req_str(v, "want", &context);

        let writes_before = eyes.writes().len();
        let got = st.accept_remote(&from, &item);
        let decided = decision_name(&got);
        assert_eq!(want, decided, "{context}");
        decisions_seen.insert(decided.to_string());

        // A decision is worth its name only if the clipboard matches it: `applied`
        // writes and no other answer may, so a language can neither report a skip
        // while overwriting the user's clip nor report `applied` while leaving it
        // alone. This is what makes `skipped_duplicate` the vector it has to be — the
        // same bytes at a newer revision win on the revision and lose on the digest,
        // and the only acceptable outcome is that nothing is written. Delete the
        // digest check and that vector fails on the decision *and* on the write.
        let wrote = eyes.writes().len() - writes_before;
        if want == "applied" {
            expect = Some(item.text.clone());
            assert_eq!(1, wrote, "{context} answers applied but wrote nothing");
        } else {
            assert_eq!(
                0, wrote,
                "{context} answers {want} yet still wrote to the clipboard"
            );
        }
        assert_eq!(
            expect,
            eyes.text(),
            "{context} does not hold what it decided"
        );

        // An optional fourth step, which is the only way a vector can pin a rule
        // about *sequence*: what a device sends afterwards has to clear the revision
        // it saw on the way in, even for an item it refused. `rev` is deliberately
        // taken from the incoming item rather than written into the vector, so an
        // implementation cannot pass by lowering the number it is compared against.
        if let Some(then) = v.get("then") {
            let at = format!("{context} `then`");
            assert_only_keys(then, THEN_KEYS, &at);
            st.set_enabled(req_bool(then, "enable", &at));
            let copied = req_str(then, "copy", &at);
            eyes.set_text(&copied);
            let sent = st
                .note_local_change()
                .unwrap_or_else(|| panic!("{at}: the copy after `then` is sent"));
            assert_eq!(copied, sent.text, "{context} sends other text");
            assert_eq!("text", sent.kind, "{context} sends another kind");
            assert!(
                sent.rev > item.rev,
                "{context}: rev {} must clear the {} seen on the way in",
                sent.rev,
                item.rev
            );
            assert_eq!(
                Some(copied.as_str()),
                eyes.text().as_deref(),
                "{context}: the copy that was sent is still the local item"
            );
        }
    }

    // Coverage: the vectors must produce every decision the enum defines.
    // Derived directly from RemoteDecision::ALL_VARIANTS, matching Kotlin's
    // `RemoteDecision.values().map { it.wireName() }.toSet()`.
    let every_decision: std::collections::BTreeSet<String> = RemoteDecision::ALL_VARIANTS
        .iter()
        .map(|d| d.wire_name().to_string())
        .collect();
    assert_eq!(
        every_decision, decisions_seen,
        "the resolution vectors must produce every decision the rule has"
    );
}

/// The wire gate, pinned from the same file the Kotlin harness reads. `classify` is
/// what the live receive path runs before anything is logged or emitted, so a
/// divergence here is a divergence in what the two platforms publish for one frame.
/// The under-declared oversized body is the case the independent review found: Rust
/// once measured only the claim, Kotlin measured the body too.
#[test]
fn the_classification_vectors_are_the_wire_gate() {
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/vectors/clipboard.json",
        ))
        .unwrap(),
    )
    .unwrap();
    let rows = doc
        .get("classification")
        .and_then(|v| v.as_array())
        .expect("the vector file must carry a classification section");
    assert!(!rows.is_empty(), "classification must not be empty");
    for row in rows {
        let name = req_str(row, "name", "classification");
        assert_only_keys(row, &["name", "payload", "want"], &name);
        let payload = row.get("payload").expect("payload required");
        assert_only_keys(
            payload,
            &["rev", "kind", "text", "sha256", "bytes", "sensitive"],
            &format!("{name}.payload"),
        );
        let p: ClipboardSetPayload = serde_json::from_value(payload.clone())
            .unwrap_or_else(|e| panic!("{name}: payload is not a ClipboardSetPayload: {e}"));
        let want = req_str(row, "want", &name);
        let got = match classify_clip_receive(0, "sess", "peer", &p) {
            ClipReceive::Publish { rev, sha256, bytes, sensitive } => {
                assert_eq!(p.rev, rev, "{name} publishes another revision");
                assert_eq!(p.sha256, sha256, "{name} publishes another digest");
                assert_eq!(p.bytes, bytes, "{name} publishes another count");
                assert_eq!(p.sensitive, sensitive, "{name} publishes another marking");
                "publish".to_string()
            }
            ClipReceive::Refused { line } => {
                assert!(!line.contains('\n'), "{name}: one payload, one line");
                if line.contains("reason=bad_digest") {
                    assert!(line.contains("sha=-"), "{name}: a bad digest is not echoed");
                    "refused_bad_digest".to_string()
                } else if line.contains("reason=too_large") {
                    "refused_too_large".to_string()
                } else {
                    panic!("{name}: unrecognised refusal line: {line}");
                }
            }
        };
        assert_eq!(want, got, "{name}");
    }
}

/// Parser parity, from the same file the Kotlin harness reads. serde rejects a
/// negative count, a wrong-typed `sensitive` and a missing required field; the
/// Kotlin parser must refuse exactly the same frames rather than coercing them
/// into valid clipboard updates. Both also refuse a revision or count above the
/// signed 64-bit range, so neither platform applies what the other calls malformed.
#[test]
fn the_parse_vectors_are_serde_strictness() {
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../protocol/vectors/clipboard.json",
        ))
        .unwrap(),
    )
    .unwrap();
    let rows = doc
        .get("parse")
        .and_then(|v| v.as_array())
        .expect("the vector file must carry a parse section");
    assert!(!rows.is_empty(), "parse must not be empty");
    for row in rows {
        let name = req_str(row, "name", "parse");
        assert_only_keys(row, &["name", "payload", "want"], &name);
        let payload = row.get("payload").expect("payload required");
        let want = req_str(row, "want", &name);
        let parsed = parse_clipboard_receive(payload);
        if want == "malformed" {
            assert!(
                parsed.is_none(),
                "{name} must be refused, not coerced into {parsed:?}"
            );
        } else {
            let p = parsed.unwrap_or_else(|| panic!("{name} must parse"));
            let pm = payload.as_object().expect("payload must be an object");
            let expected_rev = pm.get("rev").and_then(|v| v.as_u64()).expect("rev");
            let expected_bytes = pm.get("bytes").and_then(|v| v.as_u64()).expect("bytes");
            let expected_sensitive = pm
                .get("sensitive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            assert_eq!(expected_rev, p.rev, "{name} revision");
            assert_eq!(expected_bytes, p.bytes, "{name} count");
            assert_eq!(expected_sensitive, p.sensitive, "{name} marking");
        }
    }
}

/// Verify that `RemoteDecision::ALL_VARIANTS` covers every enum variant exhaustively.
#[test]
fn all_variants_covers_every_variant() {
    assert_eq!(8, RemoteDecision::ALL_VARIANTS.len());
    for d in RemoteDecision::ALL_VARIANTS {
        match d {
            RemoteDecision::Applied { .. } => assert_eq!("applied", d.wire_name()),
            RemoteDecision::SkippedDuplicate => assert_eq!("skipped_duplicate", d.wire_name()),
            RemoteDecision::SkippedDisabled => assert_eq!("skipped_disabled", d.wire_name()),
            RemoteDecision::SkippedStale => assert_eq!("skipped_stale", d.wire_name()),
            RemoteDecision::SkippedSensitive => assert_eq!("skipped_sensitive", d.wire_name()),
            RemoteDecision::RefusedKind => assert_eq!("refused_kind", d.wire_name()),
            RemoteDecision::RefusedTooLarge => assert_eq!("refused_too_large", d.wire_name()),
            RemoteDecision::RefusedEmpty => assert_eq!("refused_empty", d.wire_name()),
        }
    }
}

/// Parity test: the vector numeric parser rejects negative numbers and values
/// above signed 64-bit max (i64::MAX), matching Kotlin's `num(v)` boundary rules.
#[test]
fn vector_reader_numeric_parity_rejects_out_of_range_and_negative() {
    let obj = serde_json::json!({
        "zero": 0,
        "one": 1,
        "max": i64::MAX as u64,
        "negative": -1,
        "above_i64": 9223372036854775808u64,
        "u64_max": u64::MAX,
        "str": "10",
    });
    assert_eq!(0, req_u64(&obj, "zero", "test"));
    assert_eq!(1, req_u64(&obj, "one", "test"));
    assert_eq!(i64::MAX as u64, req_u64(&obj, "max", "test"));

    let neg = std::panic::catch_unwind(|| req_u64(&obj, "negative", "test"));
    assert!(neg.is_err(), "negative numbers must be rejected");

    let above = std::panic::catch_unwind(|| req_u64(&obj, "above_i64", "test"));
    assert!(above.is_err(), "values above i64::MAX must be rejected");

    let u64max = std::panic::catch_unwind(|| req_u64(&obj, "u64_max", "test"));
    assert!(u64max.is_err(), "u64::MAX must be rejected");

    let not_num = std::panic::catch_unwind(|| req_u64(&obj, "str", "test"));
    assert!(not_num.is_err(), "string must be rejected");
}
