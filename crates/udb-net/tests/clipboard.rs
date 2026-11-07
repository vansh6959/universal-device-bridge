//! The clipboard sync rules, decided against a fake bridge. No `ClipboardManager`,
//! no Win32, no socket, no tokio: every rule a real device applies is applied here
//! first, so that the two platforms can be held to one answer before either of them
//! can touch a clipboard.

use std::sync::{Arc, Mutex};

use udb_net::clipboard::{
    clip_log_line, ClipboardBridge, ClipboardState, RemoteDecision, CLIPBOARD_TEXT_MAX,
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
/// wildcard on purpose: a decision added to the enum without a name here fails to
/// compile instead of passing a vector by accident.
fn decision_name(d: &RemoteDecision) -> &'static str {
    match d {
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
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let vectors = doc["resolution"]
        .as_array()
        .expect("`resolution` is an array");
    assert!(
        !vectors.is_empty(),
        "the resolution vectors are the contract"
    );

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let (bridge, eyes) = fake();
        let mut st = ClipboardState::new(v["me"].as_str().unwrap(), bridge);
        st.set_enabled(v["enabled"].as_bool().unwrap());

        // `held` is reached through the public rules rather than a test-only
        // mutator, so a vector can only assert about a state a device can be in.
        let mut expect: Option<String> = None;
        if let Some(h) = v.get("held") {
            let text = h["text"].as_str().unwrap();
            let seeded = st.accept_remote(
                h["owner"].as_str().unwrap(),
                &clip(h["rev"].as_u64().unwrap(), text),
            );
            assert_eq!(
                "applied",
                decision_name(&seeded),
                "vector {name} cannot reach its own premise"
            );
            expect = Some(text.to_string());
        }

        let incoming = &v["incoming"];
        let text = incoming["text"].as_str().unwrap();
        let rev = incoming["rev"].as_u64().unwrap();
        let got = st.accept_remote(v["from"].as_str().unwrap(), &clip(rev, text));
        let want = v["want"].as_str().unwrap();
        assert_eq!(want, decision_name(&got), "vector {name}");
        if want == "applied" {
            expect = Some(text.to_string());
        }
        assert_eq!(
            expect,
            eyes.text(),
            "vector {name} does not hold what it decided"
        );

        // An optional fourth step, which is the only way a vector can pin a rule
        // about *sequence*: what a device sends afterwards has to clear the revision
        // it saw on the way in, even for an item it refused. `rev` is deliberately
        // taken from the incoming item rather than written into the vector, so an
        // implementation cannot pass by lowering the number it is compared against.
        if let Some(then) = v.get("then") {
            st.set_enabled(then["enable"].as_bool().unwrap());
            let copied = then["copy"].as_str().unwrap();
            eyes.set_text(copied);
            let sent = st
                .note_local_change()
                .unwrap_or_else(|| panic!("vector {name}: the copy after `then` is sent"));
            assert_eq!(copied, sent.text, "vector {name} sends other text");
            assert_eq!("text", sent.kind, "vector {name} sends another kind");
            assert!(
                sent.rev > rev,
                "vector {name}: rev {} must clear the {rev} seen on the way in",
                sent.rev
            );
            assert_eq!(
                Some(copied),
                eyes.text().as_deref(),
                "vector {name}: the copy that was sent is still the local item"
            );
        }
    }
}
