//! The UDB pairing state machine, run identically by both roles.
//!
//! Wire order. `A` = claimant (scanned the QR, SPAKE2+ prover), `B` = verifier
//! (showed the QR, holds the verifier record). Every frame is folded into the
//! SPAKE2+ transcript tagged by its sender, so user consent is bound into the
//! key agreement and cannot be stripped or forged by a man in the middle.
//!
//! ```text
//!  1. A -> B  pair_begin
//!  2. B -> A  identity_offer
//!  3. A -> B  identity_offer
//!  4. B -> A  pair_approve     B's local user approved
//!  5. A -> B  pair_approve     A's local user approved
//!  6. A -> B  pair_challenge   SPAKE2+ shareP
//!  7. B -> A  pair_response    SPAKE2+ shareV + confirmV
//!  8. A -> B  pair_confirm     confirmP
//!  9. A -> B  identity_auth    Ed25519 over the binding blob
//! 10. B -> A  identity_auth
//! 11. B -> A  session_open
//! 12. A -> B  session_ready
//! ```
//!
//! Each side accepts one message type per phase, in that order; anything else is
//! an invalid transition and the run fails. `pair_reject`, `auth_failure` and
//! `disconnect` are accepted in any phase and end it. Consent can arrive before
//! or after the peer's message that gates it, so the engine holds one pending
//! input per role instead of assuming an ordering on local events. Nothing about
//! a peer is trusted before its `identity_auth` verifies.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::sync::Arc;
use udb_core::identity::KeyPair;
use udb_core::store::{DeviceRecord, PairingAudit, Store, TrustStatus};
use udb_pair::{Claimant, PairedKeys, VerifierRecord, VerifierRun};
use udb_proto::messages::{
    AuthFailurePayload, DisconnectPayload, IdentityAuthPayload, IdentityOfferPayload,
    PairApprovePayload, PairBeginPayload, PairChallengePayload, PairConfirmPayload,
    PairRejectPayload, PairResponsePayload, Platform, SessionOpenPayload, SessionReadyPayload,
};
use udb_proto::pairing::{binding_blob, PairRole, Transcript};
use udb_proto::{Envelope, MessageType, PROTOCOL_VERSION};

use crate::error::{NetError, Result};
use crate::runtime::HEARTBEAT_INTERVAL_MS;

/// Label handed to the TLS exporter; both peers must use it verbatim.
pub const EXPORTER_LABEL: &str = "EXPORTER-udb-pair/v1";
/// Shortest protocol version this engine will pair with.
pub const MIN_SUPPORTED_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Scanned the QR; SPAKE2+ prover.
    Claimant,
    /// Showed the QR; SPAKE2+ verifier.
    Verifier,
}

impl Role {
    pub fn pair_role(self) -> PairRole {
        match self {
            Role::Claimant => PairRole::Initiator,
            Role::Verifier => PairRole::Responder,
        }
    }
}

/// Local material the engine needs before it can speak.
pub struct LocalMaterial {
    pub identity_pubkey: Vec<u8>,
    pub name: String,
    pub platform: Platform,
    /// Our CA DER: the pin we offer, and require on every later session.
    pub ca_cert_der: Vec<u8>,
    pub capabilities: Vec<String>,
    /// The QR pairing secret. Never persisted, never logged.
    pub pairing_secret: Vec<u8>,
    pub sid: String,
    /// TLS exporter output for this connection (channel binding). Must be
    /// non-empty: it is what ties the offered pin to the handshake we are in.
    pub channel_binding: Vec<u8>,
    pub now: u64,
    /// Verifier only: when the published offer dies.
    pub expires_at: u64,
}

/// What the peer claims to be, shown to the user for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub device_id: String,
    pub name: String,
    pub platform: Platform,
    pub capabilities: Vec<String>,
    pub protocol_version: u16,
}

/// A finished pairing: the peer row to persist plus proof of the crypto run.
#[derive(Debug, Clone)]
pub struct PairedOutcome {
    pub peer: DeviceRecord,
    pub session_id: String,
    pub audit_fingerprint: String,
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Default)]
pub struct Step {
    pub send: Vec<Envelope>,
    /// The local user must approve before this side can continue.
    pub awaiting_user: bool,
    pub complete: Option<PairedOutcome>,
    /// Coarse failure code, safe to log and to put on the wire.
    pub failed: Option<String>,
    pub rejected: bool,
}

impl Step {
    fn sends(send: Vec<Envelope>) -> Self {
        Self { send, ..Default::default() }
    }
    fn fail(code: impl Into<String>) -> Self {
        Self {
            failed: Some(code.into()),
            ..Default::default()
        }
    }
    fn waiting() -> Self {
        Self {
            awaiting_user: true,
            ..Default::default()
        }
    }
    fn waiting_with(send: Vec<Envelope>) -> Self {
        Self {
            send,
            awaiting_user: true,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Start,
    /// B waits for pair_begin.
    AwaitBegin,
    /// A waits for B's identity_offer.
    AwaitOffer,
    /// B waits for A's identity_offer.
    AwaitPeerOffer,
    /// A waits for B's pair_approve.
    AwaitPeerApprove,
    /// B waits for A's pair_approve.
    AwaitPeerApproveB,
    /// B waits for A's pair_challenge.
    AwaitChallenge,
    /// A waits for B's pair_response.
    AwaitResponse,
    /// B waits for A's pair_confirm.
    AwaitConfirm,
    /// Both wait for the peer's identity_auth.
    AwaitIdentityAuth,
    /// A waits for session_open.
    AwaitSessionOpen,
    /// B waits for session_ready.
    AwaitSessionReady,
    Done,
    Failed,
}

impl Phase {
    /// Stable short name for diagnostics and the UI. These strings are part of
    /// what an app reports when a pairing stops, so they must not drift with the
    /// enum's Debug form.
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Start => "start",
            Phase::AwaitBegin => "await_begin",
            Phase::AwaitOffer => "await_offer",
            Phase::AwaitPeerOffer => "await_peer_offer",
            Phase::AwaitPeerApprove => "await_peer_approve",
            Phase::AwaitPeerApproveB => "await_peer_approve_b",
            Phase::AwaitChallenge => "await_challenge",
            Phase::AwaitResponse => "await_response",
            Phase::AwaitConfirm => "await_confirm",
            Phase::AwaitIdentityAuth => "await_identity_auth",
            Phase::AwaitSessionOpen => "await_session_open",
            Phase::AwaitSessionReady => "await_session_ready",
            Phase::Done => "done",
            Phase::Failed => "failed",
        }
    }
}

/// One pairing run.
pub struct PairEngine {
    role: Role,
    local: LocalMaterial,
    keypair: Arc<KeyPair>,
    phase: Phase,
    transcript: Transcript,
    /// Frames that form the SPAKE2+ context, excluding the ephemeral shares.
    consent_transcript: Transcript,
    /// The SPAKE2+ context, computed once and never again, so that every later
    /// use of it (key agreement, identity blob, audit) sees identical bytes on
    /// both peers even though each side signs at a different moment.
    frozen_ctx: Option<Vec<u8>>,
    peer_offer: Option<IdentityOfferPayload>,
    own_approved: bool,
    peer_approved: bool,
    approve_sent: bool,
    record: Option<VerifierRecord>,
    run: Option<VerifierRun>,
    claimant: Option<Claimant>,
    keys: Option<PairedKeys>,
    session_id: String,
}

impl PairEngine {
    pub fn claimant(local: LocalMaterial, keypair: Arc<KeyPair>) -> Self {
        Self::new(Role::Claimant, local, keypair)
    }

    /// The verifier derives its SPAKE2+ record from the QR secret and keeps it
    /// in memory only for this run.
    pub fn verifier(local: LocalMaterial, keypair: Arc<KeyPair>) -> Result<Self> {
        let record = VerifierRecord::from_password(&local.pairing_secret)?;
        let mut e = Self::new(Role::Verifier, local, keypair);
        e.record = Some(record);
        Ok(e)
    }

    fn new(role: Role, local: LocalMaterial, keypair: Arc<KeyPair>) -> Self {
        let phase = match role {
            Role::Claimant => Phase::Start,
            Role::Verifier => Phase::AwaitBegin,
        };
        Self {
            role,
            local,
            keypair,
            phase,
            transcript: Transcript::new(),
            consent_transcript: Transcript::new(),
            frozen_ctx: None,
            peer_offer: None,
            own_approved: false,
            peer_approved: false,
            approve_sent: false,
            record: None,
            run: None,
            claimant: None,
            keys: None,
            session_id: String::new(),
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The pairing session id this run is bound to. Already published in the QR
    /// code, so it identifies nothing secret.
    pub fn sid(&self) -> &str {
        &self.local.sid
    }

    /// The phase this engine sits in, as a stable short name for diagnostics.
    pub fn phase_name(&self) -> &'static str {
        self.phase.name()
    }

    pub fn peer_info(&self) -> Option<PeerInfo> {
        self.peer_offer.as_ref().map(|o| PeerInfo {
            device_id: o.device_id.clone(),
            name: o.name.clone(),
            platform: o.platform,
            capabilities: o.capabilities.clone(),
            protocol_version: o.protocol_version,
        })
    }

    /// True once both users have approved and the crypto has confirmed.
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    // ---------- transcript plumbing ----------

    fn note(&mut self, e: &Envelope, from_peer: bool) -> Result<()> {
        let bytes = e.encode_bytes()?;
        let tag = if from_peer {
            match self.role {
                Role::Claimant => PairRole::Responder,
                Role::Verifier => PairRole::Initiator,
            }
        } else {
            self.role.pair_role()
        };
        self.transcript.push_frame(tag, &bytes);
        // The SPAKE2+ context must be identical on both sides at the moment the
        // shares are computed, and each side adds its own share before the other
        // can see it. So the context is frozen over the consent frames only:
        // pair_begin, both identity_offers and both pair_approves. The random
        // shares themselves are folded in by SPAKE2+ (RFC 9383 T), and
        // everything after them is authenticated by the identity signatures.
        if !matches!(
            e.kind,
            MessageType::PairChallenge | MessageType::PairResponse
        ) {
            self.consent_transcript.push_frame(tag, &bytes);
        }
        Ok(())
    }

    /// (claimant pubkey, verifier pubkey), always in that order.
    fn bound_ids(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let offer = self
            .peer_offer
            .as_ref()
            .ok_or_else(|| NetError::State("peer identity not known yet".into()))?;
        let peer = decode_b64(&offer.identity_pubkey_b64)?;
        let own = self.local.identity_pubkey.clone();
        Ok(match self.role {
            Role::Claimant => (own, peer),
            Role::Verifier => (peer, own),
        })
    }

    /// The SPAKE2+ `context`: the consent transcript, the TLS channel binding
    /// and both long-lived identity keys.
    fn context(&mut self) -> Result<Vec<u8>> {
        if let Some(ctx) = &self.frozen_ctx {
            return Ok(ctx.clone());
        }
        let (pk_a, pk_b) = self.bound_ids()?;
        let h = self
            .consent_transcript
            .hash(&self.local.channel_binding, &pk_a, &pk_b);
        let mut ctx = Vec::with_capacity(32 + pk_a.len() + pk_b.len() + EXPORTER_LABEL.len());
        ctx.extend_from_slice(h.as_slice());
        ctx.extend_from_slice(&pk_a);
        ctx.extend_from_slice(&pk_b);
        ctx.extend_from_slice(EXPORTER_LABEL.as_bytes());
        self.frozen_ctx = Some(ctx.clone());
        Ok(ctx)
    }

    /// SHA-256 over the consent context plus `K_shared`. Both sides can compute
    /// it, and only a peer holding the negotiated key can.
    fn consent_hash(&mut self) -> Result<[u8; 32]> {
        let ctx = self.context()?;
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| NetError::State("pairing keys not established".into()))?;
        // The hash itself lives in udb-pair so the Android FFI path computes
        // exactly this and cannot drift.
        Ok(keys.consent_hash(&ctx))
    }

    // ---------- message builders ----------

    fn identity_offer(&self) -> Result<Envelope> {
        envelope(
            MessageType::IdentityOffer,
            "identity_offer",
            self.local.now,
            &IdentityOfferPayload {
                device_id: hex::encode(&self.local.identity_pubkey),
                identity_pubkey_b64: B64.encode(&self.local.identity_pubkey),
                ca_cert_b64: B64.encode(&self.local.ca_cert_der),
                ca_cert_sha256: sha256_hex(&self.local.ca_cert_der),
                name: self.local.name.clone(),
                platform: self.local.platform,
                protocol_version: PROTOCOL_VERSION,
                capabilities: self.local.capabilities.clone(),
            },
        )
    }

    fn approve(&self) -> Result<Envelope> {
        envelope(
            MessageType::PairApprove,
            "pair_approve",
            self.local.now,
            &PairApprovePayload {
                sid: self.local.sid.clone(),
            },
        )
    }

    fn identity_auth(&mut self) -> Result<Envelope> {
        let blob = self.my_binding()?;
        let sig = self.keypair.sign(&blob);
        envelope(
            MessageType::IdentityAuth,
            "identity_auth",
            self.local.now,
            &IdentityAuthPayload {
                device_id: hex::encode(&self.local.identity_pubkey),
                binding_b64: B64.encode(blob),
                signature_b64: B64.encode(sig),
            },
        )
    }

    /// The blob each side signs with its Ed25519 identity key. It binds this
    /// transcript, both identities and the one-time session id, so it cannot be
    /// replayed into another pairing or attributed to another device.
    fn my_binding(&mut self) -> Result<[u8; 32]> {
        let (own, peer) = self.peer_perspective()?;
        self.binding_for(&own, &peer)
    }

    /// (our identity key, theirs).
    fn peer_perspective(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let peer = self
            .peer_offer
            .as_ref()
            .ok_or_else(|| NetError::State("no peer identity".into()))?;
        Ok((
            self.local.identity_pubkey.clone(),
            decode_b64(&peer.identity_pubkey_b64)?,
        ))
    }

    /// The blob the holder of `signer_pk` must sign. The consent hash is shared,
    /// but each side signs from its own point of view, so verifying the peer
    /// means recomputing it the other way round.
    fn binding_for(&mut self, signer_pk: &[u8], other_pk: &[u8]) -> Result<[u8; 32]> {
        let th = self.consent_hash()?;
        Ok(binding_blob(&th, signer_pk, other_pk, &self.local.sid))
    }

    // ---------- driver ----------

    /// Begin the run: A sends `pair_begin`, B waits with its offer published.
    pub fn start(&mut self) -> Result<Step> {
        match (self.role, self.phase) {
            (Role::Claimant, Phase::Start) => {
                let begin = envelope(
                    MessageType::PairBegin,
                    "pair_begin",
                    self.local.now,
                    &PairBeginPayload {
                        sid: self.local.sid.clone(),
                        name: self.local.name.clone(),
                        platform: self.local.platform,
                        min_version: MIN_SUPPORTED_VERSION,
                        max_version: PROTOCOL_VERSION,
                    },
                )?;
                self.note(&begin, false)?;
                self.phase = Phase::AwaitOffer;
                Ok(Step::sends(vec![begin]))
            }
            (Role::Verifier, Phase::AwaitBegin) => Ok(Step::default()),
            _ => Err(NetError::State("pairing already started".into())),
        }
    }

    /// The local user approved the peer we discovered.
    pub fn user_approve(&mut self) -> Result<Step> {
        if matches!(self.phase, Phase::Done | Phase::Failed) {
            return Err(NetError::State("pairing is not active".into()));
        }
        if self.peer_offer.is_none() {
            return Err(NetError::State("no peer identity to approve".into()));
        }
        self.own_approved = true;
        self.release_gated()
    }

    /// The local user refused.
    pub fn user_reject(&mut self, reason: &str) -> Result<Step> {
        let reject = envelope(
            MessageType::PairReject,
            "pair_reject",
            self.local.now,
            &PairRejectPayload {
                sid: self.local.sid.clone(),
                reason: reason.to_string(),
            },
        )?;
        self.note(&reject, false)?;
        self.phase = Phase::Failed;
        Ok(Step {
            send: vec![reject],
            rejected: true,
            ..Default::default()
        })
    }

    /// Emit whatever local consent now unlocks. Called from `user_approve` and
    /// from the arrival of the message that consent was waiting on.
    fn release_gated(&mut self) -> Result<Step> {
        match (self.role, self.phase) {
            // A: needs B's approve (msg 4) before it may send its own approve
            // and shareP.
            (Role::Claimant, Phase::AwaitPeerApprove) => {
                if !self.peer_approved {
                    return Ok(Step::waiting());
                }
                let mut send = self.send_approve()?;
                send.extend(self.emit_challenge()?);
                self.phase = Phase::AwaitResponse;
                Ok(Step::sends(send))
            }
            // B: consent releases its approve. A's approve must then arrive
            // before shareP, because A only speaks once it has seen ours.
            (Role::Verifier, Phase::AwaitChallenge) => {
                let send = self.send_approve()?;
                if send.is_empty() {
                    return Ok(Step::waiting());
                }
                self.phase = Phase::AwaitPeerApproveB;
                Ok(Step::sends(send))
            }
            _ => Ok(Step::default()),
        }
    }

    fn send_approve(&mut self) -> Result<Vec<Envelope>> {
        if self.approve_sent || !self.own_approved {
            return Ok(Vec::new());
        }
        let a = self.approve()?;
        self.note(&a, false)?;
        self.approve_sent = true;
        Ok(vec![a])
    }

    /// A: build the prover over the real transcript and send shareP.
    fn emit_challenge(&mut self) -> Result<Vec<Envelope>> {
        if self.claimant.is_some() {
            return Ok(Vec::new());
        }
        let ctx = self.context()?;
        let (pk_a, pk_b) = self.bound_ids()?;
        let claimant = Claimant::start(&self.local.pairing_secret, &ctx, &pk_a, &pk_b)?;
        let share = claimant.share().to_vec();
        self.claimant = Some(claimant);
        let e = envelope(
            MessageType::PairChallenge,
            "pair_challenge",
            self.local.now,
            &PairChallengePayload {
                sid: self.local.sid.clone(),
                x_b64: B64.encode(share),
            },
        )?;
        self.note(&e, false)?;
        Ok(vec![e])
    }

    /// Feed one received envelope.
    pub fn on_envelope(&mut self, e: &Envelope) -> Result<Step> {
        if matches!(self.phase, Phase::Done | Phase::Failed) {
            return Err(NetError::State("pairing already finished".into()));
        }
        match e.kind {
            MessageType::AuthFailure => {
                self.phase = Phase::Failed;
                return Ok(Step::fail("peer_auth_failure"));
            }
            MessageType::PairReject => {
                self.phase = Phase::Failed;
                return Ok(Step {
                    rejected: true,
                    ..Default::default()
                });
            }
            MessageType::Disconnect => {
                self.phase = Phase::Failed;
                return Ok(Step::fail("peer_disconnected"));
            }
            _ => {}
        }
        if e.v != PROTOCOL_VERSION {
            self.phase = Phase::Failed;
            return Ok(Step::fail("version_mismatch"));
        }
        let expected = expected_type(self.phase);
        if e.kind != expected {
            self.phase = Phase::Failed;
            return Err(NetError::State(format!(
                "unexpected {:?} in phase {:?}",
                e.kind, self.phase
            )));
        }
        self.note(e, true)?;

        match self.phase {
            Phase::AwaitBegin => self.on_begin(e),
            Phase::AwaitOffer => self.on_claimant_offer(e),
            Phase::AwaitPeerOffer => self.on_verifier_peer_offer(e),
            Phase::AwaitPeerApprove | Phase::AwaitPeerApproveB => self.on_peer_approve(),
            Phase::AwaitChallenge => self.on_challenge(e),
            Phase::AwaitResponse => self.on_response(e),
            Phase::AwaitConfirm => self.on_confirm(e),
            Phase::AwaitIdentityAuth => self.on_identity_auth(e),
            Phase::AwaitSessionOpen => self.on_session_open(e),
            Phase::AwaitSessionReady => self.on_session_ready(),
            Phase::Start | Phase::Done | Phase::Failed => {
                Err(NetError::State("pairing not running".into()))
            }
        }
    }

    fn on_begin(&mut self, e: &Envelope) -> Result<Step> {
        let begin: PairBeginPayload = payload(e)?;
        if begin.sid != self.local.sid {
            return Ok(Step::fail("unknown_session"));
        }
        if self.local.now > self.local.expires_at {
            return Ok(Step::fail("pairing_expired"));
        }
        if begin.max_version < MIN_SUPPORTED_VERSION || begin.min_version > PROTOCOL_VERSION {
            return Ok(Step::fail("version_mismatch"));
        }
        self.phase = Phase::AwaitPeerOffer;
        let offer = self.identity_offer()?;
        self.note(&offer, false)?;
        // Consent is requested only once A's identity_offer (message 3) tells us
        // *who* is asking; asking the user to approve an unknown device would be
        // worse than useless.
        Ok(Step::sends(vec![offer]))
    }

    /// A received B's identity_offer (message 2).
    fn on_claimant_offer(&mut self, e: &Envelope) -> Result<Step> {
        match self.validate_offer(e)? {
            Ok(()) => {}
            Err(step) => return Ok(step),
        }
        let own = self.identity_offer()?;
        self.note(&own, false)?;
        self.phase = Phase::AwaitPeerApprove;
        // A now has enough to show its user.
        Ok(Step::waiting_with(vec![own]))
    }

    /// B received A's identity_offer (message 3).
    fn on_verifier_peer_offer(&mut self, e: &Envelope) -> Result<Step> {
        match self.validate_offer(e)? {
            Ok(()) => {}
            Err(step) => return Ok(step),
        }
        self.phase = Phase::AwaitChallenge;
        Ok(Step::waiting())
    }

    fn validate_offer(&mut self, e: &Envelope) -> Result<std::result::Result<(), Step>> {
        let offer: IdentityOfferPayload = payload(e)?;
        let pk = match decode_b64(&offer.identity_pubkey_b64) {
            Ok(pk) if pk.len() == 32 => pk,
            _ => return Ok(Err(Step::fail("bad_identity"))),
        };
        // The advertised device id must be the identity key itself.
        if offer.device_id != hex::encode(&pk) {
            return Ok(Err(Step::fail("identity_mismatch")));
        }
        if offer.protocol_version < MIN_SUPPORTED_VERSION
            || offer.protocol_version > PROTOCOL_VERSION
        {
            return Ok(Err(Step::fail("version_mismatch")));
        }
        let ca = match decode_b64(&offer.ca_cert_b64) {
            Ok(ca) if !ca.is_empty() => ca,
            _ => return Ok(Err(Step::fail("bad_identity"))),
        };
        if sha256_hex(&ca) != offer.ca_cert_sha256 {
            return Ok(Err(Step::fail("pin_mismatch")));
        }
        // The pin is bound to *this* connection because the TLS exporter inside
        // `channel_binding` covers the whole handshake transcript, including the
        // certificate the peer presented. A substitute pin would change the
        // exporter, hence the SPAKE2+ context, hence the confirmation tags.
        self.peer_offer = Some(offer);
        Ok(Ok(()))
    }

    fn on_peer_approve(&mut self) -> Result<Step> {
        self.peer_approved = true;
        match self.role {
            Role::Claimant => self.release_gated(),
            // Consent exists on both sides, so shareP is the next legal frame.
            Role::Verifier => {
                self.phase = Phase::AwaitChallenge;
                Ok(Step::default())
            }
        }
    }

    fn on_challenge(&mut self, e: &Envelope) -> Result<Step> {
        let ch: PairChallengePayload = payload(e)?;
        if ch.sid != self.local.sid {
            return Ok(Step::fail("unknown_session"));
        }
        let send = self.respond_challenge(&ch)?;
        self.phase = Phase::AwaitConfirm;
        Ok(Step::sends(send))
    }

    /// B: run the verifier over shareP and answer with shareV + confirmV.
    fn respond_challenge(&mut self, ch: &PairChallengePayload) -> Result<Vec<Envelope>> {
        let share_p = decode_b64(&ch.x_b64)?;
        let ctx = self.context()?;
        let (pk_a, pk_b) = self.bound_ids()?;
        let record = self
            .record
            .as_ref()
            .ok_or_else(|| NetError::State("verifier record missing".into()))?;
        let run = VerifierRun::start(record, &share_p, &ctx, &pk_a, &pk_b)?;
        let resp = envelope(
            MessageType::PairResponse,
            "pair_response",
            self.local.now,
            &PairResponsePayload {
                sid: self.local.sid.clone(),
                y_b64: B64.encode(run.share()),
                confirm_b64: B64.encode(run.confirm()),
            },
        )?;
        self.note(&resp, false)?;
        self.run = Some(run);
        Ok(vec![resp])
    }

    fn on_response(&mut self, e: &Envelope) -> Result<Step> {
        let resp: PairResponsePayload = payload(e)?;
        if resp.sid != self.local.sid {
            return Ok(Step::fail("unknown_session"));
        }
        let share_v = decode_b64(&resp.y_b64)?;
        let confirm_v = decode_b64(&resp.confirm_b64)?;
        let claimant = self
            .claimant
            .take()
            .ok_or_else(|| NetError::State("prover not started".into()))?;
        let done = match claimant.finish(&share_v, &confirm_v) {
            Ok(d) => d,
            // The peer could not prove knowledge of the QR secret over this
            // transcript. Fail without saying which check tripped.
            Err(_) => {
                self.phase = Phase::Failed;
                return Ok(Step::fail("auth_failure"));
            }
        };
        let confirm_p = done.confirm_p.clone();
        self.keys = Some(done.keys);
        let confirm = envelope(
            MessageType::PairConfirm,
            "pair_confirm",
            self.local.now,
            &PairConfirmPayload {
                sid: self.local.sid.clone(),
                confirm_b64: B64.encode(confirm_p),
            },
        )?;
        self.note(&confirm, false)?;
        let auth = self.identity_auth()?;
        self.note(&auth, false)?;
        self.phase = Phase::AwaitIdentityAuth;
        Ok(Step::sends(vec![confirm, auth]))
    }

    fn on_confirm(&mut self, e: &Envelope) -> Result<Step> {
        let conf: PairConfirmPayload = payload(e)?;
        if conf.sid != self.local.sid {
            return Ok(Step::fail("unknown_session"));
        }
        let confirm_p = decode_b64(&conf.confirm_b64)?;
        let run = self
            .run
            .take()
            .ok_or_else(|| NetError::State("verifier run missing".into()))?;
        self.keys = Some(match run.finish(&confirm_p) {
            Ok(k) => k,
            Err(_) => {
                self.phase = Phase::Failed;
                return Ok(Step::fail("auth_failure"));
            }
        });
        self.phase = Phase::AwaitIdentityAuth;
        Ok(Step::default())
    }

    fn on_identity_auth(&mut self, e: &Envelope) -> Result<Step> {
        let auth: IdentityAuthPayload = payload(e)?;
        let peer = self
            .peer_offer
            .as_ref()
            .ok_or_else(|| NetError::State("no peer identity".into()))?;
        if auth.device_id != peer.device_id {
            self.phase = Phase::Failed;
            return Ok(Step::fail("identity_mismatch"));
        }
        let binding = decode_b64(&auth.binding_b64)?;
        let sig = decode_b64(&auth.signature_b64)?;
        let (own, peer_pk) = self.peer_perspective()?;
        let expected = self.binding_for(&peer_pk, &own)?;
        if binding.as_slice() != expected {
            self.phase = Phase::Failed;
            return Ok(Step::fail("transcript_mismatch"));
        }
        if KeyPair::verify(&peer_pk, &sig, &binding).is_err() {
            self.phase = Phase::Failed;
            return Ok(Step::fail("auth_failure"));
        }

        match self.role {
            Role::Claimant => {
                self.phase = Phase::AwaitSessionOpen;
                Ok(Step::default())
            }
            Role::Verifier => {
                let own = self.identity_auth()?;
                self.note(&own, false)?;
                let session_id = new_session_id();
                self.session_id = session_id.clone();
                let open = envelope(
                    MessageType::SessionOpen,
                    "session_open",
                    self.local.now,
                    &SessionOpenPayload {
                        session_id,
                        protocol_version: PROTOCOL_VERSION,
                        capabilities: self.local.capabilities.clone(),
                        heartbeat_interval_ms: HEARTBEAT_INTERVAL_MS,
                    },
                )?;
                self.note(&open, false)?;
                self.phase = Phase::AwaitSessionReady;
                Ok(Step::sends(vec![own, open]))
            }
        }
    }

    fn on_session_open(&mut self, e: &Envelope) -> Result<Step> {
        let open: SessionOpenPayload = payload(e)?;
        self.session_id = open.session_id.clone();
        let ready = envelope(
            MessageType::SessionReady,
            "session_ready",
            self.local.now,
            &SessionReadyPayload {
                session_id: open.session_id.clone(),
                heartbeat_interval_ms: open.heartbeat_interval_ms,
            },
        )?;
        self.note(&ready, false)?;
        self.phase = Phase::Done;
        Ok(Step {
            send: vec![ready],
            complete: Some(self.outcome(open.heartbeat_interval_ms)),
            ..Default::default()
        })
    }

    fn on_session_ready(&mut self) -> Result<Step> {
        self.phase = Phase::Done;
        Ok(Step {
            complete: Some(self.outcome(HEARTBEAT_INTERVAL_MS)),
            ..Default::default()
        })
    }

    /// The device record for the verified peer. Only meaningful once both
    /// `identity_auth` messages have verified.
    pub fn outcome(&self, heartbeat_interval_ms: u64) -> PairedOutcome {
        let peer = self
            .peer_offer
            .as_ref()
            .expect("an offer is required before Done");
        let pk = decode_b64(&peer.identity_pubkey_b64).unwrap_or_default();
        let ca = decode_b64(&peer.ca_cert_b64).unwrap_or_default();
        let th = self.frozen_ctx.clone().unwrap_or_default();
        let audit = self
            .keys
            .as_ref()
            .map(|k| k.audit_fingerprint())
            .unwrap_or_default();
        let mut rec = DeviceRecord::new(
            peer.device_id.clone(),
            peer.name.clone(),
            platform_name(peer.platform).to_string(),
            pk,
        );
        rec.trust_status = TrustStatus::Trusted;
        rec.paired = true;
        rec.first_paired_at = self.local.now as i64;
        rec.last_seen = self.local.now as i64;
        rec.last_connected_at = self.local.now as i64;
        rec.protocol_version = peer.protocol_version;
        rec.capabilities = peer.capabilities.clone();
        rec.ca_cert = Some(ca);
        rec.pin_sha256 = Some(peer.ca_cert_sha256.clone());
        rec.pairing_metadata = serde_json::json!({
            "method": "qr-spake2plus",
            "suite": udb_pair::SUITE_NAME,
            "transcript_sha256": hex::encode(th),
            "audit": audit,
        });
        PairedOutcome {
            peer: rec,
            session_id: self.session_id.clone(),
            audit_fingerprint: audit,
            heartbeat_interval_ms,
        }
    }
}

fn expected_type(phase: Phase) -> MessageType {
    match phase {
        Phase::AwaitBegin => MessageType::PairBegin,
        Phase::AwaitOffer | Phase::AwaitPeerOffer => MessageType::IdentityOffer,
        Phase::AwaitPeerApprove | Phase::AwaitPeerApproveB => MessageType::PairApprove,
        Phase::AwaitChallenge => MessageType::PairChallenge,
        Phase::AwaitResponse => MessageType::PairResponse,
        Phase::AwaitConfirm => MessageType::PairConfirm,
        Phase::AwaitIdentityAuth => MessageType::IdentityAuth,
        Phase::AwaitSessionOpen => MessageType::SessionOpen,
        Phase::AwaitSessionReady => MessageType::SessionReady,
        Phase::Start | Phase::Done | Phase::Failed => MessageType::Error,
    }
}

fn envelope(
    kind: MessageType,
    id: &str,
    ts: u64,
    payload: &impl serde::Serialize,
) -> Result<Envelope> {
    let value = serde_json::to_value(payload).map_err(NetError::Json)?;
    Ok(Envelope::new(kind, id.to_string(), ts, value))
}

fn decode_b64(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| NetError::State("bad base64".into()))
}

fn payload<T: serde::de::DeserializeOwned>(e: &Envelope) -> Result<T> {
    serde_json::from_value(e.payload.clone())
        .map_err(|_| NetError::State("malformed payload".into()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn platform_name(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "windows",
        Platform::Android => "android",
    }
}

fn new_session_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("sess-{}", hex::encode(b))
}

/// Persist a finished pairing: the peer row, its pin, and a non-secret audit
/// row. Refuses to store a duplicate identity under a second device id.
pub fn commit_paired(store: &Store, outcome: &PairedOutcome, now: i64) -> Result<()> {
    if let Some(existing) = store
        .find_device_by_public_key(&outcome.peer.public_key)
        .map_err(|e| NetError::State(e.to_string()))?
    {
        if existing.id != outcome.peer.id {
            return Err(NetError::State("duplicate identity".into()));
        }
    }
    store
        .upsert_device(&outcome.peer)
        .map_err(|e| NetError::State(e.to_string()))?;
    store
        .record_pairing(&PairingAudit {
            sid_hash: outcome.audit_fingerprint.clone(),
            peer_device_id: Some(outcome.peer.id.clone()),
            outcome: "paired".into(),
            transcript_sha256: outcome
                .peer
                .pairing_metadata
                .get("transcript_sha256")
                .and_then(|v| v.as_str())
                .map(String::from),
            created_at: now,
        })
        .map_err(|e| NetError::State(e.to_string()))?;
    Ok(())
}

pub fn disconnect_envelope(reason: &str) -> Envelope {
    Envelope::new(
        MessageType::Disconnect,
        "disconnect",
        0,
        serde_json::to_value(DisconnectPayload {
            reason: reason.to_string(),
        })
        .unwrap_or(serde_json::Value::Null),
    )
}

pub fn auth_failure_envelope(code: &str) -> Envelope {
    Envelope::new(
        MessageType::AuthFailure,
        "auth_failure",
        0,
        serde_json::to_value(AuthFailurePayload {
            code: code.to_string(),
        })
        .unwrap_or(serde_json::Value::Null),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const CB: &[u8] = b"0123456789abcdef0123456789abcdef";
    const SECRET: &[u8] = b"the-qr-secret";
    const SID: &str = "sid-1";

    fn material(pk: &[u8], ca: &[u8], name: &str, platform: Platform) -> LocalMaterial {
        LocalMaterial {
            identity_pubkey: pk.to_vec(),
            name: name.into(),
            platform,
            ca_cert_der: ca.to_vec(),
            capabilities: vec!["pairing".into()],
            pairing_secret: SECRET.to_vec(),
            sid: SID.into(),
            channel_binding: CB.to_vec(),
            now: 1_000,
            expires_at: 2_000,
        }
    }

    fn pk(seed: u8) -> Vec<u8> {
        vec![seed; 32]
    }

    /// Walk both engines through the whole exchange in memory, with no network,
    /// approving as each side is asked. Both must finish with the same session
    /// id and the same audit fingerprint.
    fn complete_both() -> (PairEngine, PairEngine) {
        let kp_a = Arc::new(KeyPair::generate());
        let kp_b = Arc::new(KeyPair::generate());
        let mut a = PairEngine::claimant(material(&kp_a.public_key(), b"CA-A", "phone", Platform::Android), kp_a);
        let mut b = PairEngine::verifier(
            material(&kp_b.public_key(), b"CA-B", "desktop", Platform::Windows),
            kp_b,
        )
        .unwrap();

        let mut out: VecDeque<(Role, Envelope)> = VecDeque::new();
        out.extend(a.start().unwrap().send.into_iter().map(|e| (Role::Claimant, e)));
        let mut approved_a = false;
        let mut approved_b = false;
        let mut guard = 0;
        loop {
            guard += 1;
            assert!(guard < 40, "the exchange must terminate");
            if let Some((who, e)) = out.pop_front() {
                // The engine that receives is the one that produced the replies.
                let (producer, step) = match who {
                    Role::Claimant => (
                        Role::Verifier,
                        b.on_envelope(&e).expect("verifier accepts a legal frame"),
                    ),
                    Role::Verifier => (
                        Role::Claimant,
                        a.on_envelope(&e).expect("claimant accepts a legal frame"),
                    ),
                };
                assert!(step.failed.is_none(), "unexpected failure: {:?}", step.failed);
                for m in step.send {
                    out.push_back((producer, m));
                }
                if step.complete.is_some() {
                    continue;
                }
            }
            if a.phase() == Phase::Done && b.phase() == Phase::Done {
                break;
            }
            // Consent as soon as either side is asked, but only once it knows who
            // the peer is.
            if !approved_a && a.peer_info().is_some() {
                let s = a.user_approve().unwrap();
                for m in s.send {
                    out.push_back((Role::Claimant, m));
                }
                approved_a = true;
            }
            if !approved_b && b.peer_info().is_some() {
                let s = b.user_approve().unwrap();
                for m in s.send {
                    out.push_back((Role::Verifier, m));
                }
                approved_b = true;
            }
        }
        (a, b)
    }

    #[test]
    fn both_engines_finish_with_matching_state() {
        let (mut a, mut b) = complete_both();
        assert_eq!(a.phase(), Phase::Done);
        assert_eq!(b.phase(), Phase::Done);
        let oa = a.outcome(HEARTBEAT_INTERVAL_MS);
        let ob = b.outcome(HEARTBEAT_INTERVAL_MS);
        assert_eq!(
            oa.audit_fingerprint, ob.audit_fingerprint,
            "both peers must agree on the pairing proof"
        );
        assert!(!oa.audit_fingerprint.is_empty());
        assert_eq!(oa.session_id, ob.session_id);
        assert_eq!(oa.peer.pin_sha256, Some(sha256_hex(b"CA-B")));
        assert_eq!(ob.peer.pin_sha256, Some(sha256_hex(b"CA-A")));
    }

    #[test]
    fn consent_inputs_are_symmetric_across_peers() {
        let (mut a, mut b) = complete_both();
        // Identical context and shared key on both sides.
        let ctx_a = hex::encode(a.context().unwrap());
        let ctx_b = hex::encode(b.context().unwrap());
        assert_eq!(ctx_a, ctx_b, "SPAKE2+ context must be byte-identical");
        let ha = hex::encode(a.consent_hash().unwrap());
        let hb = hex::encode(b.consent_hash().unwrap());
        assert_eq!(ha, hb, "consent hash must be byte-identical");
        assert_eq!(
            a.keys.as_ref().unwrap().k_shared(),
            b.keys.as_ref().unwrap().k_shared(),
            "K_shared must match"
        );
    }
}

