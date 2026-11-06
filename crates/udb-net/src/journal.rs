//! The application's transfer journal: the rows a restart reads back.
//!
//! The engine knows what it wrote and what it synced. Only the journal can make that
//! outlive the process, and this is the one place where the two vocabularies meet: a
//! [`TransferStage`] becomes a status, a [`CheckpointProposal`] becomes a durable offset
//! beside the digest of exactly those bytes, and a [`CompletionProof`] becomes the row that
//! tells a restarted app "this was verified, finish naming it".
//!
//! It exists so neither application writes its own SQL at eight call sites. Whatever is
//! written here is the same on Windows and Android because the statements it runs are the
//! ones `restore.rs` reads - and `MigrationParityTest` pins them.

use std::sync::{Arc, Mutex};

use udb_core::store::{self, Store, TransferRecord};

use crate::error::NetError;
use crate::transfer::{CheckpointCommit, DurableCheckpoints, MarkCompleting, TransferStage};

/// What this side agreed to receive, in the shape a row needs. Everything here came from
/// the peer's own `transfer_begin`, which is why none of it may be trusted as a position -
/// the journal records claims, and the checkpoints are what makes one durable.
#[derive(Debug, Clone)]
pub struct Accepted {
    pub peer_id: String,
    pub stream_id: u64,
    pub name: String,
    pub size: u64,
    pub chunk_size: u64,
    pub file_sha256: String,
    pub part_path: String,
    pub dest_path: String,
    pub generation: u64,
}

/// What this side promised to send. `proven` is this device's own write position, and it
/// travels to the journal as a *hint*: it lands in `received` and never in `durable_offset`,
/// because while a send is in flight this device has proved nothing about anybody's disk.
/// The receiver answers a resume with its own offset, and that answer is the only number a
/// continuing send is started from.
#[derive(Debug, Clone)]
pub struct Sent {
    pub peer_id: String,
    pub stream_id: u64,
    pub name: String,
    pub size: u64,
    pub chunk_size: u64,
    pub file_sha256: String,
    /// The file this device meant to send, as it was opened. Re-reading it is what
    /// [`crate::restore::Sources`] is for.
    pub source_ref: String,
    /// The peer's chosen destination, recorded for history. This side owns no path to it.
    pub dest_path: String,
    /// Bytes this side had framed when the row was written - a hint, recorded as one.
    pub proven: u64,
    pub generation: u64,
}

/// Seconds since the epoch, in the same unit the retention windows are written in.
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The status a stage leaves behind, or `None` when the stage is a step toward one that
/// has not been confirmed yet. `Pausing` is the case that matters: a pause the peer has
/// not answered is still a transfer that is running, and a row that said otherwise would
/// be a resume offer for bytes nobody has agreed to stop at.
fn status_for(stage: TransferStage) -> Option<&'static str> {
    match stage {
        TransferStage::Hashing
        | TransferStage::AwaitingAccept
        | TransferStage::Streaming
        | TransferStage::Resuming
        | TransferStage::AwaitingResult
        | TransferStage::Verifying
        | TransferStage::Pausing
        | TransferStage::Cancelling => Some(store::STATUS_RECEIVING),
        TransferStage::Paused => Some(store::STATUS_PAUSED),
        TransferStage::Interrupted => Some(store::STATUS_INTERRUPTED),
        TransferStage::Cancelled => Some(store::STATUS_CANCELLED),
        TransferStage::Failed => Some(store::STATUS_FAILED),
        TransferStage::Done => Some(store::STATUS_COMPLETED),
    }
}

/// The rows behind one application's transfers.
#[derive(Clone)]
pub struct Journal {
    store: Arc<Mutex<Store>>,
}

impl Journal {
    pub fn new(store: Arc<Mutex<Store>>) -> Self {
        Self { store }
    }

    fn locked(&self) -> Result<std::sync::MutexGuard<'_, Store>, NetError> {
        self.store
            .lock()
            .map_err(|_| NetError::State("the transfer journal is locked".into()))
    }

    /// Record that a receive has been accepted, before its first byte arrives. A transfer
    /// that is never written down is a transfer a restart cannot account for, so this is
    /// the row every later promise is made against.
    pub fn accepted(&self, offer: &Accepted) -> Result<(), NetError> {
        let now = now_seconds();
        let record = TransferRecord {
            stream_id: offer.stream_id,
            peer_id: offer.peer_id.clone(),
            name: offer.name.clone(),
            size: offer.size as i64,
            received: 0,
            file_sha256: offer.file_sha256.clone(),
            direction: "received".into(),
            status: store::STATUS_RECEIVING.into(),
            generation: offer.generation as i64,
            chunk_size: offer.chunk_size as i64,
            part_path: offer.part_path.clone(),
            dest_path: offer.dest_path.clone(),
            durable_offset: 0,
            prefix_sha256: String::new(),
            source_ref: String::new(),
            source_identity: String::new(),
            protocol_version: udb_proto::PROTOCOL_VERSION as i64,
            reason: String::new(),
            created_at: now,
            completed_at: 0,
            cancelled_at: 0,
            updated_at: now,
        };
        self.locked()?.put_transfer(&record, now)?;
        Ok(())
    }

    /// Record an outgoing transfer: the same row discipline, from the other side. It names
    /// the source file rather than a staged one, because a sender stages nothing, and there
    /// is therefore no partial of ours for a cleanup to consider.
    ///
    /// `Sent.proven` is this side's own write position, and the row keeps it as exactly that:
    /// it lands in `received`, where startup recovery reads it back as the hint a restarted
    /// sender offers. `durable_offset` stays at zero, because nothing this device framed has
    /// been proved on anybody's disk. Only the peer's final verdict - recorded by
    /// `write_stage` when a send completes - gives a sent row a durable offset, and it gives
    /// it the whole file.
    pub fn sending(&self, offer: &Sent) -> Result<(), NetError> {
        let now = now_seconds();
        let record = TransferRecord {
            stream_id: offer.stream_id,
            peer_id: offer.peer_id.clone(),
            name: offer.name.clone(),
            size: offer.size as i64,
            received: offer.proven as i64,
            file_sha256: offer.file_sha256.clone(),
            direction: "sent".into(),
            status: store::STATUS_RECEIVING.into(),
            generation: offer.generation as i64,
            chunk_size: offer.chunk_size as i64,
            part_path: String::new(),
            dest_path: offer.dest_path.clone(),
            durable_offset: 0,
            prefix_sha256: String::new(),
            source_ref: offer.source_ref.clone(),
            source_identity: String::new(),
            protocol_version: udb_proto::PROTOCOL_VERSION as i64,
            reason: String::new(),
            created_at: now,
            completed_at: 0,
            cancelled_at: 0,
            updated_at: now,
        };
        self.locked()?.put_transfer(&record, now)?;
        Ok(())
    }

    /// Record the digest this side computed for the source it is sending. Until this happens
    /// the row has no announced digest, and a resume of that send is refused rather than
    /// guessed at: revalidation compares the file on disk with what was announced, and
    /// nothing was announced yet.
    pub fn announced_digest(&self, stream_id: u64, peer_id: &str, sha256: &str) -> bool {
        let written = || -> Result<bool, NetError> {
            let store = self.locked()?;
            let Some(mut record) = store.get_transfer(stream_id, peer_id)? else {
                return Ok(false);
            };
            record.file_sha256 = sha256.into();
            store.put_transfer(&record, now_seconds())?;
            Ok(true)
        }();
        match written {
            Ok(wrote) => wrote,
            Err(why) => {
                eprintln!(
                    "udb-journal ts={} stream={stream_id} ev=digest_failed why={why}",
                    now_seconds()
                );
                false
            }
        }
    }

    /// Take a row out of the resumable states for good, and say which proof was missing.
    ///
    /// This is the state a transfer lands in when a resume cannot even be attempted - the
    /// source cannot be opened, the grant is gone, the peer has no record of the stream. A
    /// stage word cannot express it, because every word in `status_for` describes a transfer
    /// this side might still continue, and a row like this must not be offered again at the
    /// next startup. The write-position hint is left exactly as it was: it is history, and
    /// withdrawing a claim nobody honoured would rewrite what this side actually did.
    pub fn refuse(&self, stream_id: u64, peer_id: &str, reason: &str) -> bool {
        let written = || -> Result<bool, NetError> {
            let store = self.locked()?;
            let Some(mut record) = store.get_transfer(stream_id, peer_id)? else {
                return Ok(false);
            };
            record.status = store::STATUS_RECOVERY_REQUIRED.into();
            record.reason = reason.into();
            store.put_transfer(&record, now_seconds())?;
            Ok(true)
        };
        match written() {
            Ok(wrote) => wrote,
            Err(why) => {
                eprintln!(
                    "udb-journal ts={} stream={stream_id} ev=refuse_failed why={why}",
                    now_seconds()
                );
                false
            }
        }
    }

    /// Write one confirmed state change. Returns whether a row was actually moved, because
    /// a progress tick that finds no row is a fact the caller should know about rather than
    /// a message that quietly disappears: the screen would say `paused` and the database
    /// would say nothing.
    pub fn stage(
        &self,
        stream_id: u64,
        peer_id: &str,
        stage: TransferStage,
        bytes: u64,
        generation: u64,
        message: Option<&str>,
    ) -> bool {
        match self.write_stage(stream_id, peer_id, stage, bytes, generation, message) {
            Ok(written) => written,
            Err(why) => {
                eprintln!(
                    "udb-journal ts={} stream={stream_id} ev=stage_failed stage={stage:?} why={why}",
                    now_seconds()
                );
                false
            }
        }
    }

    fn write_stage(
        &self,
        stream_id: u64,
        peer_id: &str,
        stage: TransferStage,
        bytes: u64,
        generation: u64,
        message: Option<&str>,
    ) -> Result<bool, NetError> {
        let store = self.locked()?;
        let Some(mut record) = store.get_transfer(stream_id, peer_id)? else {
            return Ok(false);
        };
        let wanted = status_for(stage).unwrap_or(store::STATUS_RECEIVING);
        // A delivered file is never re-labelled. A cancellation that arrives after the
        // rename - or a late failure from a stage still in flight - would otherwise turn
        // history into a claim that the user's file did not arrive.
        if record.status == store::STATUS_COMPLETED && wanted != store::STATUS_COMPLETED {
            return Ok(true);
        }
        record.status = wanted.into();
        // For a `sent` row `received` is the write-position hint a restart will offer, and it
        // is cumulative across attempts: a resumed send that dies at the acceptance has
        // framed nothing *itself*, and writing that zero over the hint would settle a row the
        // peer still holds bytes for. A receive's count is this side's own bytes and moves
        // freely in both directions, because its truth is the staged file rather than a claim.
        record.received = if record.direction == "sent" {
            record.received.max(bytes as i64)
        } else {
            bytes as i64
        };
        // The peer's verdict on every byte of the file is the only durability a sender is
        // ever handed: this side stages nothing, so no checkpoint seam advances its offset,
        // and the write-position hint in `received` is never copied into `durable_offset`.
        // A *finished* send whose row still says "0 proved" would be a lie in the other
        // direction, so the verdict lands here as the whole file.
        if wanted == store::STATUS_COMPLETED
            && record.direction == "sent"
            && record.size > 0
            && bytes as i64 >= record.size
            && !record.file_sha256.is_empty()
        {
            record.durable_offset = record.size;
            record.prefix_sha256 = record.file_sha256.clone();
        }
        if generation != 0 {
            record.generation = generation as i64;
        }
        if let Some(reason) = message {
            record.reason = reason.into();
        }
        let now = now_seconds();
        if wanted == store::STATUS_COMPLETED && record.completed_at == 0 {
            record.completed_at = now;
        }
        if wanted == store::STATUS_CANCELLED && record.cancelled_at == 0 {
            record.cancelled_at = now;
        }
        store.put_transfer(&record, now)?;
        Ok(true)
    }

    /// The durability seam for one transfer: promises land in this journal, in the row the
    /// recovery pass will read back. Both hooks refuse - by returning an error - when there
    /// is no row to write into, because a promise no row acknowledges is worse than no
    /// promise: the receive would keep taking bytes that a restart cannot account for.
    pub fn checkpoints(&self, stream_id: u64, peer_id: &str, interval: u64) -> DurableCheckpoints {
        let commit_store = self.store.clone();
        let commit_peer = peer_id.to_string();
        let commit: CheckpointCommit = Arc::new(move |proposal| {
                let store = commit_store
                    .lock()
                    .map_err(|_| NetError::State("the transfer journal is locked".into()))?;
                let Some(mut record) = store.get_transfer(stream_id, &commit_peer)? else {
                    return Err(NetError::State(format!(
                        "no journal row for stream {stream_id}: this checkpoint has no row to promise into"
                    )));
                };
                let now = now_seconds();
                store.record_checkpoint(
                    stream_id,
                    &commit_peer,
                    proposal.offset,
                    &proposal.prefix_sha256,
                    proposal.generation as i64,
                    now,
                )?;
                record.durable_offset = proposal.offset as i64;
                record.prefix_sha256 = proposal.prefix_sha256.clone();
                record.generation = proposal.generation as i64;
                store.put_transfer(&record, now)?;
                Ok(())
            });

        let publishing_store = self.store.clone();
        let publishing_peer = peer_id.to_string();
        let publishing: MarkCompleting = Arc::new(move |proof| {
                let store = publishing_store
                    .lock()
                    .map_err(|_| NetError::State("the transfer journal is locked".into()))?;
                let Some(mut record) = store.get_transfer(stream_id, &publishing_peer)? else {
                    return Err(NetError::State(format!(
                        "no journal row for stream {stream_id}: publication has no row to record"
                    )));
                };
                record.status = store::STATUS_COMPLETING.into();
                record.received = proof.size as i64;
                record.file_sha256 = proof.file_sha256.clone();
                record.generation = proof.generation as i64;
                store.put_transfer(&record, now_seconds())?;
                Ok(())
            });

        DurableCheckpoints {
            commit,
            interval,
            observe: None,
            publishing: Some(publishing),
        }
    }

    /// One page of history, newest activity first.
    pub fn page(&self, limit: i64, offset: i64) -> Result<Vec<TransferRecord>, NetError> {
        Ok(self.locked()?.transfers_page(limit, offset)?)
    }

    /// What a startup pass has to account for, in the same bounded page it will resolve.
    pub fn pending_recovery(&self, limit: i64) -> Result<Vec<TransferRecord>, NetError> {
        Ok(self.locked()?.pending_recovery(limit)?)
    }
}
