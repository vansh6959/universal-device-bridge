//! What a restarted application may honestly offer, and what it must leave alone.
//!
//! The database holds numbers and the disk holds bytes; after a process died they may
//! disagree in either direction. This module decides between them the only way that can be
//! defended: by asking the disk to reproduce what the database promised, one committed
//! checkpoint at a time. It is a startup routine, not a transfer engine - it sends no byte,
//! grants no credit, opens no socket, and resumes nothing on its own. A person chooses to
//! continue, and this says whether there is anything to continue from.
//!
//! Two layers keep one transfer in one pair of hands: the atomic row claim in
//! [`Store::claim_for_recovery`], and a compare-and-set on `status` for every write after
//! it, so a pass that discovers it lost the race changes nothing.

use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::recovery::{reconcile_staged, StagedTransfer, StagedVerdict};
use crate::transfer::ParkedReceive;
use udb_core::store::{
    self, Store, TransferRecord, TrustStatus, STATUS_INTERRUPTED, STATUS_RECOVERY_REQUIRED,
};

/// Rows one startup pass looks at, newest first. Bounded because opening the application
/// must not wait on a table that has been growing for a year.
pub const RECOVERY_PAGE: i64 = 50;

/// The platform's answer about a source this device meant to send: can it still reach the
/// file it declared, and is that file still the one it announced?
///
/// A Windows path and an Android document URI are both answered by the application, which
/// is the only thing that knows how to open either. Nothing here treats a stored reference
/// as access.
pub trait Sources {
    fn validate(&self, record: &TransferRecord) -> std::result::Result<(), String>;
}

/// The revalidator for a platform whose source is a plain path - which is Windows, and the
/// only shape a `sent` row can have there.
///
/// It answers with the file as the disk holds it now: the same length the peer was promised
/// and the same digest, read a megabyte at a time. A length alone is not proof - a file
/// edited to the same size would pass a size check and then fail the peer's own digest at
/// the end of a resume, having wasted both sides' time - and a stored reference is not
/// access, so nothing here is taken on trust from the row.
///
/// The whole-file hash is the expensive part of this and it is why startup recovery runs on
/// its own thread: for the 1 GiB receive bound that is a second or two of reading, once per
/// resumable outgoing transfer, and only when a person could otherwise resume from a file
/// that is no longer the one that was announced.
pub struct PathSources;

impl PathSources {
    pub fn new() -> Self {
        PathSources
    }
}

impl Default for PathSources {
    fn default() -> Self {
        Self::new()
    }
}

impl Sources for PathSources {
    fn validate(&self, record: &TransferRecord) -> std::result::Result<(), String> {
        if record.source_ref.is_empty() {
            return Err("this transfer has no source reference to read from".into());
        }
        let path = Path::new(&record.source_ref);
        if !path.exists() {
            return Err(format!(
                "the source file {} is gone",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ));
        }
        if !path.is_file() {
            return Err("the source is a folder, not a file".into());
        }
        if record.file_sha256.is_empty() {
            // A row written before this side had finished hashing its source. There is no
            // announced digest to compare the file against, so nothing about a resume can be
            // proved - and the honest answer is that, not a pass and not a false "changed".
            return Err(
                "the announced digest was never recorded for this transfer, so its source \
                 cannot be revalidated"
                    .into(),
            );
        }
        let size = path
            .metadata()
            .map_err(|why| format!("the source file could not be read: {why}"))?
            .len();
        if size != record.size as u64 {
            return Err(format!(
                "the source file changed: it is {size} bytes and the peer was promised {}",
                record.size
            ));
        }
        let digest = digest_of(path).map_err(|why| format!("the source file could not be read: {why}"))?;
        if digest != record.file_sha256 {
            return Err(
                "the source file changed: its contents are no longer the ones that were announced"
                    .into(),
            );
        }
        Ok(())
    }
}

/// What one row came to after a pass looked at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovered {
    /// A deliberate resume may continue from `offset`. `prefix_sha256` is the digest of
    /// exactly those bytes as the disk holds them now, and `truncated` says whether
    /// uncommitted bytes beyond it were discarded on the way.
    Resumable {
        stream_id: u64,
        peer_id: String,
        offset: u64,
        prefix_sha256: String,
        truncated: bool,
    },
    /// Settled, and not resumable: `status` is what the row says now and `reason` is the
    /// sentence the application shows. A published file never lands here as incomplete.
    Settled {
        stream_id: u64,
        peer_id: String,
        status: String,
        reason: String,
    },
    /// Another recovery holds it, or it moved on while this pass was looking.
    Skipped { stream_id: u64, peer_id: String },
}

/// The parked record a restart's proof entitles the receiver to resume against, or `None`
/// when there are no bytes here to append to.
///
/// Recovery is the only thing that can say which bytes survived a process that died: it walked
/// the committed checkpoints, re-hashed each prefix against the staged file, and cut the file
/// back to the offset it could vouch for. That answer has to reach the receiver, which validates
/// every resume claim against a parked record of its own and refuses one it cannot check. If the
/// proof stops at the log line, this device records `ev=resumable offset=8388608` and then
/// answers the peer's honest resume with "no paused transfer with that id to resume" - the
/// difference between a restart that costs 8 MiB of transfer and one that costs the whole file.
///
/// This is the receiver's half only. A `sent` row owns no staged file, so parking one is
/// [`parked_send`]'s job; handing this function a sent row yields `None`, correctly, because
/// there are no bytes *here* to append to.
///
/// Mirrors Kotlin's `Recovered.Resumable.parkable()`.
pub fn parkable(record: &TransferRecord, offset: u64, prefix_sha256: &str) -> Option<ParkedReceive> {
    if offset == 0 || record.part_path.is_empty() {
        return None;
    }
    let size = u64::try_from(record.size).ok()?;
    let chunk_size = u32::try_from(record.chunk_size).ok()?;
    let generation = u64::try_from(record.generation).ok()?;
    Some(ParkedReceive {
        stream_id: record.stream_id,
        generation,
        name: record.name.clone(),
        size,
        chunk_size,
        file_sha256: record.file_sha256.clone(),
        part_path: PathBuf::from(&record.part_path),
        // The offset this pass proved - never `record.durable_offset`, which is what the row
        // claims and exactly the number the disk may have disagreed with.
        written: offset,
        prefix_sha256: prefix_sha256.to_string(),
    })
}

/// What a restarted sender may re-announce: the same stream the peer knows this file by, the
/// source to reopen, and the offset this side means to *offer*.
///
/// A send owns no staged file, so there is nothing here to prove against the disk: the whole
/// claim is the write-position hint, plus the two facts recovery just re-checked on this side
/// before calling - that the source still exists and still hashes to what was announced. The
/// receiver answers the offer with the offset it can prove on *its* disk, and that answer, not
/// this number, is where the continuing send starts.
///
/// Returns `None` when the row cannot support even a hint: no row for a sender, a source this
/// side cannot name, a hint past the end of a file it cannot have framed, or an offset of zero,
/// which is a fresh transfer rather than a resume.
///
/// Mirrors Kotlin's `Recovered.Resumable.parkableSend()`.
pub fn parked_send(record: &TransferRecord, hint: u64) -> Option<ParkedSend> {
    if record.direction != "sent" || record.source_ref.is_empty() || record.file_sha256.is_empty()
    {
        return None;
    }
    let size = u64::try_from(record.size).ok()?;
    let chunk_size = u64::try_from(record.chunk_size).ok()?;
    let generation = u64::try_from(record.generation).ok()?;
    if hint == 0 || hint > size {
        return None;
    }
    Some(ParkedSend {
        stream_id: record.stream_id,
        peer_id: record.peer_id.clone(),
        name: record.name.clone(),
        size,
        chunk_size,
        file_sha256: record.file_sha256.clone(),
        source_ref: record.source_ref.clone(),
        // The pass's own hint. `record.durable_offset` is deliberately not consulted: a sender
        // has no receiver-proven bytes to name until the peer's verdict arrives, and offering
        // the hint under the *receiver's* authority is exactly the confusion this row shape
        // exists to prevent.
        hint,
        generation,
    })
}

/// What a restarted sender may re-announce: the same stream the peer knows the file by, the
/// source to reopen, and the offset this side means to offer as its claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkedSend {
    pub stream_id: u64,
    pub peer_id: String,
    pub name: String,
    pub size: u64,
    pub chunk_size: u64,
    pub file_sha256: String,
    pub source_ref: String,
    /// The sender's own write-position hint. A claim toward the receiver, never a position
    /// this device writes at: the resume starts from whatever the receiver answers.
    pub hint: u64,
    pub generation: u64,
}

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub outcomes: Vec<Recovered>,
}

/// Reconcile every row a restart has to account for, and say what each one may do next.
pub fn run(store: &Store, now: i64, sources: &dyn Sources) -> Result<Report> {
    let mut report = Report::default();
    for record in store.pending_recovery(RECOVERY_PAGE)? {
        let stream_id = record.stream_id;
        let peer_id = record.peer_id.clone();
        if !peer_is_trusted(store, &peer_id) {
            // Read-only, so it is checked before any claim: a row whose peer has been
            // revoked or forgotten is not this application's to recover, and the partial it
            // refers to is nobody's problem to delete either.
            settle(
                store,
                &record,
                record.status.as_str(),
                STATUS_RECOVERY_REQUIRED,
                record.durable_offset,
                &record.prefix_sha256,
                "the peer this transfer belongs to is no longer trusted",
                now,
                &mut report,
            )?;
            continue;
        }
        if !store.claim_for_recovery(stream_id, &peer_id, now)? {
            report.outcomes.push(Recovered::Skipped { stream_id, peer_id });
            continue;
        }
        // Everything after this line is a pass that owns the row, and every write it makes
        // is a compare-and-set from `recovering`, so a second actor cannot collide with it.
        if record.direction == "sent" {
            // A send has no disk of its own to reconcile. What it has is a hint - the bytes
            // this side framed, kept in `received` - and one thing this side can still prove:
            // that the source is present, whole, and hashes to what the peer was told.
            let hint = record.received.max(0) as u64;
            let size = record.size.max(0) as u64;
            match sources.validate(&record) {
                // The hint is offered, never honoured as a position: the receiver's answer
                // to the resume decides where bytes restart. Nothing is recorded as durable,
                // because a pass on this side cannot prove anything about the peer's disk.
                Ok(()) if hint > 0 && hint <= size => finish_resumable(
                    store, &record, hint, "", false, true, now, &mut report,
                )?,
                Ok(()) if hint > size => settle(
                    store,
                    &record,
                    store::STATUS_RECOVERING,
                    STATUS_RECOVERY_REQUIRED,
                    0,
                    "",
                    "this side recorded bytes past the end of the file it was sending, so no \
                     resume can be offered",
                    now,
                    &mut report,
                )?,
                Ok(()) => settle(
                    store,
                    &record,
                    store::STATUS_RECOVERING,
                    STATUS_RECOVERY_REQUIRED,
                    0,
                    "",
                    "nothing of this file had been sent when it stopped, so it has to start over",
                    now,
                    &mut report,
                )?,
                Err(reason) => settle(
                    store,
                    &record,
                    store::STATUS_RECOVERING,
                    STATUS_RECOVERY_REQUIRED,
                    0,
                    "",
                    &reason,
                    now,
                    &mut report,
                )?,
            }
            continue;
        }
        if record.status == store::STATUS_COMPLETING {
            complete(store, &record, now, &mut report)?;
            continue;
        }
        resolve_received(store, &record, now, &mut report)?;
    }
    Ok(report)
}

/// How long each kind of history, and the bytes behind it, are kept. Named constants on
/// both platforms, and proposed as reasonable rather than aggressive: nothing here deletes
/// a file a user has not been given a chance to act on.
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    /// A completed row leaves history after this, and its file stays forever.
    pub history_seconds: i64,
    /// A cancelled, failed or unrecoverable row leaves history after this.
    pub discardable_seconds: i64,
    /// A paused or interrupted partial is kept this long for a deliberate resume, then the
    /// row asks for a new transfer and its bytes go.
    pub recoverable_seconds: i64,
    /// A `.part` file no row mentions at all is only removed after this, and logged before.
    pub orphan_seconds: i64,
    /// Rows one pass handles, so opening the app never waits on a delete.
    pub batch: i64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            history_seconds: 30 * 24 * 60 * 60,
            discardable_seconds: 7 * 24 * 60 * 60,
            recoverable_seconds: 30 * 24 * 60 * 60,
            orphan_seconds: 7 * 24 * 60 * 60,
            batch: 50,
        }
    }
}

/// What a cleanup pass did. Every field is a line the application logs, because the one
/// part of recovery a user cannot re-check is what left their disk.
#[derive(Debug, Default, Clone)]
pub struct Sweep {
    pub deleted: Vec<(String, PathBuf)>,
    pub refused: Vec<(PathBuf, String)>,
    pub failed: Vec<(PathBuf, String)>,
    pub expired: Vec<u64>,
    pub pruned: Vec<u64>,
    pub orphans: Vec<PathBuf>,
}

/// Remove what a transfer left behind, and only what it left behind.
///
/// Four conditions have to hold at once before a file is deleted: it is the staged file of
/// the row being looked at, in the directory that row's destination lives in, with that
/// destination's name in front of `.part`, and no traversal in either path; its row is in a
/// state that has ended; and it is not a file any row calls its destination, nor the staged
/// file of a transfer someone may still resume. `staging_roots` is the one directory list
/// this pass may scan for orphans, and an application that receives into whichever folder a
/// user chose passes nothing: then only what rows say is acted on.
pub fn sweep(store: &Store, staging_roots: &[PathBuf], now: i64, policy: &Retention) -> Result<Sweep> {
    use std::collections::HashSet;
    let mut out = Sweep::default();
    let protected: Vec<(PathBuf, u64, String)> = store
        .protected_entries()?
        .into_iter()
        .map(|(path, stream, peer)| (PathBuf::from(path), stream, peer))
        .collect();
    let recorded: HashSet<PathBuf> = store
        .recorded_paths()?
        .into_iter()
        .map(PathBuf::from)
        .collect();

    for record in store.sweep_candidates(policy.batch)? {
        let age = now - record.updated_at;
        let status = record.status.clone();
        let discardable = matches!(
            status.as_str(),
            store::STATUS_CANCELLED | store::STATUS_FAILED | store::STATUS_RECOVERY_REQUIRED
        );
        if discardable {
            discard_part(store, &record, &protected, format!("its {status} transfer left these bytes behind"), &mut out)?;
            if age > policy.discardable_seconds
                && store.delete_transfer(record.stream_id, &record.peer_id)?
            {
                out.pruned.push(record.stream_id);
            }
        } else if matches!(status.as_str(), store::STATUS_PAUSED | STATUS_INTERRUPTED)
            && age > policy.recoverable_seconds
        {
            let reason = format!(
                "its partial was kept for {} days and no resume happened",
                policy.recoverable_seconds / (24 * 60 * 60)
            );
            // Settled before the bytes are touched: a row that says it is finished is
            // never left pointing at a half-file that is already gone.
            let won = store.resolve_recovery(
                record.stream_id,
                &record.peer_id,
                &status,
                STATUS_RECOVERY_REQUIRED,
                0,
                "",
                &reason,
                now,
            )?;
            if won {
                out.expired.push(record.stream_id);
                discard_part(store, &record, &protected, "the row aged out of being resumable".into(), &mut out)?;
            }
        } else if status == store::STATUS_COMPLETED {
            let born = record.completed_at.max(record.updated_at);
            if now - born > policy.history_seconds
                && store.delete_transfer(record.stream_id, &record.peer_id)?
            {
                // History only. The destination is not this pass's to touch, in any
                // branch, at any age.
                out.pruned.push(record.stream_id);
            }
        }
    }

    for root in staging_roots {
        match std::fs::read_dir(root) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().map(|e| e != "part").unwrap_or(true) {
                        continue;
                    }
                    if recorded.contains(&path) {
                        continue;
                    }
                    match modified_seconds(&path) {
                        None => out.failed.push((path, "its age could not be read".into())),
                        Some(at) if now - at > policy.orphan_seconds => {
                            match std::fs::remove_file(&path) {
                                Ok(()) => out.deleted.push((
                                    "no transfer row has ever claimed it, and it is past the window"
                                        .into(),
                                    path,
                                )),
                                Err(why) => out.failed.push((path, why.to_string())),
                            }
                        }
                        Some(_) => out.orphans.push(path),
                    }
                }
            }
            Err(why) => out.failed.push((root.clone(), format!("the staging root could not be read: {why}"))),
        }
    }
    for (why, path) in &out.deleted {
        eprintln!(
            "udb-restore ts={} ev=cleanup_deleted path={} reason={why}",
            now,
            path.display()
        );
    }
    for (path, why) in out.refused.iter().chain(out.failed.iter()) {
        eprintln!(
            "udb-restore ts={} ev=cleanup_kept path={} reason={why}",
            now,
            path.display()
        );
    }
    Ok(out)
}

/// Delete one row's staged file, if all four conditions say it may be deleted, and record
/// that the row has no partial left once it is gone - which is what lets the next pass move
/// on to somebody else's litter instead of re-examining this one.
fn discard_part(
    store: &Store,
    record: &TransferRecord,
    protected: &[(PathBuf, u64, String)],
    reason: String,
    out: &mut Sweep,
) -> Result<()> {
    if record.part_path.trim().is_empty() {
        return Ok(());
    }
    let part = Path::new(&record.part_path);
    let held_by_other = protected.iter().any(|(path, stream, peer)| {
        path == part && (*stream != record.stream_id || *peer != record.peer_id)
    });
    if held_by_other {
        out.refused.push((
            part.to_path_buf(),
            "another row calls it its destination, or is still resumable with it".into(),
        ));
        return Ok(());
    }
    if let Err(why) = staged_is_ours(record) {
        out.refused.push((part.to_path_buf(), why));
        return Ok(());
    }
    match std::fs::remove_file(part) {
        Ok(()) => {
            out.deleted.push((reason, part.to_path_buf()));
            store.forget_partial(record.stream_id, &record.peer_id, &record.part_path)?;
        }
        // Already gone is the outcome this pass wanted, not a failure to report - and it
        // is still recorded, so the row leaves the next pass's way.
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => {
            store.forget_partial(record.stream_id, &record.peer_id, &record.part_path)?;
        }
        Err(why) => out.failed.push((part.to_path_buf(), why.to_string())),
    }
    Ok(())
}

fn modified_seconds(path: &Path) -> Option<i64> {
    let then = std::fs::metadata(path).ok()?.modified().ok()?;
    then.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

/// Decide a received row from its staged file: the newest committed checkpoint the disk
/// still reproduces is where a deliberate resume continues from, and anything past it was
/// never acknowledged to anyone.
fn resolve_received(
    store: &Store,
    record: &TransferRecord,
    now: i64,
    report: &mut Report,
) -> Result<()> {
    if let Err(reason) = staged_is_ours(record) {
        return settle(
            store, record, store::STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED, 0, "",
            &reason, now, report,
        );
    }
    let staged = StagedTransfer {
        part_path: Path::new(&record.part_path).to_path_buf(),
        size: record.size.max(0) as u64,
        chunk_size: record.chunk_size.max(0) as u64,
        file_sha256: record.file_sha256.clone(),
        checkpoints: store.checkpoints(record.stream_id, &record.peer_id)?,
    };
    match reconcile_staged(&staged) {
        StagedVerdict::Resumable { offset, prefix_sha256, truncated } => {
            finish_resumable(store, record, offset, &prefix_sha256, truncated, false, now, report)
        }
        StagedVerdict::Unusable { reason } => settle(
            store,
            record,
            store::STATUS_RECOVERING,
            STATUS_RECOVERY_REQUIRED,
            0,
            "",
            reason,
            now,
            report,
        ),
    }
}

/// A row that was verified and promised but never named. Publication is the commit point,
/// and this decides which of the four states on the way through it this row is really in -
/// always by the destination's own digest, before any row is rewritten, because a published
/// file must never be mistaken for an incomplete transfer.
fn complete(store: &Store, record: &TransferRecord, now: i64, report: &mut Report) -> Result<()> {
    let dest = Path::new(&record.dest_path);
    let part = Path::new(&record.part_path);
    if let Ok(digest) = digest_of(dest) {
        if digest == record.file_sha256 {
            // Died after the rename, before the last commit. It is delivered: record that,
            // offer nothing, and leave the file exactly as it is.
            return settle(
                store, record, store::STATUS_RECOVERING, store::STATUS_COMPLETED,
                record.durable_offset, &record.prefix_sha256, "", now, report,
            );
        }
        // Somebody else owns that name now. It is not this transfer's to overwrite, and the
        // partial this one wrote stays where it is for a person to decide about.
        return settle(
            store, record, store::STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED,
            record.durable_offset, &record.prefix_sha256,
            "the destination name belongs to somebody else", now, report,
        );
    }
    // No destination at all. Republish only from bytes that hash to the whole declared
    // file; anything less was not complete, and the checkpoint walk says what it was.
    if staged_is_ours(record).is_ok() && digest_of(part).ok().as_deref()
        == Some(record.file_sha256.as_str())
    {
        return publish(store, record, now, report);
    }
    resolve_received(store, record, now, report)
}

/// Move a file this side has verified onto the name the user chose, without ever replacing
/// a file this side does not own.
fn publish(store: &Store, record: &TransferRecord, now: i64, report: &mut Report) -> Result<()> {
    // Claim the name first, exclusively: a rename on Windows takes whatever is there, so
    // "there was nothing there when we looked" is not a promise worth moving a file onto.
    let dest = Path::new(&record.dest_path);
    let claimed = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .is_ok();
    if !claimed {
        return settle(
            store, record, store::STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED,
            record.durable_offset, &record.prefix_sha256,
            "the destination name belongs to somebody else", now, report,
        );
    }
    if let Err(why) = std::fs::rename(&record.part_path, dest) {
        // The empty file is this pass's own claim, so taking it back leaves the directory
        // exactly as this pass found it.
        let _ = std::fs::remove_file(dest);
        return settle(
            store, record, store::STATUS_RECOVERING, STATUS_RECOVERY_REQUIRED,
            record.durable_offset, &record.prefix_sha256,
            &format!("the verified file could not be put in place: {why}"), now, report,
        );
    }
    settle(
        store, record, store::STATUS_RECOVERING, store::STATUS_COMPLETED,
        record.durable_offset, &record.prefix_sha256, "", now, report,
    )
}

/// The digest of a whole file, one buffer at a time. Publication, completion and the
/// refusal to overwrite anything are decided on this, so it is never a length alone.
fn digest_of(path: &Path) -> std::io::Result<String> {
    use sha2::Digest;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Put the row back where a deliberate resume can find it, with the offset and digest the
/// disk just reproduced rather than the pair it was woken up with.
///
/// `offer_only` is the sender's case: the offset is a hint this side may *offer* but cannot
/// prove, so it goes to the application in the outcome and not into the row's durable
/// column. A receive's offset is the opposite - the pass re-hashed those exact bytes - and
/// lands in the row as the durability it just re-derived.
#[allow(clippy::too_many_arguments)] // it mirrors `resolve_recovery`, bind for bind
fn finish_resumable(
    store: &Store,
    record: &TransferRecord,
    offset: u64,
    prefix_sha256: &str,
    truncated: bool,
    offer_only: bool,
    now: i64,
    report: &mut Report,
) -> Result<()> {
    let won = store.resolve_recovery(
        record.stream_id,
        &record.peer_id,
        store::STATUS_RECOVERING,
        STATUS_INTERRUPTED,
        if offer_only { 0 } else { offset as i64 },
        if offer_only { "" } else { prefix_sha256 },
        "",
        now,
    )?;
    if won {
        report.outcomes.push(Recovered::Resumable {
            stream_id: record.stream_id,
            peer_id: record.peer_id.clone(),
            offset,
            prefix_sha256: prefix_sha256.to_string(),
            truncated,
        });
    } else {
        report.outcomes.push(Recovered::Skipped {
            stream_id: record.stream_id,
            peer_id: record.peer_id.clone(),
        });
    }
    Ok(())
}

/// Write an ending, and say what it was. A row that no longer belongs to this pass is
/// reported as skipped rather than silently left with the other one's state.
#[allow(clippy::too_many_arguments)] // it mirrors `resolve_recovery`, bind for bind
fn settle(
    store: &Store,
    record: &TransferRecord,
    from_status: &str,
    to_status: &str,
    durable_offset: i64,
    prefix_sha256: &str,
    reason: &str,
    now: i64,
    report: &mut Report,
) -> Result<()> {
    let won = store.resolve_recovery(
        record.stream_id,
        &record.peer_id,
        from_status,
        to_status,
        durable_offset,
        prefix_sha256,
        reason,
        now,
    )?;
    report.outcomes.push(if won {
        Recovered::Settled {
            stream_id: record.stream_id,
            peer_id: record.peer_id.clone(),
            status: to_status.to_string(),
            reason: reason.to_string(),
        }
    } else {
        Recovered::Skipped {
            stream_id: record.stream_id,
            peer_id: record.peer_id.clone(),
        }
    });
    Ok(())
}

fn peer_is_trusted(store: &Store, peer_id: &str) -> bool {
    match store.get_device(peer_id) {
        Ok(device) => device.trust_status == TrustStatus::Trusted,
        Err(_) => false,
    }
}

/// A row is data, not authorisation. Its staged file is only ours to open, cut, or delete
/// if it is where this application would have written it: beside the destination the row
/// recorded, named after that destination, with no traversal in it. Every check is lexical
/// on purpose - following a symlink or reparse point to decide what to delete is how a
/// stale row becomes a way to reach somebody else's file.
fn staged_is_ours(record: &TransferRecord) -> std::result::Result<(), String> {
    let part = Path::new(&record.part_path);
    let dest = Path::new(&record.dest_path);
    let (Some(part_name), Some(dest_name)) = (part.file_name(), dest.file_name()) else {
        return Err("the staged file this row names is not one this app wrote".into());
    };
    let expected = format!("{}.part", dest_name.to_string_lossy());
    if part_name.to_string_lossy() != expected.as_str()
        || part.parent() != dest.parent()
        || record.part_path.contains("..")
        || record.dest_path.contains("..")
    {
        return Err("the staged file this row names is not one this app wrote".into());
    }
    let Some(parent) = dest.parent() else {
        return Err("the destination folder is gone".into());
    };
    if !parent.is_dir() {
        return Err("the destination folder is gone".into());
    }
    Ok(())
}
