use crate::error::{NetError, Result};
use crate::session::Session;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use udb_proto::messages::{TransferBeginPayload, TransferCompletePayload};
use udb_proto::{Envelope, FrameKind, MessageType};

pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// Send a file over the session. `resume_from` must be a chunk-aligned offset
/// already present on the receiver.
pub async fn send_file<S>(
    s: &mut Session<S>,
    stream_id: u64,
    path: &Path,
    chunk_size: u32,
    resume_from: u64,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let data = std::fs::read(path)?;
    let size = data.len() as u64;
    let file_sha = sha256_hex(&data);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());

    let begin = TransferBeginPayload {
        stream_id,
        name,
        size,
        chunk_size,
        file_sha256: file_sha.clone(),
        resume_from,
        mime: None,
    };
    s.send_envelope(&Envelope::new(
        MessageType::TransferBegin,
        format!("begin-{stream_id}"),
        0,
        serde_json::to_value(&begin).map_err(NetError::Json)?,
    ))
    .await?;

    let cs = chunk_size.max(1) as usize;
    let mut offset = (resume_from as usize).min(data.len());
    let mut seq = (offset / cs) as u64;
    if data.is_empty() {
        let c = udb_proto::Chunk::new(stream_id, 0, 0, Vec::new(), true);
        s.send_chunk(&c).await?;
    } else {
        while offset < data.len() {
            let end = (offset + cs).min(data.len());
            let is_final = end == data.len();
            let c = udb_proto::Chunk::new(
                stream_id,
                seq,
                offset as u64,
                data[offset..end].to_vec(),
                is_final,
            );
            s.send_chunk(&c).await?;
            offset = end;
            seq += 1;
        }
    }

    s.send_envelope(&Envelope::new(
        MessageType::TransferComplete,
        format!("complete-{stream_id}"),
        0,
        serde_json::to_value(TransferCompletePayload {
            stream_id,
            file_sha256: file_sha.clone(),
        })
        .map_err(NetError::Json)?,
    ))
    .await?;
    Ok(file_sha)
}

/// Receive a file to `dest_path`. Honors `resume_from`: if nonzero the existing
/// bytes at `dest_path` are kept and hashed to seed integrity.
pub async fn receive_file<S>(s: &mut Session<S>, dest_path: &Path) -> Result<Received>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let begin_env = s.next_envelope().await?;
    if begin_env.kind != MessageType::TransferBegin {
        return Err(NetError::Integrity);
    }
    let begin: TransferBeginPayload =
        serde_json::from_value(begin_env.payload).map_err(NetError::Json)?;

    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let out_path = if begin.resume_from > 0 {
        dest_path.to_path_buf()
    } else {
        unique_path(dest_path)
    };
    let mut file = if begin.resume_from > 0 {
        let existing = std::fs::read(&out_path)?;
        if existing.len() as u64 != begin.resume_from {
            return Err(NetError::Integrity);
        }
        hasher.update(&existing);
        received = begin.resume_from;
        OpenOptions::new().append(true).open(&out_path).await?
    } else {
        File::create(&out_path).await?
    };

    loop {
        let frame = s.next_frame().await?;
        match frame.kind {
            FrameKind::Data => {
                let c = udb_proto::Chunk::decode(&frame.payload).map_err(NetError::Proto)?;
                if c.stream_id != begin.stream_id || c.offset != received || !c.verify() {
                    return Err(NetError::Integrity);
                }
                file.write_all(&c.data).await?;
                hasher.update(&c.data);
                received += c.data.len() as u64;
                if c.final_chunk {
                    break;
                }
            }
            FrameKind::Control => return Err(NetError::Integrity),
        }
    }

    let done = s.next_envelope().await?;
    if done.kind != MessageType::TransferComplete {
        return Err(NetError::Integrity);
    }
    file.flush().await?;

    let actual = hex::encode(hasher.finalize());
    if actual != begin.file_sha256 || received != begin.size {
        return Err(NetError::Integrity);
    }
    Ok(Received {
        path: out_path,
        name: begin.name,
        size: received,
        sha256: actual,
    })
}

fn unique_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let ext = path.extension().map(|e| e.to_string_lossy().into_owned());
    for i in 1..1000 {
        let name = match &ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}
