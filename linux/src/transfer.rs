use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf, SeekFrom};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::protocol::{
    read_frame, write_frame, DataChunkPayload, ErrorPayload, FileEntry, HelloAckPayload,
    HelloPayload, MessageType, ProtocolError, SegmentAssignment, SegmentCompletePayload,
    TransferAcceptPayload, TransferAckPayload, TransferOfferPayload, WorkerAuthPayload,
    DATA_CHUNK_HEADER_LEN, DEFAULT_CHUNK_SIZE, HEADER_LEN,
};
use crate::server::{connect_tuned_stream, connect_tuned_tls_stream};
use crate::tar_stream::{
    calculate_tar_stream_size, encode_ustar_header, TarStreamExtractor, TAR_BLOCK_SIZE,
};

pub const BOUNDED_QUEUE_CAPACITY: usize = 8;

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unexpected message: expected {expected}, got {actual}")]
    UnexpectedMessage { expected: String, actual: String },

    #[error("protocol violation: {0}")]
    ProtocolViolation(String),

    #[error("remote error [{code}]: {message}")]
    RemoteError { code: String, message: String },

    #[error("SHA-256 mismatch on file_id {file_id} worker {worker_index}")]
    HashMismatch { file_id: u32, worker_index: u8 },

    #[error("invalid relative path: {0}")]
    InvalidPath(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferResult {
    pub transfer_id: String,
    pub file_path: PathBuf,
    pub bytes_transferred: u64,
    pub sha256: [u8; 32],
    pub verified: bool,
}

/// Sanitizes a relative path from `TRANSFER_OFFER` to prevent directory traversal.
pub fn sanitize_relative_path(path: &Path) -> Result<PathBuf, TransferError> {
    if path.is_absolute() {
        return Err(TransferError::InvalidPath(path.display().to_string()));
    }
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(TransferError::InvalidPath(path.display().to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(TransferError::InvalidPath(path.display().to_string()));
    }
    Ok(clean)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], TransferError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(TransferError::ProtocolViolation(format!(
            "expected 64-char hex token, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, TransferError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TransferError::ProtocolViolation(format!(
            "invalid hex byte: 0x{b:02X}"
        ))),
    }
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ClientStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ClientStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            ClientStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ClientStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ClientStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ClientStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ClientStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ClientStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

async fn connect_client_stream(
    addr: SocketAddr,
    tls_connector: Option<&TlsConnector>,
) -> Result<ClientStream, TransferError> {
    match tls_connector {
        Some(connector) => {
            let stream = connect_tuned_tls_stream(addr, "localhost", connector).await?;
            Ok(ClientStream::Tls(Box::new(stream)))
        }
        None => {
            let stream = connect_tuned_stream(addr).await?;
            Ok(ClientStream::Plain(stream))
        }
    }
}

/// Sends a single file over a tuned control + worker TCP connection using 512 KB chunks
/// and streaming SHA-256 verification.
pub async fn send_single_file(
    addr: SocketAddr,
    file_path: &Path,
    device_id: &str,
    device_name: &str,
) -> Result<TransferResult, TransferError> {
    send_single_file_with_tls(addr, file_path, device_id, device_name, None).await
}

/// Sends a single file over a tuned control + worker connection (plain TCP or TLS 1.3).
pub async fn send_single_file_with_tls(
    addr: SocketAddr,
    file_path: &Path,
    device_id: &str,
    device_name: &str,
    tls_connector: Option<Arc<TlsConnector>>,
) -> Result<TransferResult, TransferError> {
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| TransferError::InvalidPath(file_path.display().to_string()))?
        .to_string();

    let mut file = File::open(file_path).await?;
    let file_size = file.metadata().await?.len();

    let mut ctrl_stream = connect_client_stream(addr, tls_connector.as_deref()).await?;
    let mut ctrl_buf = Vec::with_capacity(4096);

    // 1. HELLO -> HELLO_ACK
    let hello = HelloPayload {
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        max_streams: 1,
        chunk_size: DEFAULT_CHUNK_SIZE,
    };
    write_frame(
        &mut ctrl_stream,
        MessageType::Hello,
        &serde_json::to_vec(&hello)?,
    )
    .await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    if msg_type != MessageType::HelloAck {
        return Err(TransferError::UnexpectedMessage {
            expected: "HELLO_ACK".to_string(),
            actual: format!("{msg_type:?}"),
        });
    }
    let hello_ack: HelloAckPayload = serde_json::from_slice(&ctrl_buf)?;
    if !hello_ack.accepted {
        return Err(TransferError::ProtocolViolation(
            "peer rejected HELLO".to_string(),
        ));
    }
    let session_token = hex_decode_32(&hello_ack.session_token)?;

    // 2. TRANSFER_OFFER -> TRANSFER_ACCEPT
    let transfer_uuid = Uuid::new_v4();
    let transfer_id = transfer_uuid.to_string();
    let offer = TransferOfferPayload {
        transfer_id: transfer_id.clone(),
        mode: "raw".to_string(),
        total_bytes: file_size,
        files: vec![FileEntry {
            file_id: 0,
            relative_path: file_name,
            size: file_size,
        }],
    };
    write_frame(
        &mut ctrl_stream,
        MessageType::TransferOffer,
        &serde_json::to_vec(&offer)?,
    )
    .await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    match msg_type {
        MessageType::TransferAccept => {}
        MessageType::Error => {
            let err: ErrorPayload = serde_json::from_slice(&ctrl_buf)?;
            return Err(TransferError::RemoteError {
                code: err.code,
                message: err.message,
            });
        }
        other => {
            return Err(TransferError::UnexpectedMessage {
                expected: "TRANSFER_ACCEPT".to_string(),
                actual: format!("{other:?}"),
            });
        }
    }
    let accept: TransferAcceptPayload = serde_json::from_slice(&ctrl_buf)?;
    if !accept.accepted || accept.segments.is_empty() {
        return Err(TransferError::ProtocolViolation(
            "peer rejected TRANSFER_OFFER".to_string(),
        ));
    }

    // 3. Connect data worker stream & send WORKER_AUTH
    let mut worker_stream = connect_client_stream(addr, tls_connector.as_deref()).await?;
    let auth = WorkerAuthPayload {
        session_token,
        transfer_id: *transfer_uuid.as_bytes(),
        worker_index: 0,
    };
    write_frame(&mut worker_stream, MessageType::WorkerAuth, &auth.encode()).await?;

    // 4. Stream file in 512 KB chunks with reusable buffers and streaming SHA-256
    let chunk_size = DEFAULT_CHUNK_SIZE as usize;
    let mut read_buf = vec![0u8; chunk_size];
    let mut frame_buf = Vec::with_capacity(HEADER_LEN + DATA_CHUNK_HEADER_LEN + chunk_size);
    let mut hasher = Sha256::new();
    let mut offset: u64 = 0;

    loop {
        let n = file.read(&mut read_buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&read_buf[..n]);
        let chunk = DataChunkPayload {
            file_id: 0,
            byte_offset: offset,
            data: read_buf[..n].to_vec(),
        };
        chunk.encode_frame_into(&mut frame_buf)?;
        worker_stream.write_all(&frame_buf).await?;
        offset += n as u64;
    }

    let digest: [u8; 32] = hasher.finalize().into();
    let complete = SegmentCompletePayload {
        file_id: 0,
        worker_index: 0,
        sha256: digest,
    };
    write_frame(
        &mut worker_stream,
        MessageType::SegmentComplete,
        &complete.encode(),
    )
    .await?;
    worker_stream.flush().await?;

    // 5. Await TRANSFER_ACK (or ERROR) on control stream
    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    match msg_type {
        MessageType::TransferAck => {
            let ack: TransferAckPayload = serde_json::from_slice(&ctrl_buf)?;
            Ok(TransferResult {
                transfer_id: ack.transfer_id,
                file_path: file_path.to_path_buf(),
                bytes_transferred: offset,
                sha256: digest,
                verified: ack.verified,
            })
        }
        MessageType::Error => {
            let err: ErrorPayload = serde_json::from_slice(&ctrl_buf)?;
            Err(TransferError::RemoteError {
                code: err.code,
                message: err.message,
            })
        }
        other => Err(TransferError::UnexpectedMessage {
            expected: "TRANSFER_ACK".to_string(),
            actual: format!("{other:?}"),
        }),
    }
}

struct DiskChunk {
    byte_offset: u64,
    data: Vec<u8>,
}

/// Receives a single segment from `worker_stream` into `file` using a bounded
/// backpressure queue (`tokio::sync::mpsc::channel(8)`) and streaming SHA-256
/// verification (zero re-read from disk).
pub async fn receive_segment_to_file(
    mut worker_stream: TcpStream,
    mut file: File,
    expected_file_id: u32,
    expected_worker_index: u8,
    expected_bytes: u64,
) -> Result<[u8; 32], TransferError> {
    let (tx, mut rx) = mpsc::channel::<DiskChunk>(BOUNDED_QUEUE_CAPACITY);

    let writer_handle = tokio::spawn(async move {
        let mut current_pos: u64 = 0;
        while let Some(chunk) = rx.recv().await {
            if chunk.byte_offset != current_pos {
                file.seek(SeekFrom::Start(chunk.byte_offset)).await?;
                current_pos = chunk.byte_offset;
            }
            file.write_all(&chunk.data).await?;
            current_pos += chunk.data.len() as u64;
        }
        file.flush().await?;
        Ok::<(), std::io::Error>(())
    });

    let mut frame_buf = Vec::with_capacity(DATA_CHUNK_HEADER_LEN + DEFAULT_CHUNK_SIZE as usize);
    let mut hasher = Sha256::new();
    let mut received_bytes: u64 = 0;

    let segment_complete = loop {
        let msg_type = read_frame(&mut worker_stream, &mut frame_buf).await?;
        match msg_type {
            MessageType::DataChunk => {
                let chunk = DataChunkPayload::decode_payload(&frame_buf)?;
                if chunk.file_id != expected_file_id {
                    return Err(TransferError::ProtocolViolation(format!(
                        "unexpected file_id {}, expected {expected_file_id}",
                        chunk.file_id
                    )));
                }
                hasher.update(&chunk.data);
                received_bytes += chunk.data.len() as u64;
                tx.send(DiskChunk {
                    byte_offset: chunk.byte_offset,
                    data: chunk.data,
                })
                .await
                .map_err(|_| {
                    TransferError::ProtocolViolation("disk writer task terminated".to_string())
                })?;
            }
            MessageType::SegmentComplete => {
                break SegmentCompletePayload::decode(&frame_buf)?;
            }
            other => {
                return Err(TransferError::UnexpectedMessage {
                    expected: "DATA_CHUNK or SEGMENT_COMPLETE".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        }
    };

    // Close channel and wait for disk writer to flush all buffered chunks
    drop(tx);
    writer_handle
        .await
        .map_err(|e| TransferError::ProtocolViolation(format!("writer task panicked: {e}")))??;

    if received_bytes != expected_bytes {
        return Err(TransferError::ProtocolViolation(format!(
            "expected {expected_bytes} bytes, received {received_bytes}"
        )));
    }
    if segment_complete.file_id != expected_file_id
        || segment_complete.worker_index != expected_worker_index
    {
        return Err(TransferError::ProtocolViolation(
            "SEGMENT_COMPLETE metadata mismatch".to_string(),
        ));
    }

    let computed: [u8; 32] = hasher.finalize().into();
    if computed != segment_complete.sha256 {
        return Err(TransferError::HashMismatch {
            file_id: expected_file_id,
            worker_index: expected_worker_index,
        });
    }

    Ok(computed)
}

/// Sends a single file using up to `max_streams` parallel TCP worker connections
/// (for files > 16 MB) with `SO_SNDBUF`/`SO_RCVBUF` = 2 MB and streaming SHA-256.
pub async fn send_file_parallel(
    addr: SocketAddr,
    file_path: &Path,
    device_id: &str,
    device_name: &str,
    max_streams: u8,
) -> Result<TransferResult, TransferError> {
    send_file_parallel_with_tls(addr, file_path, device_id, device_name, max_streams, None).await
}

/// Sends a single file using up to `max_streams` parallel connections (plain TCP or TLS 1.3).
pub async fn send_file_parallel_with_tls(
    addr: SocketAddr,
    file_path: &Path,
    device_id: &str,
    device_name: &str,
    max_streams: u8,
    tls_connector: Option<Arc<TlsConnector>>,
) -> Result<TransferResult, TransferError> {
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| TransferError::InvalidPath(file_path.display().to_string()))?
        .to_string();

    let file_size = tokio::fs::metadata(file_path).await?.len();
    let mut ctrl_stream = connect_client_stream(addr, tls_connector.as_deref()).await?;
    let mut ctrl_buf = Vec::with_capacity(4096);

    // 1. HELLO -> HELLO_ACK
    let hello = HelloPayload {
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        max_streams: max_streams.clamp(1, 4),
        chunk_size: DEFAULT_CHUNK_SIZE,
    };
    write_frame(
        &mut ctrl_stream,
        MessageType::Hello,
        &serde_json::to_vec(&hello)?,
    )
    .await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    if msg_type != MessageType::HelloAck {
        return Err(TransferError::UnexpectedMessage {
            expected: "HELLO_ACK".to_string(),
            actual: format!("{msg_type:?}"),
        });
    }
    let hello_ack: HelloAckPayload = serde_json::from_slice(&ctrl_buf)?;
    if !hello_ack.accepted {
        return Err(TransferError::ProtocolViolation(
            "peer rejected HELLO".to_string(),
        ));
    }
    let session_token = hex_decode_32(&hello_ack.session_token)?;

    // 2. TRANSFER_OFFER -> TRANSFER_ACCEPT
    let transfer_uuid = Uuid::new_v4();
    let transfer_id = transfer_uuid.to_string();
    let offer = TransferOfferPayload {
        transfer_id: transfer_id.clone(),
        mode: "raw".to_string(),
        total_bytes: file_size,
        files: vec![FileEntry {
            file_id: 0,
            relative_path: file_name,
            size: file_size,
        }],
    };
    write_frame(
        &mut ctrl_stream,
        MessageType::TransferOffer,
        &serde_json::to_vec(&offer)?,
    )
    .await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    match msg_type {
        MessageType::TransferAccept => {}
        MessageType::Error => {
            let err: ErrorPayload = serde_json::from_slice(&ctrl_buf)?;
            return Err(TransferError::RemoteError {
                code: err.code,
                message: err.message,
            });
        }
        other => {
            return Err(TransferError::UnexpectedMessage {
                expected: "TRANSFER_ACCEPT".to_string(),
                actual: format!("{other:?}"),
            });
        }
    }
    let accept: TransferAcceptPayload = serde_json::from_slice(&ctrl_buf)?;
    if !accept.accepted || accept.segments.is_empty() {
        return Err(TransferError::ProtocolViolation(
            "peer rejected TRANSFER_OFFER".to_string(),
        ));
    }

    // 3. Spawn parallel worker tasks for each segment
    let transfer_bytes = *transfer_uuid.as_bytes();
    let mut handles = Vec::with_capacity(accept.segments.len());
    for seg in accept.segments {
        let path_buf = file_path.to_path_buf();
        let tls_clone = tls_connector.clone();
        handles.push(tokio::spawn(async move {
            send_segment_worker(addr, &path_buf, session_token, transfer_bytes, seg, tls_clone).await
        }));
    }

    let mut total_sent = 0u64;
    let mut last_digest = [0u8; 32];
    for handle in handles {
        let (sent, digest) = handle
            .await
            .map_err(|e| TransferError::ProtocolViolation(format!("worker panicked: {e}")))??;
        total_sent += sent;
        last_digest = digest;
    }

    // 4. Await TRANSFER_ACK
    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    match msg_type {
        MessageType::TransferAck => {
            let ack: TransferAckPayload = serde_json::from_slice(&ctrl_buf)?;
            Ok(TransferResult {
                transfer_id: ack.transfer_id,
                file_path: file_path.to_path_buf(),
                bytes_transferred: total_sent,
                sha256: last_digest,
                verified: ack.verified,
            })
        }
        MessageType::Error => {
            let err: ErrorPayload = serde_json::from_slice(&ctrl_buf)?;
            Err(TransferError::RemoteError {
                code: err.code,
                message: err.message,
            })
        }
        other => Err(TransferError::UnexpectedMessage {
            expected: "TRANSFER_ACK".to_string(),
            actual: format!("{other:?}"),
        }),
    }
}

async fn send_segment_worker(
    addr: SocketAddr,
    file_path: &Path,
    session_token: [u8; 32],
    transfer_id: [u8; 16],
    seg: SegmentAssignment,
    tls_connector: Option<Arc<TlsConnector>>,
) -> Result<(u64, [u8; 32]), TransferError> {
    let mut worker_stream = connect_client_stream(addr, tls_connector.as_deref()).await?;
    let auth = WorkerAuthPayload {
        session_token,
        transfer_id,
        worker_index: seg.worker_index,
    };
    write_frame(&mut worker_stream, MessageType::WorkerAuth, &auth.encode()).await?;

    let mut file = File::open(file_path).await?;
    file.seek(SeekFrom::Start(seg.start_offset)).await?;

    let chunk_size = DEFAULT_CHUNK_SIZE as usize;
    let mut read_buf = vec![0u8; chunk_size];
    let mut frame_buf = Vec::with_capacity(HEADER_LEN + DATA_CHUNK_HEADER_LEN + chunk_size);
    let mut hasher = Sha256::new();
    let mut offset = seg.start_offset;
    let mut remaining = seg.end_offset.saturating_sub(seg.start_offset);

    while remaining > 0 {
        let to_read = (remaining as usize).min(chunk_size);
        let n = file.read(&mut read_buf[..to_read]).await?;
        if n == 0 {
            return Err(TransferError::ProtocolViolation(
                "unexpected EOF while reading segment".to_string(),
            ));
        }
        hasher.update(&read_buf[..n]);
        let chunk = DataChunkPayload {
            file_id: seg.file_id,
            byte_offset: offset,
            data: read_buf[..n].to_vec(),
        };
        chunk.encode_frame_into(&mut frame_buf)?;
        worker_stream.write_all(&frame_buf).await?;
        offset += n as u64;
        remaining -= n as u64;
    }

    let digest: [u8; 32] = hasher.finalize().into();
    let complete = SegmentCompletePayload {
        file_id: seg.file_id,
        worker_index: seg.worker_index,
        sha256: digest,
    };
    write_frame(
        &mut worker_stream,
        MessageType::SegmentComplete,
        &complete.encode(),
    )
    .await?;
    worker_stream.flush().await?;

    Ok((seg.end_offset.saturating_sub(seg.start_offset), digest))
}

/// Receives multiple parallel worker segments into a single pre-allocated `file`
/// using one dedicated disk writer task and a bounded backpressure queue.
pub async fn receive_parallel_segments<S>(
    mut file: File,
    workers: Vec<(SegmentAssignment, S)>,
) -> Result<(), TransferError>
where
    S: tokio::io::AsyncRead + Unpin + Send + 'static, {
    let (tx, mut rx) = mpsc::channel::<DiskChunk>(BOUNDED_QUEUE_CAPACITY * workers.len().max(1));

    let writer_handle = tokio::spawn(async move {
        let mut current_pos: u64 = 0;
        while let Some(chunk) = rx.recv().await {
            if chunk.byte_offset != current_pos {
                file.seek(SeekFrom::Start(chunk.byte_offset)).await?;
                current_pos = chunk.byte_offset;
            }
            file.write_all(&chunk.data).await?;
            current_pos += chunk.data.len() as u64;
        }
        file.flush().await?;
        Ok::<(), std::io::Error>(())
    });

    let mut reader_handles = Vec::with_capacity(workers.len());
    for (seg, mut worker_stream) in workers {
        let tx_clone = tx.clone();
        reader_handles.push(tokio::spawn(async move {
            let mut frame_buf =
                Vec::with_capacity(DATA_CHUNK_HEADER_LEN + DEFAULT_CHUNK_SIZE as usize);
            let mut hasher = Sha256::new();
            let mut received_bytes: u64 = 0;
            let expected_bytes = seg.end_offset.saturating_sub(seg.start_offset);

            let segment_complete = loop {
                let msg_type = read_frame(&mut worker_stream, &mut frame_buf).await?;
                match msg_type {
                    MessageType::DataChunk => {
                        let chunk = DataChunkPayload::decode_payload(&frame_buf)?;
                        if chunk.file_id != seg.file_id {
                            return Err(TransferError::ProtocolViolation(format!(
                                "unexpected file_id {}, expected {}",
                                chunk.file_id, seg.file_id
                            )));
                        }
                        hasher.update(&chunk.data);
                        received_bytes += chunk.data.len() as u64;
                        tx_clone
                            .send(DiskChunk {
                                byte_offset: chunk.byte_offset,
                                data: chunk.data,
                            })
                            .await
                            .map_err(|_| {
                                TransferError::ProtocolViolation(
                                    "disk writer task terminated".to_string(),
                                )
                            })?;
                    }
                    MessageType::SegmentComplete => {
                        break SegmentCompletePayload::decode(&frame_buf)?;
                    }
                    other => {
                        return Err(TransferError::UnexpectedMessage {
                            expected: "DATA_CHUNK or SEGMENT_COMPLETE".to_string(),
                            actual: format!("{other:?}"),
                        });
                    }
                }
            };

            if received_bytes != expected_bytes {
                return Err(TransferError::ProtocolViolation(format!(
                    "expected {expected_bytes} bytes, received {received_bytes}"
                )));
            }
            if segment_complete.file_id != seg.file_id
                || segment_complete.worker_index != seg.worker_index
            {
                return Err(TransferError::ProtocolViolation(
                    "SEGMENT_COMPLETE metadata mismatch".to_string(),
                ));
            }
            let computed: [u8; 32] = hasher.finalize().into();
            if computed != segment_complete.sha256 {
                return Err(TransferError::HashMismatch {
                    file_id: seg.file_id,
                    worker_index: seg.worker_index,
                });
            }
            Ok::<(), TransferError>(())
        }));
    }
    drop(tx);

    for handle in reader_handles {
        handle
            .await
            .map_err(|e| TransferError::ProtocolViolation(format!("reader task panicked: {e}")))??;
    }
    writer_handle
        .await
        .map_err(|e| TransferError::ProtocolViolation(format!("writer task panicked: {e}")))??;

    Ok(())
}

/// Sends multiple small files as an uncompressed POSIX USTAR stream over a single
/// worker connection (`worker_index = 0`) without writing an intermediate `.tar` file.
pub async fn send_tar_stream(
    addr: SocketAddr,
    base_dir: &Path,
    files: &[PathBuf],
    device_id: &str,
    device_name: &str,
) -> Result<TransferResult, TransferError> {
    send_tar_stream_with_tls(addr, base_dir, files, device_id, device_name, None).await
}

/// Sends multiple small files as an uncompressed POSIX USTAR stream (plain TCP or TLS 1.3).
pub async fn send_tar_stream_with_tls(
    addr: SocketAddr,
    base_dir: &Path,
    files: &[PathBuf],
    device_id: &str,
    device_name: &str,
    tls_connector: Option<Arc<TlsConnector>>,
) -> Result<TransferResult, TransferError> {
    let mut entries = Vec::with_capacity(files.len());
    for (idx, path) in files.iter().enumerate() {
        let rel = path
            .strip_prefix(base_dir)
            .map_err(|_| TransferError::InvalidPath(path.display().to_string()))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let size = tokio::fs::metadata(path).await?.len();
        entries.push(FileEntry {
            file_id: idx as u32,
            relative_path: rel_str,
            size,
        });
    }
    let total_tar_bytes = calculate_tar_stream_size(&entries);

    let mut ctrl_stream = connect_client_stream(addr, tls_connector.as_deref()).await?;
    let mut ctrl_buf = Vec::with_capacity(4096);

    let hello = HelloPayload {
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        max_streams: 1,
        chunk_size: DEFAULT_CHUNK_SIZE,
    };
    write_frame(
        &mut ctrl_stream,
        MessageType::Hello,
        &serde_json::to_vec(&hello)?,
    )
    .await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    if msg_type != MessageType::HelloAck {
        return Err(TransferError::UnexpectedMessage {
            expected: "HELLO_ACK".to_string(),
            actual: format!("{msg_type:?}"),
        });
    }
    let hello_ack: HelloAckPayload = serde_json::from_slice(&ctrl_buf)?;
    let session_token = hex_decode_32(&hello_ack.session_token)?;

    let transfer_uuid = Uuid::new_v4();
    let transfer_id = transfer_uuid.to_string();
    let offer = TransferOfferPayload {
        transfer_id: transfer_id.clone(),
        mode: "tar_stream".to_string(),
        total_bytes: total_tar_bytes,
        files: entries.clone(),
    };
    write_frame(
        &mut ctrl_stream,
        MessageType::TransferOffer,
        &serde_json::to_vec(&offer)?,
    )
    .await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    if msg_type != MessageType::TransferAccept {
        return Err(TransferError::UnexpectedMessage {
            expected: "TRANSFER_ACCEPT".to_string(),
            actual: format!("{msg_type:?}"),
        });
    }
    let accept: TransferAcceptPayload = serde_json::from_slice(&ctrl_buf)?;
    if !accept.accepted || accept.segments.len() != 1 {
        return Err(TransferError::ProtocolViolation(
            "tar_stream requires exactly 1 segment".to_string(),
        ));
    }

    let mut worker_stream = connect_client_stream(addr, tls_connector.as_deref()).await?;
    let auth = WorkerAuthPayload {
        session_token,
        transfer_id: *transfer_uuid.as_bytes(),
        worker_index: 0,
    };
    write_frame(&mut worker_stream, MessageType::WorkerAuth, &auth.encode()).await?;

    let chunk_size = DEFAULT_CHUNK_SIZE as usize;
    let mut stream_buf = Vec::with_capacity(chunk_size);
    let mut frame_buf = Vec::with_capacity(HEADER_LEN + DATA_CHUNK_HEADER_LEN + chunk_size);
    let mut hasher = Sha256::new();
    let mut tar_offset: u64 = 0;

    async fn flush_tar_chunk(
        worker_stream: &mut ClientStream,
        stream_buf: &mut Vec<u8>,
        frame_buf: &mut Vec<u8>,
        hasher: &mut Sha256,
        tar_offset: &mut u64,
    ) -> Result<(), TransferError> {
        if stream_buf.is_empty() {
            return Ok(());
        }
        hasher.update(stream_buf.as_slice());
        let chunk = DataChunkPayload {
            file_id: 0,
            byte_offset: *tar_offset,
            data: std::mem::take(stream_buf),
        };
        chunk.encode_frame_into(frame_buf)?;
        worker_stream.write_all(frame_buf).await?;
        *tar_offset += chunk.data.len() as u64;
        Ok(())
    }

    async fn push_tar_bytes(
        bytes: &[u8],
        chunk_size: usize,
        worker_stream: &mut ClientStream,
        stream_buf: &mut Vec<u8>,
        frame_buf: &mut Vec<u8>,
        hasher: &mut Sha256,
        tar_offset: &mut u64,
    ) -> Result<(), TransferError> {
        let mut pos = 0;
        while pos < bytes.len() {
            let space = chunk_size - stream_buf.len();
            let take = space.min(bytes.len() - pos);
            stream_buf.extend_from_slice(&bytes[pos..pos + take]);
            pos += take;
            if stream_buf.len() == chunk_size {
                flush_tar_chunk(worker_stream, stream_buf, frame_buf, hasher, tar_offset).await?;
            }
        }
        Ok(())
    }

    let mut file_read_buf = vec![0u8; 64 * 1024];
    let zero_pad = [0u8; TAR_BLOCK_SIZE];

    for (path, entry) in files.iter().zip(entries.iter()) {
        let hdr = encode_ustar_header(&entry.relative_path, entry.size)?;
        push_tar_bytes(
            &hdr,
            chunk_size,
            &mut worker_stream,
            &mut stream_buf,
            &mut frame_buf,
            &mut hasher,
            &mut tar_offset,
        )
        .await?;

        let mut f = File::open(path).await?;
        loop {
            let n = f.read(&mut file_read_buf).await?;
            if n == 0 {
                break;
            }
            push_tar_bytes(
                &file_read_buf[..n],
                chunk_size,
                &mut worker_stream,
                &mut stream_buf,
                &mut frame_buf,
                &mut hasher,
                &mut tar_offset,
            )
            .await?;
        }

        let rem = (entry.size % TAR_BLOCK_SIZE as u64) as usize;
        if rem != 0 {
            let pad_len = TAR_BLOCK_SIZE - rem;
            push_tar_bytes(
                &zero_pad[..pad_len],
                chunk_size,
                &mut worker_stream,
                &mut stream_buf,
                &mut frame_buf,
                &mut hasher,
                &mut tar_offset,
            )
            .await?;
        }
    }

    // Two 512-byte EOF zero blocks
    push_tar_bytes(
        &zero_pad,
        chunk_size,
        &mut worker_stream,
        &mut stream_buf,
        &mut frame_buf,
        &mut hasher,
        &mut tar_offset,
    )
    .await?;
    push_tar_bytes(
        &zero_pad,
        chunk_size,
        &mut worker_stream,
        &mut stream_buf,
        &mut frame_buf,
        &mut hasher,
        &mut tar_offset,
    )
    .await?;
    flush_tar_chunk(
        &mut worker_stream,
        &mut stream_buf,
        &mut frame_buf,
        &mut hasher,
        &mut tar_offset,
    )
    .await?;

    let digest: [u8; 32] = hasher.finalize().into();
    let complete = SegmentCompletePayload {
        file_id: 0,
        worker_index: 0,
        sha256: digest,
    };
    write_frame(
        &mut worker_stream,
        MessageType::SegmentComplete,
        &complete.encode(),
    )
    .await?;
    worker_stream.flush().await?;

    let msg_type = read_frame(&mut ctrl_stream, &mut ctrl_buf).await?;
    match msg_type {
        MessageType::TransferAck => {
            let ack: TransferAckPayload = serde_json::from_slice(&ctrl_buf)?;
            Ok(TransferResult {
                transfer_id: ack.transfer_id,
                file_path: base_dir.to_path_buf(),
                bytes_transferred: tar_offset,
                sha256: digest,
                verified: ack.verified,
            })
        }
        MessageType::Error => {
            let err: ErrorPayload = serde_json::from_slice(&ctrl_buf)?;
            Err(TransferError::RemoteError {
                code: err.code,
                message: err.message,
            })
        }
        other => Err(TransferError::UnexpectedMessage {
            expected: "TRANSFER_ACK".to_string(),
            actual: format!("{other:?}"),
        }),
    }
}

/// Receives a `tar_stream` over a single worker connection (`worker_index = 0`)
/// using a bounded backpressure queue (`capacity = 8`) and extracts directly to `output_dir`.
pub async fn receive_tar_stream<S>(
    mut worker_stream: S,
    output_dir: PathBuf,
    expected_bytes: u64,
) -> Result<[u8; 32], TransferError>
where
    S: tokio::io::AsyncRead + Unpin + Send + 'static, {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(BOUNDED_QUEUE_CAPACITY);

    let extractor_handle = tokio::task::spawn_blocking(move || {
        let mut extractor = TarStreamExtractor::new(output_dir);
        while let Some(chunk) = rx.blocking_recv() {
            extractor.feed(&chunk)?;
        }
        extractor.finish()?;
        Ok::<(), TransferError>(())
    });

    let mut frame_buf = Vec::with_capacity(DATA_CHUNK_HEADER_LEN + DEFAULT_CHUNK_SIZE as usize);
    let mut hasher = Sha256::new();
    let mut received_bytes: u64 = 0;

    let segment_complete = loop {
        let msg_type = read_frame(&mut worker_stream, &mut frame_buf).await?;
        match msg_type {
            MessageType::DataChunk => {
                let chunk = DataChunkPayload::decode_payload(&frame_buf)?;
                hasher.update(&chunk.data);
                received_bytes += chunk.data.len() as u64;
                tx.send(chunk.data).await.map_err(|_| {
                    TransferError::ProtocolViolation("tar extractor task terminated".to_string())
                })?;
            }
            MessageType::SegmentComplete => {
                break SegmentCompletePayload::decode(&frame_buf)?;
            }
            other => {
                return Err(TransferError::UnexpectedMessage {
                    expected: "DATA_CHUNK or SEGMENT_COMPLETE".to_string(),
                    actual: format!("{other:?}"),
                });
            }
        }
    };

    drop(tx);
    extractor_handle
        .await
        .map_err(|e| TransferError::ProtocolViolation(format!("extractor panicked: {e}")))??;

    if received_bytes != expected_bytes {
        return Err(TransferError::ProtocolViolation(format!(
            "expected {expected_bytes} tar bytes, received {received_bytes}"
        )));
    }
    let computed: [u8; 32] = hasher.finalize().into();
    if computed != segment_complete.sha256 {
        return Err(TransferError::HashMismatch {
            file_id: 0,
            worker_index: 0,
        });
    }

    Ok(computed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::SingleStreamServer;
    use tempfile::tempdir;
    use tokio::sync::oneshot;

    #[test]
    fn sanitize_rejects_traversal() {
        assert!(sanitize_relative_path(Path::new("../evil.txt")).is_err());
        assert!(sanitize_relative_path(Path::new("/etc/passwd")).is_err());
        assert!(sanitize_relative_path(Path::new("sub/../evil.txt")).is_err());
        assert_eq!(
            sanitize_relative_path(Path::new("folder/video.mp4")).expect("valid path"),
            PathBuf::from("folder/video.mp4")
        );
    }

    #[tokio::test]
    async fn loopback_multi_chunk_transfer_2_5_mb() {
        let src_dir = tempdir().expect("src tempdir");
        let dst_dir = tempdir().expect("dst tempdir");
        let src_path = src_dir.path().join("sample_2_5mb.bin");

        // 2.5 MB deterministic pattern (spans 5 x 512 KB chunks)
        let data: Vec<u8> = (0..(2 * 1024 * 1024 + 512 * 1024))
            .map(|i| ((i * 31 + 7) % 256) as u8)
            .collect();
        tokio::fs::write(&src_path, &data)
            .await
            .expect("write src file");

        let server = SingleStreamServer::bind("127.0.0.1:0".parse().unwrap(), dst_dir.path().to_path_buf())
            .expect("bind server");
        let addr = server.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(server.run(shutdown_rx));

        let result = send_single_file(addr, &src_path, "dev-linux-1", "Linux-Test")
            .await
            .expect("send_single_file");

        assert!(result.verified);
        assert_eq!(result.bytes_transferred, data.len() as u64);

        let received = tokio::fs::read(dst_dir.path().join("sample_2_5mb.bin"))
            .await
            .expect("read dst file");
        assert_eq!(received, data);

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn loopback_zero_byte_file_transfer() {
        let src_dir = tempdir().expect("src tempdir");
        let dst_dir = tempdir().expect("dst tempdir");
        let src_path = src_dir.path().join("empty.bin");
        tokio::fs::write(&src_path, &[])
            .await
            .expect("write empty file");

        let server = SingleStreamServer::bind("127.0.0.1:0".parse().unwrap(), dst_dir.path().to_path_buf())
            .expect("bind server");
        let addr = server.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(server.run(shutdown_rx));

        let result = send_single_file(addr, &src_path, "dev-linux-1", "Linux-Test")
            .await
            .expect("send_single_file empty");

        assert!(result.verified);
        assert_eq!(result.bytes_transferred, 0);

        let received = tokio::fs::read(dst_dir.path().join("empty.bin"))
            .await
            .expect("read dst empty file");
        assert!(received.is_empty());

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn corrupted_segment_digest_returns_hash_mismatch() {
        let dst_dir = tempdir().expect("dst tempdir");
        let dst_path = dst_dir.path().join("corrupt.bin");
        let file = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&dst_path)
            .await
            .expect("open dst");
        file.set_len(4).await.expect("set_len");

        let listener = crate::server::bind_tuned_listener("127.0.0.1:0".parse().unwrap())
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");

        let client_task = tokio::spawn(async move {
            let mut stream = connect_tuned_stream(addr).await.expect("connect");
            let mut frame_buf = Vec::new();
            DataChunkPayload {
                file_id: 0,
                byte_offset: 0,
                data: vec![1, 2, 3, 4],
            }
            .encode_frame_into(&mut frame_buf)
            .expect("encode chunk");
            stream.write_all(&frame_buf).await.expect("write chunk");

            let bad_complete = SegmentCompletePayload {
                file_id: 0,
                worker_index: 0,
                sha256: [0xFF; 32],
            };
            write_frame(&mut stream, MessageType::SegmentComplete, &bad_complete.encode())
                .await
                .expect("write complete");
        });

        let (server_stream, _) = crate::server::accept_tuned_stream(&listener)
            .await
            .expect("accept");
        let err = receive_segment_to_file(server_stream, file, 0, 0, 4)
            .await
            .expect_err("must fail with hash mismatch");

        assert!(matches!(
            err,
            TransferError::HashMismatch {
                file_id: 0,
                worker_index: 0
            }
        ));
        let _ = client_task.await;
    }

    #[tokio::test]
    async fn loopback_parallel_4_streams_17_mb_file() {
        let src_dir = tempdir().expect("src tempdir");
        let dst_dir = tempdir().expect("dst tempdir");
        let src_path = src_dir.path().join("large_17mb.bin");

        let size = 17 * 1024 * 1024 + 123;
        let data: Vec<u8> = (0..size).map(|i| ((i * 17 + 3) % 256) as u8).collect();
        tokio::fs::write(&src_path, &data)
            .await
            .expect("write 17mb file");

        let server = SingleStreamServer::bind("127.0.0.1:0".parse().unwrap(), dst_dir.path().to_path_buf())
            .expect("bind server");
        let addr = server.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(server.run(shutdown_rx));

        let result = send_file_parallel(addr, &src_path, "dev-linux-1", "Linux-Test", 4)
            .await
            .expect("send_file_parallel");

        assert!(result.verified);
        assert_eq!(result.bytes_transferred, data.len() as u64);

        let received = tokio::fs::read(dst_dir.path().join("large_17mb.bin"))
            .await
            .expect("read dst 17mb");
        assert_eq!(received, data);

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn loopback_tar_stream_12_small_files() {
        let src_dir = tempdir().expect("src tempdir");
        let dst_dir = tempdir().expect("dst tempdir");
        tokio::fs::create_dir_all(src_dir.path().join("nested"))
            .await
            .expect("mkdir nested");

        let mut files = Vec::new();
        for i in 0..12 {
            let rel = if i % 2 == 0 {
                format!("file_{i}.txt")
            } else {
                format!("nested/file_{i}.txt")
            };
            let full = src_dir.path().join(&rel);
            let content = format!("content-for-file-{i}-{}", "x".repeat(i * 100));
            tokio::fs::write(&full, content.as_bytes())
                .await
                .expect("write small file");
            files.push(full);
        }

        let server = SingleStreamServer::bind("127.0.0.1:0".parse().unwrap(), dst_dir.path().to_path_buf())
            .expect("bind server");
        let addr = server.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(server.run(shutdown_rx));

        let result = send_tar_stream(addr, src_dir.path(), &files, "dev-linux-1", "Linux-Test")
            .await
            .expect("send_tar_stream");

        assert!(result.verified);

        for i in 0..12 {
            let rel = if i % 2 == 0 {
                format!("file_{i}.txt")
            } else {
                format!("nested/file_{i}.txt")
            };
            let expected = format!("content-for-file-{i}-{}", "x".repeat(i * 100));
            let actual = tokio::fs::read_to_string(dst_dir.path().join(&rel))
                .await
                .expect("read extracted file");
            assert_eq!(actual, expected);
        }

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }
}
