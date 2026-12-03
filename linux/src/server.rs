use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{oneshot, Mutex};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

use crate::protocol::{
    read_frame, write_frame, ErrorPayload, HelloAckPayload, HelloPayload, MessageType,
    SegmentAssignment, TransferAcceptPayload, TransferAckPayload, TransferOfferPayload,
    WorkerAuthPayload, DEFAULT_CHUNK_SIZE,
};
use crate::transfer::{
    hex_decode_32, hex_encode, receive_parallel_segments, receive_tar_stream,
    sanitize_relative_path, TransferError,
};

pub const SOCKET_BUFFER_SIZE: u32 = 2 * 1024 * 1024; // 2 MB
pub const PARALLEL_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024; // 16 MB
pub const MAX_PARALLEL_STREAMS: u8 = 4;

/// Computes segment assignments for `TRANSFER_ACCEPT`.
/// Enforces 1 segment for `tar_stream` or `total_bytes <= 16 MB`.
pub fn compute_segments(
    mode: &str,
    file_id: u32,
    total_bytes: u64,
    agreed_streams: u8,
) -> Vec<SegmentAssignment> {
    let streams = agreed_streams.clamp(1, MAX_PARALLEL_STREAMS);
    if mode == "tar_stream" || total_bytes <= PARALLEL_THRESHOLD_BYTES || streams <= 1 {
        return vec![SegmentAssignment {
            file_id,
            worker_index: 0,
            start_offset: 0,
            end_offset: total_bytes,
        }];
    }

    let count = streams as u64;
    let base_len = total_bytes / count;
    let mut segments = Vec::with_capacity(streams as usize);
    let mut offset = 0u64;
    for idx in 0..streams {
        let end = if idx == streams - 1 {
            total_bytes
        } else {
            offset + base_len
        };
        segments.push(SegmentAssignment {
            file_id,
            worker_index: idx,
            start_offset: offset,
            end_offset: end,
        });
        offset = end;
    }
    segments
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WorkerKey {
    session_token: [u8; 32],
    transfer_id: [u8; 16],
    worker_index: u8,
}

type PendingWorkers<S> = Arc<Mutex<HashMap<WorkerKey, oneshot::Sender<S>>>>;

/// Binds a `TcpListener` with `SO_REUSEADDR`, `SO_RCVBUF`, and `SO_SNDBUF` tuned
/// before `bind()` so TCP window scaling (RFC 7323) is negotiated properly.
pub fn bind_tuned_listener(addr: SocketAddr) -> Result<TcpListener, TransferError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.bind(addr)?;
    Ok(socket.listen(128)?)
}

/// Connects a `TcpStream` with `SO_REUSEADDR`, `SO_RCVBUF`, and `SO_SNDBUF` tuned
/// before `connect()`, and enables `TCP_NODELAY` after connecting.
pub async fn connect_tuned_stream(addr: SocketAddr) -> Result<TcpStream, TransferError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
    let stream = socket.connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Accepts a connection from `listener` and enables `TCP_NODELAY`.
pub async fn accept_tuned_stream(
    listener: &TcpListener,
) -> Result<(TcpStream, SocketAddr), TransferError> {
    let (stream, addr) = listener.accept().await?;
    stream.set_nodelay(true)?;
    Ok((stream, addr))
}

pub struct SingleStreamServer {
    listener: TcpListener,
    output_dir: PathBuf,
    pending_workers: PendingWorkers<TcpStream>,
}

impl SingleStreamServer {
    pub fn bind(addr: SocketAddr, output_dir: PathBuf) -> Result<Self, TransferError> {
        let listener = bind_tuned_listener(addr)?;
        Ok(Self {
            listener,
            output_dir,
            pending_workers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransferError> {
        Ok(self.listener.local_addr()?)
    }

    /// Runs the accept loop until `shutdown` is signaled or an accept error occurs.
    pub async fn run(
        self,
        mut shutdown: oneshot::Receiver<()>,
    ) -> Result<(), TransferError> {
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    return Ok(());
                }
                accept_res = accept_tuned_stream(&self.listener) => {
                    let (stream, _peer) = accept_res?;
                    let output_dir = self.output_dir.clone();
                    let pending_workers = Arc::clone(&self.pending_workers);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, output_dir, pending_workers).await;
                    });
                }
            }
        }
    }
}

async fn handle_connection<S>(
    mut stream: S,
    output_dir: PathBuf,
    pending_workers: PendingWorkers<S>,
) -> Result<(), TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static, {
    let mut buf = Vec::with_capacity(DEFAULT_CHUNK_SIZE as usize + 12);
    let msg_type = read_frame(&mut stream, &mut buf).await?;

    match msg_type {
        MessageType::Hello => {
            let hello: HelloPayload = serde_json::from_slice(&buf)?;
            handle_control_stream(stream, output_dir, pending_workers, hello, &mut buf).await
        }
        MessageType::WorkerAuth => {
            let auth = WorkerAuthPayload::decode(&buf)?;
            let key = WorkerKey {
                session_token: auth.session_token,
                transfer_id: auth.transfer_id,
                worker_index: auth.worker_index,
            };
            let tx = {
                let mut guard = pending_workers.lock().await;
                guard.remove(&key)
            };
            if let Some(sender) = tx {
                let _ = sender.send(stream);
            }
            Ok(())
        }
        other => Err(TransferError::UnexpectedMessage {
            expected: "HELLO or WORKER_AUTH".to_string(),
            actual: format!("{other:?}"),
        }),
    }
}

async fn handle_control_stream<S>(
    mut stream: S,
    output_dir: PathBuf,
    pending_workers: PendingWorkers<S>,
    hello: HelloPayload,
    buf: &mut Vec<u8>,
) -> Result<(), TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static, {
    // Generate 32-byte random session token (2x UUIDv4 = 32 bytes)
    let mut session_token = [0u8; 32];
    session_token[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    session_token[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let session_token_hex = hex_encode(&session_token);
    let agreed_streams = hello.max_streams.clamp(1, MAX_PARALLEL_STREAMS);

    let hello_ack = HelloAckPayload {
        accepted: true,
        session_token: session_token_hex.clone(),
        agreed_streams,
        agreed_chunk_size: DEFAULT_CHUNK_SIZE,
    };
    let hello_ack_bytes = serde_json::to_vec(&hello_ack)?;
    write_frame(&mut stream, MessageType::HelloAck, &hello_ack_bytes).await?;

    // Expect TRANSFER_OFFER
    let msg_type = read_frame(&mut stream, buf).await?;
    if msg_type != MessageType::TransferOffer {
        return Err(TransferError::UnexpectedMessage {
            expected: "TRANSFER_OFFER".to_string(),
            actual: format!("{msg_type:?}"),
        });
    }
    let offer: TransferOfferPayload = serde_json::from_slice(buf)?;
    let transfer_uuid = Uuid::parse_str(&offer.transfer_id)
        .map_err(|e| TransferError::ProtocolViolation(format!("invalid transfer_id UUID: {e}")))?;

    match offer.mode.as_str() {
        "raw" => {
            if offer.files.len() != 1 {
                let err = ErrorPayload {
                    code: "UNSUPPORTED_MODE".to_string(),
                    message: "raw mode requires exactly 1 file".to_string(),
                };
                let _ = write_frame(&mut stream, MessageType::Error, &serde_json::to_vec(&err)?).await;
                return Err(TransferError::ProtocolViolation(err.message));
            }
            let file_entry = &offer.files[0];
            let safe_rel = sanitize_relative_path(Path::new(&file_entry.relative_path))?;
            let dest_path = output_dir.join(&safe_rel);
            if let Some(parent) = dest_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }

            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&dest_path)
                .await?;
            file.set_len(file_entry.size).await?;

            let segments = compute_segments("raw", file_entry.file_id, file_entry.size, agreed_streams);
            let mut worker_rxs = Vec::with_capacity(segments.len());
            let mut worker_keys = Vec::with_capacity(segments.len());
            {
                let mut guard = pending_workers.lock().await;
                for seg in &segments {
                    let key = WorkerKey {
                        session_token,
                        transfer_id: *transfer_uuid.as_bytes(),
                        worker_index: seg.worker_index,
                    };
                    let (tx, rx) = oneshot::channel();
                    guard.insert(key.clone(), tx);
                    worker_keys.push(key);
                    worker_rxs.push((seg.clone(), rx));
                }
            }

            let accept = TransferAcceptPayload {
                transfer_id: offer.transfer_id.clone(),
                accepted: true,
                segments,
            };
            write_frame(
                &mut stream,
                MessageType::TransferAccept,
                &serde_json::to_vec(&accept)?,
            )
            .await?;

            let mut workers = Vec::with_capacity(worker_rxs.len());
            for (seg, rx) in worker_rxs {
                match rx.await {
                    Ok(ws) => workers.push((seg, ws)),
                    Err(_) => {
                        let mut guard = pending_workers.lock().await;
                        for k in &worker_keys {
                            guard.remove(k);
                        }
                        return Err(TransferError::ProtocolViolation(
                            "worker stream did not connect".to_string(),
                        ));
                    }
                }
            }

            match receive_parallel_segments(file, workers).await {
                Ok(()) => {
                    let ack = TransferAckPayload {
                        transfer_id: offer.transfer_id,
                        verified: true,
                    };
                    write_frame(
                        &mut stream,
                        MessageType::TransferAck,
                        &serde_json::to_vec(&ack)?,
                    )
                    .await?;
                    Ok(())
                }
                Err(e) => {
                    let _ = tokio::fs::remove_file(&dest_path).await;
                    let code = match &e {
                        TransferError::HashMismatch { .. } => "SEGMENT_HASH_MISMATCH",
                        _ => "TRANSFER_FAILED",
                    };
                    let err = ErrorPayload {
                        code: code.to_string(),
                        message: e.to_string(),
                    };
                    let _ = write_frame(&mut stream, MessageType::Error, &serde_json::to_vec(&err)?).await;
                    Err(e)
                }
            }
        }
        "tar_stream" => {
            let segments = compute_segments("tar_stream", 0, offer.total_bytes, 1);
            let key = WorkerKey {
                session_token,
                transfer_id: *transfer_uuid.as_bytes(),
                worker_index: 0,
            };
            let (worker_tx, worker_rx) = oneshot::channel();
            {
                let mut guard = pending_workers.lock().await;
                guard.insert(key.clone(), worker_tx);
            }

            let accept = TransferAcceptPayload {
                transfer_id: offer.transfer_id.clone(),
                accepted: true,
                segments,
            };
            write_frame(
                &mut stream,
                MessageType::TransferAccept,
                &serde_json::to_vec(&accept)?,
            )
            .await?;

            let worker_stream = match worker_rx.await {
                Ok(ws) => ws,
                Err(_) => {
                    let mut guard = pending_workers.lock().await;
                    guard.remove(&key);
                    return Err(TransferError::ProtocolViolation(
                        "tar_stream worker did not connect".to_string(),
                    ));
                }
            };

            match receive_tar_stream(worker_stream, output_dir, offer.total_bytes).await {
                Ok(_digest) => {
                    let ack = TransferAckPayload {
                        transfer_id: offer.transfer_id,
                        verified: true,
                    };
                    write_frame(
                        &mut stream,
                        MessageType::TransferAck,
                        &serde_json::to_vec(&ack)?,
                    )
                    .await?;
                    Ok(())
                }
                Err(e) => {
                    let code = match &e {
                        TransferError::HashMismatch { .. } => "SEGMENT_HASH_MISMATCH",
                        _ => "TRANSFER_FAILED",
                    };
                    let err = ErrorPayload {
                        code: code.to_string(),
                        message: e.to_string(),
                    };
                    let _ = write_frame(&mut stream, MessageType::Error, &serde_json::to_vec(&err)?).await;
                    Err(e)
                }
            }
        }
        other => {
            let err = ErrorPayload {
                code: "UNSUPPORTED_MODE".to_string(),
                message: format!("unsupported transfer mode: {other}"),
            };
            let _ = write_frame(&mut stream, MessageType::Error, &serde_json::to_vec(&err)?).await;
            Err(TransferError::ProtocolViolation(err.message))
        }
    }
}

/// Decodes a 64-char hex string into 32 raw bytes.
pub fn parse_session_token(hex: &str) -> Result<[u8; 32], TransferError> {
    hex_decode_32(hex)
}

/// TLS 1.3-enabled transfer server with pre-connect 2 MB socket tuning and session resumption.
pub struct TlsTransferServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    output_dir: PathBuf,
    pending_workers: PendingWorkers<tokio_rustls::server::TlsStream<TcpStream>>,
}

impl TlsTransferServer {
    pub fn bind(
        addr: SocketAddr,
        server_config: Arc<tokio_rustls::rustls::ServerConfig>,
        output_dir: PathBuf,
    ) -> Result<Self, TransferError> {
        let listener = bind_tuned_listener(addr)?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(server_config),
            output_dir,
            pending_workers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransferError> {
        Ok(self.listener.local_addr()?)
    }

    /// Runs the TLS accept loop until `shutdown` is signaled.
    pub async fn run(
        self,
        mut shutdown: oneshot::Receiver<()>,
    ) -> Result<(), TransferError> {
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    return Ok(());
                }
                accept_res = accept_tuned_stream(&self.listener) => {
                    let (stream, _peer) = accept_res?;
                    let acceptor = self.acceptor.clone();
                    let output_dir = self.output_dir.clone();
                    let pending_workers = Arc::clone(&self.pending_workers);
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acceptor.accept(stream).await {
                            let _ = handle_connection(tls_stream, output_dir, pending_workers).await;
                        }
                    });
                }
            }
        }
    }
}

/// Connects a tuned TCP stream (2 MB pre-connect buffers + `TCP_NODELAY`) and performs a TLS 1.3 handshake.
pub async fn connect_tuned_tls_stream(
    addr: SocketAddr,
    server_name: &str,
    connector: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransferError> {
    let tcp = connect_tuned_stream(addr).await?;
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| TransferError::ProtocolViolation(format!("invalid server name: {e}")))?;
    let tls_stream = connector
        .connect(name, tcp)
        .await
        .map_err(|e| TransferError::ProtocolViolation(format!("TLS handshake failed: {e}")))?;
    Ok(tls_stream)
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use crate::protocol::{FileEntry, SegmentCompletePayload, DEFAULT_CHUNK_SIZE};
    use crate::tls::{build_client_config, build_server_config, generate_self_signed_identity};
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    #[tokio::test]
    async fn tls_end_to_end_transfer_uses_tls13_aes128_gcm() {
        let dir = TempDir::new().unwrap();
        let src_path = dir.path().join("sample.bin");
        let payload = vec![0x5A_u8; 64 * 1024];
        tokio::fs::write(&src_path, &payload).await.unwrap();

        let out_dir = dir.path().join("out");
        tokio::fs::create_dir_all(&out_dir).await.unwrap();

        let identity = generate_self_signed_identity("linux-test").unwrap();
        let server_cfg = build_server_config(&identity).unwrap();
        let server = TlsTransferServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            out_dir.clone(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move { server.run(shutdown_rx).await });

        let client_cfg = build_client_config(&identity.fingerprint_hex).unwrap();
        let connector = TlsConnector::from(client_cfg);

        let mut ctrl = connect_tuned_tls_stream(addr, "localhost", &connector)
            .await
            .unwrap();

        // Verify negotiated TLS 1.3 & TLS_AES_128_GCM_SHA256
        let (_, conn) = ctrl.get_ref();
        assert_eq!(
            conn.protocol_version(),
            Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            conn.negotiated_cipher_suite().map(|cs| cs.suite()),
            Some(tokio_rustls::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        );

        let mut buf = Vec::with_capacity(64 * 1024);
        let hello = HelloPayload {
            device_id: Uuid::new_v4().to_string(),
            device_name: "client-test".to_string(),
            max_streams: 1,
            chunk_size: DEFAULT_CHUNK_SIZE,
        };
        write_frame(&mut ctrl, MessageType::Hello, &serde_json::to_vec(&hello).unwrap())
            .await
            .unwrap();
        assert_eq!(read_frame(&mut ctrl, &mut buf).await.unwrap(), MessageType::HelloAck);
        let ack: HelloAckPayload = serde_json::from_slice(&buf).unwrap();
        let session_token = parse_session_token(&ack.session_token).unwrap();

        let transfer_uuid = Uuid::new_v4();
        let offer = TransferOfferPayload {
            transfer_id: transfer_uuid.to_string(),
            mode: "raw".to_string(),
            total_bytes: payload.len() as u64,
            files: vec![FileEntry {
                file_id: 0,
                relative_path: "sample.bin".to_string(),
                size: payload.len() as u64,
            }],
        };
        write_frame(
            &mut ctrl,
            MessageType::TransferOffer,
            &serde_json::to_vec(&offer).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            read_frame(&mut ctrl, &mut buf).await.unwrap(),
            MessageType::TransferAccept
        );
        let accept: TransferAcceptPayload = serde_json::from_slice(&buf).unwrap();
        let seg = &accept.segments[0];

        let mut worker = connect_tuned_tls_stream(addr, "localhost", &connector)
            .await
            .unwrap();
        let auth = WorkerAuthPayload {
            session_token,
            transfer_id: *transfer_uuid.as_bytes(),
            worker_index: seg.worker_index,
        };
        write_frame(&mut worker, MessageType::WorkerAuth, &auth.encode())
            .await
            .unwrap();

        let mut chunk_payload = Vec::with_capacity(12 + payload.len());
        chunk_payload.extend_from_slice(&seg.file_id.to_be_bytes());
        chunk_payload.extend_from_slice(&0u64.to_be_bytes());
        chunk_payload.extend_from_slice(&payload);
        write_frame(&mut worker, MessageType::DataChunk, &chunk_payload)
            .await
            .unwrap();
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let complete = SegmentCompletePayload {
            file_id: seg.file_id,
            worker_index: seg.worker_index,
            sha256: digest,
        };
        write_frame(&mut worker, MessageType::SegmentComplete, &complete.encode())
            .await
            .unwrap();

        assert_eq!(
            read_frame(&mut ctrl, &mut buf).await.unwrap(),
            MessageType::TransferAck
        );
        let transfer_ack: TransferAckPayload = serde_json::from_slice(&buf).unwrap();
        assert!(transfer_ack.verified);

        let received = tokio::fs::read(out_dir.join("sample.bin")).await.unwrap();
        assert_eq!(received, payload);

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn tls_rejects_mismatched_fingerprint() {
        let dir = TempDir::new().unwrap();
        let identity = generate_self_signed_identity("linux-test").unwrap();
        let server_cfg = build_server_config(&identity).unwrap();
        let server = TlsTransferServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let _server_task = tokio::spawn(async move { server.run(shutdown_rx).await });

        let wrong_fp = "ff".repeat(32);
        let client_cfg = build_client_config(&wrong_fp).unwrap();
        let connector = TlsConnector::from(client_cfg);

        let res = connect_tuned_tls_stream(addr, "localhost", &connector).await;
        assert!(res.is_err());

        let _ = shutdown_tx.send(());
    }
}
