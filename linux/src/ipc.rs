use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("empty IPC response")]
    EmptyResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponse {
    Status {
        device_name: String,
        port: u16,
        fingerprint: String,
        pairing_pin: String,
        rmem_max_bytes: Option<u64>,
        rmem_warning: Option<String>,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct DaemonStatus {
    pub device_name: String,
    pub port: u16,
    pub fingerprint: String,
    pub pairing_pin: String,
    pub rmem_max_bytes: Option<u64>,
    pub rmem_warning: Option<String>,
}

pub struct IpcServer {
    listener: UnixListener,
    status: DaemonStatus,
}

impl IpcServer {
    pub fn bind(socket_path: &Path, status: DaemonStatus) -> Result<Self, IpcError> {
        if socket_path.exists() {
            std::fs::remove_file(socket_path)?;
        }
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let listener = UnixListener::bind(socket_path)?;
        Ok(Self { listener, status })
    }

    pub async fn run(&self, shutdown_tx: watch::Sender<bool>) -> Result<(), IpcError> {
        let mut shutdown_rx = shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (stream, _) = accept_res?;
                    let status = self.status.clone();
                    let tx = shutdown_tx.clone();
                    tokio::spawn(async move {
                        let _ = handle_client(stream, status, tx).await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_client(
    stream: UnixStream,
    status: DaemonStatus,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), IpcError> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let bytes_read = buf_reader.read_line(&mut line).await?;
    if bytes_read == 0 {
        return Ok(());
    }

    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(IpcRequest::Status) => IpcResponse::Status {
            device_name: status.device_name,
            port: status.port,
            fingerprint: status.fingerprint,
            pairing_pin: status.pairing_pin,
            rmem_max_bytes: status.rmem_max_bytes,
            rmem_warning: status.rmem_warning,
        },
        Ok(IpcRequest::Shutdown) => {
            let _ = shutdown_tx.send(true);
            IpcResponse::Ok {
                message: "shutdown initiated".to_string(),
            }
        }
        Err(err) => IpcResponse::Error {
            message: format!("invalid request: {err}"),
        },
    };

    let mut encoded = serde_json::to_string(&response)?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn send_ipc_request(
    socket_path: &Path,
    req: &IpcRequest,
) -> Result<IpcResponse, IpcError> {
    let stream = UnixStream::connect(socket_path).await?;
    let (reader, mut writer) = stream.into_split();

    let mut encoded = serde_json::to_string(req)?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;

    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let bytes_read = buf_reader.read_line(&mut line).await?;
    if bytes_read == 0 {
        return Err(IpcError::EmptyResponse);
    }

    let response = serde_json::from_str::<IpcResponse>(line.trim())?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            device_name: "linux-test".to_string(),
            port: 49152,
            fingerprint: "a".repeat(64),
            pairing_pin: "123456".to_string(),
            rmem_max_bytes: Some(2_097_152),
            rmem_warning: None,
        }
    }

    #[tokio::test]
    async fn status_round_trip() {
        let dir = tempdir().expect("tempdir");
        let sock_path = dir.path().join("lanxfer.sock");

        let server = IpcServer::bind(&sock_path, sample_status()).expect("bind");
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let tx_clone = shutdown_tx.clone();

        let handle = tokio::spawn(async move { server.run(tx_clone).await });

        let resp = send_ipc_request(&sock_path, &IpcRequest::Status)
            .await
            .expect("send status");

        match resp {
            IpcResponse::Status {
                device_name,
                port,
                pairing_pin,
                ..
            } => {
                assert_eq!(device_name, "linux-test");
                assert_eq!(port, 49152);
                assert_eq!(pairing_pin, "123456");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[tokio::test]
    async fn shutdown_signals_watch_channel() {
        let dir = tempdir().expect("tempdir");
        let sock_path = dir.path().join("lanxfer.sock");

        let server = IpcServer::bind(&sock_path, sample_status()).expect("bind");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(async move { server.run(shutdown_tx).await });

        let resp = send_ipc_request(&sock_path, &IpcRequest::Shutdown)
            .await
            .expect("send shutdown");

        assert!(matches!(resp, IpcResponse::Ok { .. }));
        assert!(*shutdown_rx.borrow());
        let _ = handle.await;
    }

    #[tokio::test]
    async fn malformed_json_returns_error_response() {
        let dir = tempdir().expect("tempdir");
        let sock_path = dir.path().join("lanxfer.sock");

        let server = IpcServer::bind(&sock_path, sample_status()).expect("bind");
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let tx_clone = shutdown_tx.clone();

        let handle = tokio::spawn(async move { server.run(tx_clone).await });

        let stream = UnixStream::connect(&sock_path).await.expect("connect");
        let (reader, mut writer) = stream.into_split();
        writer.write_all(b"{not valid json}\n").await.expect("write");
        writer.flush().await.expect("flush");

        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();
        buf_reader.read_line(&mut line).await.expect("read");
        let resp: IpcResponse = serde_json::from_str(line.trim()).expect("parse");
        assert!(matches!(resp, IpcResponse::Error { .. }));

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }
}
