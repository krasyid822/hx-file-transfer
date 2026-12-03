use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lanxfer_linux::discovery::{
    check_kernel_rmem_max, DiscoveryEvent, MdnsService, ServiceAdvertisementConfig,
};
use lanxfer_linux::ipc::{send_ipc_request, DaemonStatus, IpcRequest, IpcServer};
use lanxfer_linux::server::TlsTransferServer;
use lanxfer_linux::tar_stream::should_use_tar_stream;
use lanxfer_linux::tls::{
    build_client_config, build_server_config, derive_pairing_pin, format_pairing_qr,
    generate_self_signed_identity, PairingInfo,
};
use lanxfer_linux::transfer::{
    hex_encode, send_file_parallel_with_tls, send_single_file_with_tls, send_tar_stream_with_tls,
};
use lanxfer_linux::tui::run_tui;
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsConnector;

#[derive(Debug, PartialEq, Eq)]
enum CliCommand {
    Daemon {
        port: u16,
        output_dir: PathBuf,
        device_name: String,
        ipc_socket: Option<PathBuf>,
    },
    Send {
        target: String,
        files: Vec<PathBuf>,
        fingerprint: Option<String>,
        streams: Option<u8>,
        tar: bool,
    },
    Discover {
        timeout_secs: u64,
    },
    Ipc {
        socket: PathBuf,
        action: IpcAction,
    },
    Tui {
        output_dir: PathBuf,
        device_name: String,
    },
    Help,
}

#[derive(Debug, PartialEq, Eq)]
enum IpcAction {
    Status,
    Shutdown,
}

fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Ok(CliCommand::Help);
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CliCommand::Help),
        "daemon" => {
            let mut port: u16 = 0;
            let mut output_dir = PathBuf::from(".");
            let mut device_name = "lanxfer-linux".to_string();
            let mut ipc_socket: Option<PathBuf> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--port" => {
                        i += 1;
                        let val = args.get(i).ok_or("--port requires a value")?;
                        port = val
                            .parse::<u16>()
                            .map_err(|e| format!("invalid --port '{val}': {e}"))?;
                    }
                    "--output-dir" => {
                        i += 1;
                        let val = args.get(i).ok_or("--output-dir requires a value")?;
                        output_dir = PathBuf::from(val);
                    }
                    "--device-name" => {
                        i += 1;
                        let val = args.get(i).ok_or("--device-name requires a value")?;
                        device_name = val.clone();
                    }
                    "--ipc-socket" => {
                        i += 1;
                        let val = args.get(i).ok_or("--ipc-socket requires a value")?;
                        ipc_socket = Some(PathBuf::from(val));
                    }
                    other => return Err(format!("unknown daemon option: {other}")),
                }
                i += 1;
            }

            Ok(CliCommand::Daemon {
                port,
                output_dir,
                device_name,
                ipc_socket,
            })
        }
        "send" => {
            let mut target: Option<String> = None;
            let mut files: Vec<PathBuf> = Vec::new();
            let mut fingerprint: Option<String> = None;
            let mut streams: Option<u8> = None;
            let mut tar = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" => {
                        i += 1;
                        let val = args.get(i).ok_or("--target requires a value")?;
                        target = Some(val.clone());
                    }
                    "--file" => {
                        i += 1;
                        let val = args.get(i).ok_or("--file requires a value")?;
                        files.push(PathBuf::from(val));
                    }
                    "--fingerprint" => {
                        i += 1;
                        let val = args.get(i).ok_or("--fingerprint requires a value")?;
                        fingerprint = Some(val.clone());
                    }
                    "--streams" => {
                        i += 1;
                        let val = args.get(i).ok_or("--streams requires a value")?;
                        let parsed = val
                            .parse::<u8>()
                            .map_err(|e| format!("invalid --streams '{val}': {e}"))?;
                        if !(1..=4).contains(&parsed) {
                            return Err("--streams must be between 1 and 4".to_string());
                        }
                        streams = Some(parsed);
                    }
                    "--tar" => {
                        tar = true;
                    }
                    other => return Err(format!("unknown send option: {other}")),
                }
                i += 1;
            }

            if files.is_empty() {
                return Err("send requires at least one --file <path>".to_string());
            }

            Ok(CliCommand::Send {
                target: target.ok_or("send requires --target <host:port>")?,
                files,
                fingerprint,
                streams,
                tar,
            })
        }
        "discover" => {
            let mut timeout_secs: u64 = 3;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--timeout" => {
                        i += 1;
                        let val = args.get(i).ok_or("--timeout requires a value")?;
                        timeout_secs = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --timeout '{val}': {e}"))?;
                    }
                    other => return Err(format!("unknown discover option: {other}")),
                }
                i += 1;
            }
            Ok(CliCommand::Discover { timeout_secs })
        }
        "ipc" => {
            let mut socket: Option<PathBuf> = None;
            let mut action: Option<IpcAction> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--socket" => {
                        i += 1;
                        let val = args.get(i).ok_or("--socket requires a value")?;
                        socket = Some(PathBuf::from(val));
                    }
                    "status" => action = Some(IpcAction::Status),
                    "shutdown" => action = Some(IpcAction::Shutdown),
                    other => return Err(format!("unknown ipc argument: {other}")),
                }
                i += 1;
            }

            Ok(CliCommand::Ipc {
                socket: socket.ok_or("ipc requires --socket <path>")?,
                action: action.ok_or("ipc requires action: status | shutdown")?,
            })
        }
        "tui" => {
            let mut output_dir = PathBuf::from(".");
            let mut device_name = "lanxfer-linux".to_string();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--output-dir" => {
                        i += 1;
                        let val = args.get(i).ok_or("--output-dir requires a value")?;
                        output_dir = PathBuf::from(val);
                    }
                    "--device-name" => {
                        i += 1;
                        let val = args.get(i).ok_or("--device-name requires a value")?;
                        device_name = val.clone();
                    }
                    other => return Err(format!("unknown tui option: {other}")),
                }
                i += 1;
            }
            Ok(CliCommand::Tui {
                output_dir,
                device_name,
            })
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn print_usage() {
    println!(
        "lanxfer-linux - High-speed LAN file transfer\n\n\
         USAGE:\n\
         \tlanxfer-linux daemon [--port <u16>] [--output-dir <path>] [--device-name <name>] [--ipc-socket <path>]\n\
         \tlanxfer-linux send --target <host:port> --file <path> [--file <path>...] [--fingerprint <hex>] [--streams <1..4>] [--tar]\n\
         \tlanxfer-linux discover [--timeout <secs>]\n\
         \tlanxfer-linux tui [--output-dir <path>] [--device-name <name>]\n\
         \tlanxfer-linux ipc --socket <path> <status|shutdown>\n\
         \tlanxfer-linux help"
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_cli_args(&args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("Error: {err}");
            print_usage();
            std::process::exit(2);
        }
    };

    if let Err(err) = run_command(cmd).await {
        eprintln!("Fatal: {err}");
        std::process::exit(1);
    }
}

async fn run_command(cmd: CliCommand) -> Result<(), String> {
    match cmd {
        CliCommand::Help => {
            print_usage();
            Ok(())
        }
        CliCommand::Daemon {
            port,
            output_dir,
            device_name,
            ipc_socket,
        } => run_daemon(port, &output_dir, &device_name, ipc_socket.as_deref()).await,
        CliCommand::Send {
            target,
            files,
            fingerprint,
            streams,
            tar,
        } => run_send(&target, &files, fingerprint.as_deref(), streams, tar).await,
        CliCommand::Discover { timeout_secs } => run_discover(timeout_secs).await,
        CliCommand::Ipc { socket, action } => run_ipc(&socket, action).await,
        CliCommand::Tui {
            output_dir,
            device_name,
        } => run_tui(output_dir, device_name).await,
    }
}

async fn run_daemon(
    port: u16,
    output_dir: &Path,
    device_name: &str,
    ipc_socket: Option<&Path>,
) -> Result<(), String> {
    let rmem_diag = check_kernel_rmem_max();
    if let Some(ref warning) = rmem_diag.warning {
        eprintln!("[WARN] {warning}");
    }

    let identity = generate_self_signed_identity(device_name).map_err(|e| e.to_string())?;
    let pin = derive_pairing_pin(&identity.fingerprint_hex).map_err(|e| e.to_string())?;
    let server_config = build_server_config(&identity).map_err(|e| e.to_string())?;

    let bind_addr: SocketAddr = format!("0.0.0.0:{port}")
        .parse()
        .map_err(|e| format!("invalid bind address: {e}"))?;
    let server = TlsTransferServer::bind(bind_addr, server_config, output_dir.to_path_buf())
        .map_err(|e| e.to_string())?;
    let actual_port = server.local_addr().map_err(|e| e.to_string())?.port();

    let qr_uri = format_pairing_qr(&PairingInfo {
        host: "0.0.0.0".to_string(),
        device_name: device_name.to_string(),
        fingerprint_hex: identity.fingerprint_hex.clone(),
        port: actual_port,
    });

    println!("Device:      {device_name}");
    println!("Listening:   0.0.0.0:{actual_port}");
    println!("Output dir:  {}", output_dir.display());
    println!("Fingerprint: {}", identity.fingerprint_hex);
    println!("Pairing PIN: {pin}");
    println!("Pairing QR:  {qr_uri}");

    let mdns = MdnsService::new().map_err(|e| e.to_string())?;
    let adv_fullname = mdns
        .advertise(&ServiceAdvertisementConfig {
            instance_name: device_name.to_string(),
            device_name: device_name.to_string(),
            os: "linux".to_string(),
            port: actual_port,
            fingerprint: identity.fingerprint_hex.clone(),
        })
        .map_err(|e| e.to_string())?;

    let (shutdown_watch_tx, mut shutdown_watch_rx) = watch::channel(false);
    let (server_shutdown_tx, server_shutdown_rx) = oneshot::channel::<()>();

    if let Some(sock_path) = ipc_socket {
        let status = DaemonStatus {
            device_name: device_name.to_string(),
            port: actual_port,
            fingerprint: identity.fingerprint_hex,
            pairing_pin: pin,
            rmem_max_bytes: rmem_diag.rmem_max,
            rmem_warning: rmem_diag.warning,
        };
        let ipc_server = IpcServer::bind(sock_path, status).map_err(|e| e.to_string())?;
        let tx_clone = shutdown_watch_tx.clone();
        println!("IPC socket:  {}", sock_path.display());
        tokio::spawn(async move {
            let _ = ipc_server.run(tx_clone).await;
        });
    }

    let server_handle = tokio::spawn(async move { server.run(server_shutdown_rx).await });

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            println!("\nShutting down...");
        }
        _ = shutdown_watch_rx.changed() => {
            println!("Shutdown requested via IPC.");
        }
    }

    let _ = shutdown_watch_tx.send(true);
    let _ = server_shutdown_tx.send(());
    let _ = mdns.unadvertise(&adv_fullname);
    let _ = server_handle.await;

    Ok(())
}

const PARALLEL_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    } else if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    path.to_path_buf()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn expand_input_paths(inputs: &[PathBuf]) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let mut expanded_files = Vec::new();
    let mut single_dir_base: Option<PathBuf> = None;

    for raw in inputs {
        let path = expand_tilde(raw);
        let meta = std::fs::metadata(&path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.is_dir() {
            if inputs.len() == 1 {
                single_dir_base = Some(path.clone());
            }
            collect_files_recursive(&path, &mut expanded_files)?;
        } else if meta.is_file() {
            expanded_files.push(path);
        }
    }

    if expanded_files.is_empty() {
        return Err("no regular files found in the specified path(s)".to_string());
    }

    let base_dir = single_dir_base.unwrap_or_else(|| {
        expanded_files[0]
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    });

    Ok((base_dir, expanded_files))
}

async fn run_send(
    target: &str,
    files: &[PathBuf],
    fingerprint: Option<&str>,
    streams: Option<u8>,
    force_tar: bool,
) -> Result<(), String> {
    let addr: SocketAddr = target
        .parse()
        .map_err(|e| format!("invalid target '{target}': {e}"))?;

    let tls_connector = match fingerprint {
        Some(fp) => {
            let cfg = build_client_config(fp).map_err(|e| e.to_string())?;
            Some(Arc::new(TlsConnector::from(cfg)))
        }
        None => None,
    };

    let (base_dir, resolved_files) = expand_input_paths(files)?;
    let mut sizes = Vec::with_capacity(resolved_files.len());
    for f in &resolved_files {
        let meta = tokio::fs::metadata(f)
            .await
            .map_err(|e| format!("failed to stat {}: {e}", f.display()))?;
        sizes.push(meta.len());
    }

    let use_tar = force_tar || resolved_files.len() > 1 || should_use_tar_stream(&sizes);
    let start = Instant::now();

    let send_res = if use_tar {
        send_tar_stream_with_tls(
            addr,
            &base_dir,
            &resolved_files,
            "lanxfer-linux",
            "linux",
            tls_connector,
        )
        .await
    } else {
        let file = &resolved_files[0];
        let size = sizes[0];
        let chosen_streams = streams.unwrap_or(if size > PARALLEL_THRESHOLD_BYTES { 4 } else { 1 });
        if chosen_streams > 1 {
            send_file_parallel_with_tls(
                addr,
                file,
                "lanxfer-linux",
                "linux",
                chosen_streams,
                tls_connector,
            )
            .await
        } else {
            send_single_file_with_tls(addr, file, "lanxfer-linux", "linux", tls_connector).await
        }
    };

    let result = send_res.map_err(|e| {
        let msg = e.to_string();
        if fingerprint.is_none() && msg.contains("early eof") {
            format!("{msg} (hint: peer may require TLS 1.3; pass --fingerprint <hex> or use 'lanxfer-linux tui')")
        } else {
            msg
        }
    })?;

    let elapsed = start.elapsed().as_secs_f64().max(1e-6);
    let mbps = (result.bytes_transferred as f64 / (1024.0 * 1024.0)) / elapsed;
    println!(
        "Sent {} ({} bytes) in {:.2}s ({:.2} MB/s) | SHA-256: {} | verified: {}",
        result.file_path.display(),
        result.bytes_transferred,
        elapsed,
        mbps,
        hex_encode(&result.sha256),
        result.verified
    );
    Ok(())
}

async fn run_discover(timeout_secs: u64) -> Result<(), String> {
    let mdns = MdnsService::new().map_err(|e| e.to_string())?;
    let mut rx = mdns.browse().map_err(|e| e.to_string())?;
    let deadline = tokio::time::sleep(Duration::from_secs(timeout_secs));
    tokio::pin!(deadline);

    println!("Discovering _lanxfer._tcp.local. for {timeout_secs}s...");
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            event = rx.recv() => {
                match event {
                    Some(DiscoveryEvent::PeerFound(peer)) => {
                        println!(
                            "Found: {} ({}) at {}:{} [fp={}]",
                            peer.txt.device_name,
                            peer.txt.os,
                            peer.address,
                            peer.port,
                            peer.txt.fingerprint
                        );
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
    }
    Ok(())
}

async fn run_ipc(socket: &Path, action: IpcAction) -> Result<(), String> {
    let req = match action {
        IpcAction::Status => IpcRequest::Status,
        IpcAction::Shutdown => IpcRequest::Shutdown,
    };
    let resp = send_ipc_request(socket, &req)
        .await
        .map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parses_daemon_args() {
        let cmd = parse_cli_args(&s(&[
            "daemon",
            "--port",
            "5000",
            "--output-dir",
            "/tmp/out",
            "--device-name",
            "my-linux",
            "--ipc-socket",
            "/tmp/lanxfer.sock",
        ]))
        .expect("parse daemon");

        assert_eq!(
            cmd,
            CliCommand::Daemon {
                port: 5000,
                output_dir: PathBuf::from("/tmp/out"),
                device_name: "my-linux".to_string(),
                ipc_socket: Some(PathBuf::from("/tmp/lanxfer.sock")),
            }
        );
    }

    #[test]
    fn parses_send_args() {
        let cmd = parse_cli_args(&s(&[
            "send",
            "--target",
            "192.168.1.10:5000",
            "--file",
            "/tmp/big.bin",
            "--file",
            "/tmp/small.txt",
            "--fingerprint",
            "abcd",
            "--streams",
            "4",
            "--tar",
        ]))
        .expect("parse send");

        assert_eq!(
            cmd,
            CliCommand::Send {
                target: "192.168.1.10:5000".to_string(),
                files: vec![PathBuf::from("/tmp/big.bin"), PathBuf::from("/tmp/small.txt")],
                fingerprint: Some("abcd".to_string()),
                streams: Some(4),
                tar: true,
            }
        );
    }

    #[test]
    fn parses_ipc_args() {
        let cmd = parse_cli_args(&s(&["ipc", "--socket", "/tmp/x.sock", "status"]))
            .expect("parse ipc");
        assert_eq!(
            cmd,
            CliCommand::Ipc {
                socket: PathBuf::from("/tmp/x.sock"),
                action: IpcAction::Status,
            }
        );
    }
}
