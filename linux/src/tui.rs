use std::collections::HashMap;
use std::io::{self, Stdout};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Terminal;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;

use crate::discovery::{
    check_kernel_rmem_max, DiscoveryEvent, MdnsService, PeerInfo, ServiceAdvertisementConfig,
};
use crate::server::TlsTransferServer;
use crate::tar_stream::should_use_tar_stream;
use crate::tls::{build_client_config, build_server_config, derive_pairing_pin, generate_self_signed_identity};
use crate::transfer::{
    hex_encode, send_file_parallel_with_tls, send_single_file_with_tls, send_tar_stream_with_tls,
};

const PARALLEL_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

enum InputMode {
    Normal,
    EditingPath,
}

struct ServerHandle {
    port: u16,
    pin: String,
    adv_fullname: String,
    shutdown_tx: oneshot::Sender<()>,
}

enum UiEvent {
    Log(String),
}

struct AppState {
    device_name: String,
    output_dir: PathBuf,
    rmem_warning: Option<String>,
    peers: Vec<PeerInfo>,
    peer_map: HashMap<String, PeerInfo>,
    selected_idx: usize,
    input_mode: InputMode,
    path_input: String,
    logs: Vec<String>,
    server: Option<ServerHandle>,
}

impl AppState {
    fn new(device_name: String, output_dir: PathBuf, rmem_warning: Option<String>) -> Self {
        Self {
            device_name,
            output_dir,
            rmem_warning,
            peers: Vec::new(),
            peer_map: HashMap::new(),
            selected_idx: 0,
            input_mode: InputMode::Normal,
            path_input: String::new(),
            logs: vec!["LANXfer TUI ready. Discovering peers on LAN...".to_string()],
            server: None,
        }
    }

    fn push_log(&mut self, msg: String) {
        self.logs.push(msg);
        if self.logs.len() > 200 {
            let drain_count = self.logs.len() - 200;
            self.logs.drain(0..drain_count);
        }
    }

    fn selected_peer(&self) -> Option<&PeerInfo> {
        self.peers.get(self.selected_idx)
    }

    fn rebuild_peer_list(&mut self) {
        let prev_name = self.selected_peer().map(|p| p.fullname.clone());
        let mut list: Vec<PeerInfo> = self.peer_map.values().cloned().collect();
        list.sort_by(|a, b| a.txt.device_name.cmp(&b.txt.device_name));
        self.peers = list;
        if let Some(name) = prev_name {
            if let Some(pos) = self.peers.iter().position(|p| p.fullname == name) {
                self.selected_idx = pos;
                return;
            }
        }
        if self.selected_idx >= self.peers.len() {
            self.selected_idx = self.peers.len().saturating_sub(1);
        }
    }
}

pub async fn run_tui(output_dir: PathBuf, device_name: String) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("failed to enable raw mode: {e}"))?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)
        .map_err(|e| format!("failed to enter alternate screen: {e}"))?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("failed to create terminal: {e}"))?;

    let rmem_diag = check_kernel_rmem_max();
    let mut app = AppState::new(device_name.clone(), output_dir.clone(), rmem_diag.warning);

    let mdns = Arc::new(MdnsService::new().map_err(|e| e.to_string())?);
    let mut discovery_rx = mdns.browse().map_err(|e| e.to_string())?;
    let (ui_tx, mut ui_rx) = mpsc::unbounded_channel::<UiEvent>();

    loop {
        while let Ok(ev) = discovery_rx.try_recv() {
            match ev {
                DiscoveryEvent::PeerFound(peer) => {
                    app.peer_map.insert(peer.fullname.clone(), peer);
                    app.rebuild_peer_list();
                }
                DiscoveryEvent::PeerLost(name) => {
                    app.peer_map.remove(&name);
                    app.rebuild_peer_list();
                }
            }
        }

        while let Ok(UiEvent::Log(msg)) = ui_rx.try_recv() {
            app.push_log(msg);
        }

        draw_ui(&mut terminal, &app).map_err(|e| format!("draw error: {e}"))?;

        if event::poll(Duration::from_millis(100)).map_err(|e| e.to_string())? {
            if let Event::Key(key) = event::read().map_err(|e| e.to_string())? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match app.input_mode {
                    InputMode::Normal => match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Down | KeyCode::Char('j') => {
                            if !app.peers.is_empty() {
                                app.selected_idx = (app.selected_idx + 1) % app.peers.len();
                            }
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if !app.peers.is_empty() {
                                app.selected_idx = if app.selected_idx == 0 {
                                    app.peers.len() - 1
                                } else {
                                    app.selected_idx - 1
                                };
                            }
                        }
                        KeyCode::Char('r') => {
                            toggle_server(&mut app, &mdns, &ui_tx);
                        }
                        KeyCode::Char('s') => {
                            if let Some(peer) = app.selected_peer().cloned() {
                                spawn_picker_send(
                                    peer,
                                    false,
                                    app.device_name.clone(),
                                    ui_tx.clone(),
                                );
                            } else {
                                app.push_log("Select a peer first before sending.".to_string());
                            }
                        }
                        KeyCode::Char('d') => {
                            if let Some(peer) = app.selected_peer().cloned() {
                                spawn_picker_send(
                                    peer,
                                    true,
                                    app.device_name.clone(),
                                    ui_tx.clone(),
                                );
                            } else {
                                app.push_log("Select a peer first before sending.".to_string());
                            }
                        }
                        KeyCode::Char('p') => {
                            if app.selected_peer().is_none() {
                                app.push_log("Select a peer first before sending.".to_string());
                            } else {
                                app.input_mode = InputMode::EditingPath;
                            }
                        }
                        _ => {}
                    },
                    InputMode::EditingPath => match key.code {
                        KeyCode::Esc => {
                            app.input_mode = InputMode::Normal;
                        }
                        KeyCode::Backspace => {
                            app.path_input.pop();
                        }
                        KeyCode::Char(c) => {
                            app.path_input.push(c);
                        }
                        KeyCode::Enter => {
                            let raw_path = app.path_input.trim().to_string();
                            app.input_mode = InputMode::Normal;
                            if !raw_path.is_empty() {
                                if let Some(peer) = app.selected_peer().cloned() {
                                    spawn_send_task(peer, raw_path, app.device_name.clone(), ui_tx.clone());
                                }
                            }
                        }
                        _ => {}
                    },
                }
            }
        }
    }

    if let Some(srv) = app.server.take() {
        let _ = srv.shutdown_tx.send(());
        let _ = mdns.unadvertise(&srv.adv_fullname);
    }

    Ok(())
}

fn toggle_server(
    app: &mut AppState,
    mdns: &Arc<MdnsService>,
    ui_tx: &mpsc::UnboundedSender<UiEvent>,
) {
    if let Some(srv) = app.server.take() {
        let _ = srv.shutdown_tx.send(());
        let _ = mdns.unadvertise(&srv.adv_fullname);
        app.push_log(format!("Receive server on port {} stopped.", srv.port));
        return;
    }

    let identity = match generate_self_signed_identity(&app.device_name) {
        Ok(id) => id,
        Err(e) => {
            app.push_log(format!("TLS identity error: {e}"));
            return;
        }
    };
    let pin = match derive_pairing_pin(&identity.fingerprint_hex) {
        Ok(p) => p,
        Err(e) => {
            app.push_log(format!("PIN derivation error: {e}"));
            return;
        }
    };
    let server_config = match build_server_config(&identity) {
        Ok(cfg) => cfg,
        Err(e) => {
            app.push_log(format!("TLS server config error: {e}"));
            return;
        }
    };

    let bind_addr: SocketAddr = match "0.0.0.0:0".parse() {
        Ok(a) => a,
        Err(e) => {
            app.push_log(format!("Bind address error: {e}"));
            return;
        }
    };
    let server = match TlsTransferServer::bind(bind_addr, server_config, app.output_dir.clone()) {
        Ok(s) => s,
        Err(e) => {
            app.push_log(format!("Failed to bind server: {e}"));
            return;
        }
    };
    let actual_port = match server.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            app.push_log(format!("Failed to read local port: {e}"));
            return;
        }
    };

    let adv_fullname = match mdns.advertise(&ServiceAdvertisementConfig {
        instance_name: app.device_name.clone(),
        device_name: app.device_name.clone(),
        os: "linux".to_string(),
        port: actual_port,
        fingerprint: identity.fingerprint_hex,
    }) {
        Ok(name) => name,
        Err(e) => {
            app.push_log(format!("mDNS advertise error: {e}"));
            return;
        }
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let tx_log = ui_tx.clone();
    tokio::spawn(async move {
        if let Err(e) = server.run(shutdown_rx).await {
            let _ = tx_log.send(UiEvent::Log(format!("Server error: {e}")));
        }
    });

    app.push_log(format!(
        "Receive server listening on :{actual_port} | Pairing PIN: {pin}"
    ));
    app.server = Some(ServerHandle {
        port: actual_port,
        pin,
        adv_fullname,
        shutdown_tx,
    });
}

fn pick_path_dialog(directory: bool) -> Result<Option<String>, String> {
    let zenity_args: Vec<&str> = if directory {
        vec!["--file-selection", "--directory", "--title=Select Folder to Send"]
    } else {
        vec!["--file-selection", "--title=Select File to Send"]
    };
    if let Ok(output) = std::process::Command::new("zenity").args(&zenity_args).output() {
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        return Ok(None);
    }

    let kdialog_args: Vec<&str> = if directory {
        vec!["--getexistingdirectory", "."]
    } else {
        vec!["--getopenfilename", "."]
    };
    if let Ok(output) = std::process::Command::new("kdialog").args(&kdialog_args).output() {
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        return Ok(None);
    }

    Err("No GUI file picker found (install zenity or kdialog, or press 'p' to type path)".to_string())
}

fn spawn_picker_send(
    peer: PeerInfo,
    directory: bool,
    device_name: String,
    ui_tx: mpsc::UnboundedSender<UiEvent>,
) {
    tokio::spawn(async move {
        let picked = tokio::task::spawn_blocking(move || pick_path_dialog(directory)).await;
        match picked {
            Ok(Ok(Some(path))) => {
                spawn_send_task(peer, path, device_name, ui_tx);
            }
            Ok(Ok(None)) => {
                let _ = ui_tx.send(UiEvent::Log("File/folder selection cancelled.".to_string()));
            }
            Ok(Err(e)) => {
                let _ = ui_tx.send(UiEvent::Log(format!("Picker error: {e}")));
            }
            Err(e) => {
                let _ = ui_tx.send(UiEvent::Log(format!("Picker task failed: {e}")));
            }
        }
    });
}

fn spawn_send_task(
    peer: PeerInfo,
    raw_path: String,
    device_name: String,
    ui_tx: mpsc::UnboundedSender<UiEvent>,
) {
    tokio::spawn(async move {
        let addr = SocketAddr::new(peer.address, peer.port);
        let _ = ui_tx.send(UiEvent::Log(format!(
            "Preparing to send '{raw_path}' to {} ({addr})...",
            peer.txt.device_name
        )));

        let expanded = expand_tilde(Path::new(&raw_path));
        let (base_dir, files) = match expand_single_path(&expanded) {
            Ok(res) => res,
            Err(e) => {
                let _ = ui_tx.send(UiEvent::Log(format!("Send error: {e}")));
                return;
            }
        };

        let tls_connector = if peer.txt.fingerprint.is_empty() {
            None
        } else {
            match build_client_config(&peer.txt.fingerprint) {
                Ok(cfg) => Some(Arc::new(TlsConnector::from(cfg))),
                Err(e) => {
                    let _ = ui_tx.send(UiEvent::Log(format!("TLS config error: {e}")));
                    return;
                }
            }
        };

        let mut sizes = Vec::with_capacity(files.len());
        for f in &files {
            match tokio::fs::metadata(f).await {
                Ok(m) => sizes.push(m.len()),
                Err(e) => {
                    let _ = ui_tx.send(UiEvent::Log(format!("Stat error on {}: {e}", f.display())));
                    return;
                }
            }
        }

        let use_tar = files.len() > 1 || should_use_tar_stream(&sizes);
        let start = Instant::now();
        let res = if use_tar {
            send_tar_stream_with_tls(addr, &base_dir, &files, &device_name, "linux", tls_connector).await
        } else if sizes[0] > PARALLEL_THRESHOLD_BYTES {
            send_file_parallel_with_tls(addr, &files[0], &device_name, "linux", 4, tls_connector).await
        } else {
            send_single_file_with_tls(addr, &files[0], &device_name, "linux", tls_connector).await
        };

        match res {
            Ok(r) => {
                let elapsed = start.elapsed().as_secs_f64().max(1e-6);
                let mbps = (r.bytes_transferred as f64 / (1024.0 * 1024.0)) / elapsed;
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "Sent {} ({} bytes) in {:.2}s ({:.2} MB/s) | SHA-256: {} | verified: {}",
                    r.file_path.display(),
                    r.bytes_transferred,
                    elapsed,
                    mbps,
                    hex_encode(&r.sha256),
                    r.verified
                )));
            }
            Err(e) => {
                let _ = ui_tx.send(UiEvent::Log(format!("Transfer failed: {e}")));
            }
        }
    });
}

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

fn expand_single_path(path: &Path) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if meta.is_dir() {
        let mut files = Vec::new();
        collect_files_recursive(path, &mut files)?;
        if files.is_empty() {
            return Err(format!("no regular files in {}", path.display()));
        }
        Ok((path.to_path_buf(), files))
    } else if meta.is_file() {
        let base = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Ok((base, vec![path.to_path_buf()]))
    } else {
        Err(format!("{} is not a regular file or directory", path.display()))
    }
}

fn draw_ui(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &AppState) -> io::Result<()> {
    terminal.draw(|f| {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(3),
                Constraint::Length(2),
            ])
            .split(f.area());

        let server_status = match &app.server {
            Some(s) => format!("ON (:{}, PIN: {})", s.port, s.pin),
            None => "OFF".to_string(),
        };
        let warn_text = app
            .rmem_warning
            .as_deref()
            .map(|w| format!(" | WARN: {w}"))
            .unwrap_or_default();
        let header = Paragraph::new(format!(
            " Device: {} | Receive: {} | Output: {}{}",
            app.device_name,
            server_status,
            app.output_dir.display(),
            warn_text
        ))
        .block(Block::default().borders(Borders::ALL).title("LANXfer Linux TUI"));
        f.render_widget(header, chunks[0]);

        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(chunks[1]);

        let peer_items: Vec<ListItem> = app
            .peers
            .iter()
            .map(|p| {
                let pin = derive_pairing_pin(&p.txt.fingerprint).unwrap_or_else(|_| "------".to_string());
                ListItem::new(Line::from(vec![
                    Span::styled(&p.txt.device_name, Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(format!(" ({}:{}) [PIN: {pin}]", p.address, p.port)),
                ]))
            })
            .collect();
        let mut list_state = ListState::default();
        if !app.peers.is_empty() {
            list_state.select(Some(app.selected_idx));
        }
        let peers_list = List::new(peer_items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!("Nearby Peers ({})", app.peers.len())),
            )
            .highlight_style(
                Style::default()
                    .bg(Color::Blue)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            );
        f.render_stateful_widget(peers_list, body[0], &mut list_state);

        let log_lines: Vec<Line> = app.logs.iter().rev().take(30).rev().map(|l| Line::from(l.as_str())).collect();
        let logs_widget = Paragraph::new(log_lines)
            .block(Block::default().borders(Borders::ALL).title("Activity & Transfers"))
            .wrap(Wrap { trim: false });
        f.render_widget(logs_widget, body[1]);

        let input_title = match app.input_mode {
            InputMode::Normal => "File / Directory Path (press 's' file picker, 'd' folder picker, 'p' type path)",
            InputMode::EditingPath => "Editing Path (Enter to send, Esc to cancel)",
        };
        let input_style = match app.input_mode {
            InputMode::Normal => Style::default(),
            InputMode::EditingPath => Style::default().fg(Color::Yellow),
        };
        let input_box = Paragraph::new(app.path_input.as_str())
            .style(input_style)
            .block(Block::default().borders(Borders::ALL).title(input_title));
        f.render_widget(input_box, chunks[2]);

        let help = Paragraph::new(
            " ↑/↓ or j/k: Select Peer | s: Send File | d: Send Folder | p: Type Path | r: Toggle Receive | q: Quit",
        )
        .style(Style::default().fg(Color::DarkGray));
        f.render_widget(help, chunks[3]);
    })?;
    Ok(())
}
