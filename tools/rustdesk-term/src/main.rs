//! `rustdesk-term <id> [--password <pw>] [--admin-user <user> [--admin-password <pw>]] [--timeout <secs>] [--] [command...]`
//! `rustdesk-term <id> [--password <pw>] [--timeout <secs>] [--overwrite] (--upload <local> <remote> | --download <remote> <local>)`
//!
//! `--upload` and `--download` copy a file or directory over a file transfer connection
//! instead; see `copy.rs`.
//!
//! With `--admin-user`, a Windows peer checks that the account is an administrator and runs the
//! shell as SYSTEM, the same login the terminal window's "Run as administrator" uses.
//!
//! Runs one command in a fresh remote RustDesk terminal and exits with its exit code, so
//! scripts and AI agents can use the remote terminal without the UI. The command's output goes
//! to stdout with terminal escape sequences removed; status and errors go to stderr.
//!
//! The protocol only carries a PTY byte stream, so the command is typed into the remote
//! shell between two markers, and the end marker carries the exit status. Each marker is
//! printed from pieces, so the shell's echo of the typed line never contains it.

mod connect;
mod copy;

use std::{
    io::{Read, Write},
    time::Duration,
};

use base::message_proto::{terminal_response::Union as TerminalUnion, *};
use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine},
    config::{LocalConfig, PeerConfig},
    log,
    protobuf::Message as _,
    rand,
    rendezvous_proto::ConnType,
    sha2::{Digest, Sha256},
    timeout, tokio, uuid, whoami, Stream,
};

const TERMINAL_ID: i32 = 1;
const ROWS: u32 = 50;
const COLS: u32 = 200;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const EXIT_TIMEOUT: i32 = 124;
const EXIT_FAILURE: i32 = 255;
const EXIT_USAGE: i32 = 2;
/// The controlled side closes a connection it has heard nothing from for 30s; mirror that.
const IDLE_TIMEOUT_MS: u64 = 30_000;
const CLOSE_TIMEOUT_MS: u64 = 3_000;
const PLATFORM_WINDOWS: &str = "Windows";
const LOGIN_MSG_PASSWORD_EMPTY: &str = "Empty Password";
const LOGIN_MSG_PASSWORD_WRONG: &str = "Wrong Password";
const LOGIN_MSG_2FA_WRONG: &str = "Wrong 2FA Code";
const REQUIRE_2FA: &str = "2FA Required";
const LOGIN_MSG_NO_PASSWORD_ACCESS: &str = "No Password Access";
// Sent by the controlled side when the admin logon fails or the account is not an administrator.
const LOGIN_MSG_ADMIN_FAILED: &str = "Incorrect username or password.";
const LOGIN_MSG_INSTALLED_ONLY: &str = "Supported only in the installed version.";
const USAGE: &str = "Usage: rustdesk-term <id> [--password <password>] [--admin-user <user> [--admin-password <password>]] [--timeout <seconds>] [--] [command...]\n\
    \x20      rustdesk-term <id> [--password <password>] [--timeout <seconds>] [--overwrite] (--upload <local> <remote> | --download <remote> <local>)\n\
    The command is read from stdin when none is given. RUSTDESK_PASSWORD may be used instead of --password.\n\
    --admin-user runs the shell as SYSTEM on a Windows peer, after it checks that the account is a local or\n\
    domain administrator. RUSTDESK_ADMIN_PASSWORD may be used instead of --admin-password.\n\
    --upload / --download copy a file or directory. A destination that is an existing directory, or ends with a\n\
    separator, receives the source inside it. Relative remote paths start at the remote home directory. An existing\n\
    destination file that differs is an error unless --overwrite is given; identical files are skipped.\n\
    --timeout 0 waits forever (default 120 for a command, none for a copy). Exit code: the remote command's\n\
    (0 for a finished copy), 124 on timeout, 255 on failure, 2 on usage error.";

struct Options {
    id: String,
    password: String,
    admin_user: String,
    admin_password: String,
    timeout: Option<Duration>,
    command: String,
    copy: Option<copy::Copy>,
    overwrite: bool,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut id = None;
    let mut password = std::env::var("RUSTDESK_PASSWORD").unwrap_or_default();
    let mut admin_user = String::new();
    let mut admin_password = std::env::var("RUSTDESK_ADMIN_PASSWORD").unwrap_or_default();
    let mut timeout = None;
    let mut command = Vec::new();
    let mut copy = None;
    let mut overwrite = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--" => {
                command.extend(it.by_ref().cloned());
            }
            "--password" => {
                password = it.next().ok_or("--password needs a value")?.clone();
            }
            "--admin-user" => {
                admin_user = it.next().ok_or("--admin-user needs a value")?.trim().to_owned();
                if admin_user.is_empty() {
                    return Err("--admin-user needs a value".to_owned());
                }
            }
            "--admin-password" => {
                admin_password = it.next().ok_or("--admin-password needs a value")?.clone();
            }
            "--timeout" => {
                let secs: u64 = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or("--timeout needs a number of seconds")?;
                timeout = Some((secs > 0).then(|| Duration::from_secs(secs)));
            }
            "--upload" | "--download" => {
                if copy.is_some() {
                    return Err("give only one --upload or --download".to_owned());
                }
                let mut path = || {
                    it.next()
                        .filter(|p| !p.is_empty())
                        .cloned()
                        .ok_or(format!("{arg} needs a source and a destination path"))
                };
                let (from, to) = (path()?, path()?);
                let direction = if arg == "--upload" {
                    copy::Direction::Upload
                } else {
                    copy::Direction::Download
                };
                copy = Some(copy::Copy {
                    direction,
                    from,
                    to,
                });
            }
            "--overwrite" => overwrite = true,
            _ if id.is_none() => {
                if arg.starts_with('-') {
                    return Err(format!("unknown option {arg}"));
                }
                id = Some(arg.clone())
            }
            _ => {
                command.push(arg.clone());
                command.extend(it.by_ref().cloned());
            }
        }
    }
    let id = id.ok_or("missing peer id")?;
    if copy.is_some() {
        if !command.is_empty() {
            return Err("--upload and --download take no command".to_owned());
        }
        if !admin_user.is_empty() {
            return Err("--admin-user only applies to running a command".to_owned());
        }
    }
    if admin_user.is_empty() {
        admin_password.clear();
    }
    // A copy may legitimately run long; a stalled one still ends at the idle timeout.
    let timeout = timeout.unwrap_or_else(|| {
        copy.is_none()
            .then(|| Duration::from_secs(DEFAULT_TIMEOUT_SECS))
    });
    Ok(Options {
        id,
        password,
        admin_user,
        admin_password,
        timeout,
        command: command.join(" "),
        copy,
        overwrite,
    })
}

struct Markers {
    nonce: String,
    begin: Vec<u8>,
    end_prefix: Vec<u8>,
}

impl Markers {
    fn new(nonce: &str) -> Self {
        Self {
            nonce: nonce.to_owned(),
            begin: format!("__RD_B_{nonce}__").into_bytes(),
            end_prefix: format!("__RD_E_{nonce}_").into_bytes(),
        }
    }

    fn wrap(&self, command: &str, windows_peer: bool) -> String {
        let nonce = &self.nonce;
        let b64 = STANDARD.encode(command.as_bytes());
        // The leading space keeps the line out of the shell history where supported.
        if windows_peer {
            // Pipeline output is formatted lazily (tables wait ~300ms for column widths) and would
            // land after the Write-Host end marker, so it is rendered with Out-String first.
            // `$?` stays true after `&` when a cmdlet inside reports a non-terminating error, so
            // failure is a native exit code, else any error added to `$Error`.
            format!(
                " Write-Host ('__RD_B_'+'{nonce}__'); $global:LASTEXITCODE=0; $__rde=$global:Error.Count; \
                try {{ $__rdo = & ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')))); \
                $__rdc = if ($global:LASTEXITCODE) {{ $global:LASTEXITCODE }} elseif ($global:Error.Count -gt $__rde) {{ 1 }} else {{ 0 }}; \
                if ($null -ne $__rdo) {{ $__rdo | Out-String -Stream | Write-Host }} }} \
                catch {{ Write-Host ($_ | Out-String); $__rdc = 1 }}; \
                Write-Host ('__RD_E_'+'{nonce}_'+$__rdc+'__'); exit\r"
            )
        } else {
            format!(
                " printf '%s%s\\n' '__RD_B_' '{nonce}__'; \
                (eval \"$(printf %s '{b64}' | (base64 -d 2>/dev/null || base64 -D))\"); \
                __rd_rc=$?; printf '%s%s_%s__\\n' '__RD_E_' '{nonce}' \"$__rd_rc\"; exit\r"
            )
        }
    }
}

#[derive(Default)]
enum AnsiState {
    #[default]
    Normal,
    Esc,
    EscIntermediate,
    Csi(Vec<u8>),
    Str,
    StrEsc,
}

/// Turns a PTY byte stream into plain text: drops escape sequences and control bytes,
/// keeps `\n` and `\t`, and expands cursor-forward (`CSI n C`), which ConPTY uses for runs of spaces.
#[derive(Default)]
struct AnsiStripper {
    state: AnsiState,
}

impl AnsiStripper {
    fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        for &b in data {
            self.state = match std::mem::take(&mut self.state) {
                AnsiState::Normal => match b {
                    0x1b => AnsiState::Esc,
                    b'\n' | b'\t' => {
                        out.push(b);
                        AnsiState::Normal
                    }
                    0..=0x1f | 0x7f => AnsiState::Normal,
                    _ => {
                        out.push(b);
                        AnsiState::Normal
                    }
                },
                AnsiState::Esc => match b {
                    b'[' => AnsiState::Csi(Vec::new()),
                    b']' | b'P' | b'X' | b'^' | b'_' => AnsiState::Str,
                    0x20..=0x2f => AnsiState::EscIntermediate,
                    _ => AnsiState::Normal,
                },
                AnsiState::EscIntermediate => match b {
                    0x20..=0x2f => AnsiState::EscIntermediate,
                    _ => AnsiState::Normal,
                },
                AnsiState::Csi(mut params) => match b {
                    0x20..=0x3f => {
                        params.push(b);
                        AnsiState::Csi(params)
                    }
                    b'C' => {
                        let n = std::str::from_utf8(&params)
                            .ok()
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(1)
                            .clamp(1, COLS as usize);
                        out.extend(std::iter::repeat(b' ').take(n));
                        AnsiState::Normal
                    }
                    _ => AnsiState::Normal,
                },
                AnsiState::Str => match b {
                    0x07 => AnsiState::Normal,
                    0x1b => AnsiState::StrEsc,
                    _ => AnsiState::Str,
                },
                AnsiState::StrEsc => match b {
                    b'\\' => AnsiState::Normal,
                    _ => AnsiState::Str,
                },
            };
        }
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Collects the text between the begin and end markers.
struct OutputScanner {
    markers: Markers,
    stripper: AnsiStripper,
    text: Vec<u8>,
    start: Option<usize>,
}

impl OutputScanner {
    fn new(markers: Markers) -> Self {
        Self {
            markers,
            stripper: Default::default(),
            text: Vec::new(),
            start: None,
        }
    }

    /// Returns the command output and exit code once the end marker has arrived.
    fn feed(&mut self, data: &[u8]) -> Option<(Vec<u8>, i32)> {
        let searched = self.text.len();
        self.stripper.feed(data, &mut self.text);
        if self.start.is_none() {
            let from = searched.saturating_sub(self.markers.begin.len());
            let pos = find(&self.text, &self.markers.begin, from)?;
            self.start = Some(pos + self.markers.begin.len());
        }
        let start = self.start?;
        let from = start.max(searched.saturating_sub(self.markers.end_prefix.len() + 16));
        let end = find(&self.text, &self.markers.end_prefix, from)?;
        let rest = &self.text[end + self.markers.end_prefix.len()..];
        let close = find(rest, b"__", 0)?;
        let code = std::str::from_utf8(&rest[..close]).ok()?.parse().ok()?;
        Some((self.output(start, end), code))
    }

    fn partial(&self) -> Vec<u8> {
        self.start
            .map(|start| self.output(start, self.text.len()))
            .unwrap_or_default()
    }

    fn output(&self, start: usize, end: usize) -> Vec<u8> {
        let out = &self.text[start..end.max(start)];
        out.strip_prefix(b"\n").unwrap_or(out).to_vec()
    }
}

fn write_stdout(data: &[u8]) {
    let mut stdout = std::io::stdout();
    if let Err(e) = stdout.write_all(data).and_then(|_| stdout.flush()) {
        log::error!("failed to write stdout: {}", e);
    }
}

fn fail(msg: &str) -> i32 {
    eprintln!("{}", msg);
    log::error!("{}", msg);
    EXIT_FAILURE
}

fn main() {
    hbb_common::env_logger::Builder::from_env(
        hbb_common::env_logger::Env::default().default_filter_or("off"),
    )
    .target(hbb_common::env_logger::Target::Stderr)
    .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}", USAGE);
        return 0;
    }
    let mut opts = match parse_args(args) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("{}\n{}", e, USAGE);
            return EXIT_USAGE;
        }
    };
    if opts.copy.is_none() && opts.command.trim().is_empty() {
        if let Err(e) = std::io::stdin().read_to_string(&mut opts.command) {
            eprintln!("Failed to read the command from stdin: {}", e);
            return EXIT_USAGE;
        }
    }
    if opts.copy.is_none() && opts.command.trim().is_empty() {
        eprintln!("No command given.\n{}", USAGE);
        return EXIT_USAGE;
    }
    if hbb_common::sodiumoxide::init().is_err() {
        return fail("Failed to initialize sodiumoxide.");
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return fail(&format!("Failed to start the async runtime: {}", e)),
    };
    runtime.block_on(exec(&opts))
}

async fn exec(opts: &Options) -> i32 {
    if let Some(copy) = &opts.copy {
        let mut peer = None;
        let fut = copy::run(opts, copy, &mut peer);
        let code = match opts.timeout {
            Some(t) => match tokio::time::timeout(t, fut).await {
                Ok(code) => code,
                Err(_) => {
                    eprintln!("Timed out.");
                    EXIT_TIMEOUT
                }
            },
            None => fut.await,
        };
        if let Some(peer) = peer.as_mut() {
            close(peer, false).await;
        }
        return code;
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let mut scanner = OutputScanner::new(Markers::new(&nonce));
    let mut peer = None;
    let mut opened = false;
    let fut = drive(opts, &mut scanner, &mut peer, &mut opened);
    let code = match opts.timeout {
        Some(t) => match tokio::time::timeout(t, fut).await {
            Ok(code) => code,
            Err(_) => {
                write_stdout(&scanner.partial());
                eprintln!("Timed out.");
                EXIT_TIMEOUT
            }
        },
        None => fut.await,
    };
    if let Some(peer) = peer.as_mut() {
        close(peer, opened).await;
    }
    code
}

/// Lets the close reach the peer, so the remote shell ends now rather than at idle cleanup.
async fn close(peer: &mut Stream, opened: bool) {
    if opened {
        let mut action = TerminalAction::new();
        action.set_close(CloseTerminal {
            terminal_id: TERMINAL_ID,
            ..Default::default()
        });
        send(peer, |m| m.set_terminal_action(action)).await;
    }
    let mut misc = Misc::new();
    misc.set_close_reason(String::new());
    send(peer, |m| m.set_misc(misc)).await;
}

async fn send(peer: &mut Stream, set: impl FnOnce(&mut Message)) {
    let mut msg = Message::new();
    set(&mut msg);
    match timeout(CLOSE_TIMEOUT_MS, peer.send(&msg)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log::debug!("failed to send close: {}", e),
        Err(_) => log::debug!("timed out sending close"),
    }
}

/// Why reading the connection stopped.
enum Ended {
    Error(String),
    /// The remote side sent a close reason, so there is no point sending it a close.
    ClosedByPeer(String),
}

impl Ended {
    fn fail(self, peer_slot: &mut Option<Stream>) -> i32 {
        match self {
            Ended::Error(e) => fail(&e),
            Ended::ClosedByPeer(reason) => {
                *peer_slot = None;
                fail(&format!("Connection closed by the remote side: {}", reason))
            }
        }
    }
}

/// The next message the caller has to handle. Answers the peer's delay probes itself.
async fn next_message(peer: &mut Stream) -> Result<message::Union, Ended> {
    loop {
        match timeout(IDLE_TIMEOUT_MS, peer.next()).await {
            Ok(res) => {
                if let Some(union) = incoming(res, peer).await? {
                    return Ok(union);
                }
            }
            Err(_) => {
                return Err(Ended::Error(
                    "Connection timed out: nothing received from the remote side.".to_owned(),
                ))
            }
        }
    }
}

/// Handles what `peer.next()` returned; `None` when the message needs nothing more.
async fn incoming(
    res: Option<Result<hbb_common::bytes::BytesMut, std::io::Error>>,
    peer: &mut Stream,
) -> Result<Option<message::Union>, Ended> {
    let bytes = match res {
        Some(Ok(bytes)) => bytes,
        Some(Err(e)) => return Err(Ended::Error(format!("Connection error: {}", e))),
        None => return Err(Ended::Error("Connection closed.".to_owned())),
    };
    let Ok(msg) = Message::parse_from_bytes(&bytes) else {
        log::debug!("ignored an unparsable message of {} bytes", bytes.len());
        return Ok(None);
    };
    match msg.union {
        Some(message::Union::TestDelay(t)) => {
            if !t.from_client {
                let mut msg_out = Message::new();
                msg_out.set_test_delay(t);
                if let Err(e) = peer.send(&msg_out).await {
                    log::debug!("failed to echo test delay: {}", e);
                }
            }
            Ok(None)
        }
        Some(message::Union::Misc(Misc {
            union: Some(misc::Union::CloseReason(reason)),
            ..
        })) => Err(Ended::ClosedByPeer(reason)),
        union => Ok(union),
    }
}

/// Connects and logs in as `conn_type`; the peer's info, or the exit code when that fails.
async fn connect_and_login(
    opts: &Options,
    conn_type: ConnType,
    peer_slot: &mut Option<Stream>,
) -> Result<PeerInfo, i32> {
    let key = connect::get_key();
    let token = LocalConfig::get_option("access_token");
    let conn = match connect::connect(&opts.id, &key, &token, conn_type).await {
        Ok(conn) => conn,
        Err(e) => return Err(fail(&format!("Failed to connect to {}: {}", opts.id, e))),
    };
    log::info!("connected to {} via {}", opts.id, conn.typ);
    let peer = peer_slot.insert(conn.stream);
    if !peer.is_secured() && !connect::is_direct_ip_access(&opts.id) {
        return Err(fail(
            "Insecure connection: the remote side's key could not be verified, refusing to continue.",
        ));
    }
    if !peer.is_secured() && !opts.admin_user.is_empty() {
        return Err(fail(
            "Refusing to send the administrator password over an unencrypted connection.",
        ));
    }
    let mut password_source = PasswordSource::None;
    loop {
        match next_message(peer).await {
            Err(e) => return Err(e.fail(peer_slot)),
            Ok(message::Union::Hash(hash)) => {
                let (login, source) = create_login_msg(opts, &hash);
                password_source = source;
                if let Err(e) = peer.send(&login).await {
                    return Err(fail(&format!("Failed to send the login request: {}", e)));
                }
            }
            Ok(message::Union::LoginResponse(lr)) => match lr.union {
                Some(login_response::Union::Error(err)) => {
                    if let Some(code) =
                        handle_login_error(&err, password_source, !opts.admin_user.is_empty())
                    {
                        return Err(code);
                    }
                }
                Some(login_response::Union::PeerInfo(pi)) => return Ok(pi),
                _ => {}
            },
            Ok(_) => {}
        }
    }
}

async fn drive(
    opts: &Options,
    scanner: &mut OutputScanner,
    peer_slot: &mut Option<Stream>,
    opened: &mut bool,
) -> i32 {
    let pi = match connect_and_login(opts, ConnType::TERMINAL, peer_slot).await {
        Ok(pi) => pi,
        Err(code) => return code,
    };
    let Some(peer) = peer_slot.as_mut() else {
        return fail("Connection closed.");
    };
    if !pi.features.terminal {
        return fail(
            if hbb_common::get_version_number(&pi.version)
                < hbb_common::get_version_number("1.4.1")
            {
                "Remote terminal is not supported by the remote side. Please upgrade to version 1.4.1 or higher."
            } else {
                "Remote terminal is not supported by the remote side."
            },
        );
    }
    let windows_peer = pi.platform == PLATFORM_WINDOWS;
    // Other platforms ignore the admin login and would run an ordinary shell.
    if !opts.admin_user.is_empty() && !windows_peer {
        return fail(&format!(
            "--admin-user is only supported for Windows peers; this peer runs {}.",
            pi.platform
        ));
    }
    let mut action = TerminalAction::new();
    action.set_open(OpenTerminal {
        terminal_id: TERMINAL_ID,
        rows: ROWS,
        cols: COLS,
        ..Default::default()
    });
    let mut msg_out = Message::new();
    msg_out.set_terminal_action(action);
    if let Err(e) = peer.send(&msg_out).await {
        return fail(&format!("Failed to open the terminal: {}", e));
    }
    loop {
        let response = match next_message(peer).await {
            Ok(message::Union::TerminalResponse(response)) => response,
            Ok(_) => continue,
            Err(e) => {
                write_stdout(&scanner.partial());
                return e.fail(peer_slot);
            }
        };
        match response.union {
            Some(TerminalUnion::Opened(o)) => {
                if !o.success {
                    return fail(&format!("Failed to open terminal: {}", o.message));
                }
                *opened = true;
                let mut action = TerminalAction::new();
                action.set_data(TerminalData {
                    terminal_id: TERMINAL_ID,
                    data: scanner.markers.wrap(&opts.command, windows_peer).into_bytes().into(),
                    ..Default::default()
                });
                let mut msg_out = Message::new();
                msg_out.set_terminal_action(action);
                if let Err(e) = peer.send(&msg_out).await {
                    return fail(&format!("Failed to send the command: {}", e));
                }
            }
            Some(TerminalUnion::Data(data)) => {
                let bytes = if data.compressed {
                    hbb_common::compress::decompress(&data.data)
                } else {
                    data.data.to_vec()
                };
                if let Some((output, code)) = scanner.feed(&bytes) {
                    write_stdout(&output);
                    return code;
                }
            }
            Some(TerminalUnion::Closed(closed)) => {
                *opened = false;
                write_stdout(&scanner.partial());
                return fail(&format!(
                    "Remote shell exited before the command finished (exit code {}).",
                    closed.exit_code
                ));
            }
            Some(TerminalUnion::Error(error)) => {
                return fail(&format!("Terminal error: {}", error.message));
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum PasswordSource {
    None,
    Given,
    Saved,
}

/// The login request for `hash`, after `handle_hash` and `create_login_msg` in `src/client.rs`:
/// the given password, else the one saved for this peer, else none (wait for the remote side
/// to accept). No `terminal_persistent` option and an empty service id, so the run gets a fresh
/// shell instead of attaching to a persistent one.
fn create_login_msg(opts: &Options, hash: &Hash) -> (Message, PasswordSource) {
    let (salted, source) = if !opts.password.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(&opts.password);
        hasher.update(&hash.salt);
        (hasher.finalize()[..].to_vec(), PasswordSource::Given)
    } else {
        let saved = PeerConfig::load(&opts.id).password;
        let source = if saved.is_empty() {
            PasswordSource::None
        } else {
            PasswordSource::Saved
        };
        (saved, source)
    };
    let password = if salted.is_empty() {
        eprintln!("No password given; waiting for the remote side to accept the session...");
        Vec::new()
    } else {
        let mut hasher = Sha256::new();
        hasher.update(&salted);
        hasher.update(&hash.challenge);
        hasher.finalize()[..].to_vec()
    };
    let mut lr = LoginRequest {
        username: opts.id.clone(),
        password: password.into(),
        my_id: hbb_common::config::Config::get_id(),
        my_name: whoami::username(),
        my_platform: whoami::platform().to_string(),
        session_id: rand::random(),
        version: connect::CLIENT_VERSION.to_owned(),
        os_login: Some(OSLogin {
            username: opts.admin_user.clone(),
            password: opts.admin_password.clone(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    if opts.copy.is_some() {
        lr.set_file_transfer(FileTransfer {
            show_hidden: true,
            ..Default::default()
        });
    } else {
        lr.set_terminal(Terminal::new());
    }
    let mut msg = Message::new();
    msg.set_login_request(lr);
    (msg, source)
}

/// Returns the exit code when the error ends the run.
fn handle_login_error(err: &str, source: PasswordSource, admin: bool) -> Option<i32> {
    match err {
        LOGIN_MSG_ADMIN_FAILED if admin => Some(fail(
            "Administrator login failed: wrong username or password, or the account is not an administrator. \
             Use a local or domain account (not a Microsoft online account), e.g. .\\Administrator or DOMAIN\\user.",
        )),
        LOGIN_MSG_INSTALLED_ONLY if admin => Some(fail(
            "--admin-user needs RustDesk to be installed on the remote side, not run as a portable app.",
        )),
        LOGIN_MSG_PASSWORD_WRONG => Some(fail(match source {
            PasswordSource::Saved => {
                "Wrong password: the password saved for this peer was not accepted. Pass --password or set RUSTDESK_PASSWORD."
            }
            _ => "Wrong password.",
        })),
        LOGIN_MSG_PASSWORD_EMPTY => Some(fail(
            "The remote side requires a password. Pass --password or set RUSTDESK_PASSWORD.",
        )),
        LOGIN_MSG_2FA_WRONG | REQUIRE_2FA => Some(fail(
            "Two-factor authentication is not supported by rustdesk-term.",
        )),
        LOGIN_MSG_NO_PASSWORD_ACCESS => {
            eprintln!("The remote side does not accept passwords; waiting for it to accept the session...");
            None
        }
        _ => Some(fail(&format!("Login error: {}", err))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_output_and_exit_code_ignoring_echo_and_escapes() {
        let markers = Markers::new("abc");
        let input = markers.wrap("ls /nope", false);
        let mut scanner = OutputScanner::new(markers);
        let stream = format!(
            "\x1b]0;title\x07user@host:~$ {}\r\n__RD_B_abc__\r\n\x1b[31mls: cannot access '/nope'\x1b[0m\r\n__RD_E_abc_2__\r\n",
            input.trim_end()
        );
        // Split inside the end marker, as a network chunk boundary may.
        let (a, b) = stream.as_bytes().split_at(stream.len() - 10);
        assert_eq!(scanner.feed(a), None);
        assert_eq!(
            scanner.feed(b),
            Some((b"ls: cannot access '/nope'\n".to_vec(), 2))
        );
    }

    #[test]
    fn wrapped_command_does_not_contain_markers() {
        let markers = Markers::new("abc");
        for windows in [false, true] {
            let line = markers.wrap("echo hi", windows);
            assert!(find(line.as_bytes(), &markers.begin, 0).is_none());
            assert!(find(line.as_bytes(), &markers.end_prefix, 0).is_none());
        }
    }

    #[test]
    fn parses_id_options_and_command() {
        let args: Vec<String> = ["123456789", "--timeout", "5", "--", "echo", "a b"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let opts = parse_args(&args).unwrap();
        assert_eq!(opts.id, "123456789");
        assert_eq!(opts.timeout, Some(Duration::from_secs(5)));
        assert_eq!(opts.command, "echo a b");
    }

    #[test]
    fn parses_copy_options() {
        let parse = |args: &[&str]| {
            parse_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        let opts = parse(&["123456789", "--download", "/etc/hosts", "out", "--overwrite"]).unwrap();
        assert_eq!(
            opts.copy,
            Some(copy::Copy {
                direction: copy::Direction::Download,
                from: "/etc/hosts".to_owned(),
                to: "out".to_owned(),
            })
        );
        assert!(opts.overwrite);
        assert_eq!(opts.timeout, None);
        assert!(parse(&["123456789", "--upload", "a"]).is_err());
        assert!(parse(&["123456789", "--upload", "a", "b", "ls"]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn powershell_wrapper_keeps_table_output_and_reports_cmdlet_failure() {
        let markers = Markers::new("abc");
        let line = markers.wrap(
            "Get-Process -Id $PID | Select-Object Id, ProcessName; Get-Item C:\\rd-term-missing",
            true,
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", line.trim()])
            .output()
            .unwrap();
        let mut scanner = OutputScanner::new(markers);
        let (output, code) = scanner.feed(&out.stdout).unwrap();
        assert!(String::from_utf8_lossy(&output).contains("ProcessName"));
        assert_eq!(code, 1);
    }

    #[test]
    fn admin_credentials_go_into_the_os_login() {
        let args: Vec<String> = ["123456789", "--admin-user", "DOMAIN\\ops", "--admin-password", "s3cret", "--", "whoami"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let opts = parse_args(&args).unwrap();
        let (msg, _) = create_login_msg(&opts, &Hash::new());
        let os_login = &msg.login_request().os_login;
        assert_eq!(os_login.username, "DOMAIN\\ops");
        assert_eq!(os_login.password, "s3cret");
        assert_eq!(opts.command, "whoami");
    }
}
