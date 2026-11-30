# rustdesk-term

A small command-line tool that runs **one command in a remote RustDesk terminal** and
exits with that command's exit code. It can also **copy files and directories** to and from
the remote side. You don't need the RustDesk UI, so scripts, CI jobs and AI agents can use
a RustDesk peer the way they would use `ssh host cmd` / `scp`.

Built during the hackathon (2026-11-26).

```console
$ rustdesk-term 123456789 --password "$PW" -- uname -a
Linux build-box 6.8.0-49-generic #49-Ubuntu SMP ... x86_64 GNU/Linux
$ echo $?
0

$ rustdesk-term 123456789 -- ls /nope
ls: cannot access '/nope': No such file or directory
$ echo $?
2
```

## Hackathon summary

**Goal:** make a RustDesk remote terminal usable without the UI. The output should be
machine-readable, the exit code should be reliable, and the tool should be easy to build.

**What was built** (on `master`, in `tools/rustdesk-term/`):

| Commit      | Change |
|-------------|--------|
| `f656ee943` | The first standalone CLI. It connects (direct IP, rendezvous TCP hole punch, relay fallback), verifies the peer's signed key, exchanges the session key, logs in as a `TERMINAL` connection with a fresh non-persistent shell, runs the command and exits with its code. |
| `0ad4271d8` | `--admin-user` for a SYSTEM shell on Windows peers, the same mechanism as the terminal window's "Run as administrator". |
| `60da2e2fe` | Fix for two PowerShell problems: table output was lost because PowerShell formats it lazily, and cmdlets with non-terminating errors exited 0. |
| `743fec229` | `--upload` / `--download` to copy a file or directory over a `FILE_TRANSFER` connection. |

The tool is about 2,000 lines of Rust in three files, plus unit tests.

**Key design decisions**

- **Standalone Cargo workspace.** It depends only on `libs/hbb_common` and `libs/base`, not
  on the root crate. A plain `cargo build` therefore works without the codec, screen-capture
  or UI toolchains (vcpkg, Flutter, Sciter). It needs no changes to RustDesk itself and works
  against unmodified peers.
- **It reuses the client's own logic.** `connect.rs` is a trimmed copy of the connection and
  key-exchange code in `src/client.rs` / `src/common.rs`. `copy.rs` drives the same
  `base::fs::TransferJob` the file manager window uses.
- **Marker framing for exit codes.** The terminal protocol only carries a PTY byte stream, so
  there is no exit status channel. See [How it works](#how-it-works).

## Building

```sh
cd tools/rustdesk-term
cargo build --release          # → target/release/rustdesk-term(.exe)
cargo test
```

The minimum Rust version is 1.75. The release profile uses LTO and strips symbols.

## Usage

```text
rustdesk-term <id> [--password <pw>] [--admin-user <user> [--admin-password <pw>]] [--timeout <secs>] [--] [command...]
rustdesk-term <id> [--password <pw>] [--timeout <secs>] [--overwrite] (--upload <local> <remote> | --download <remote> <local>)
```

| Option | Meaning |
|--------|---------|
| `<id>` | Peer ID, IP address, or `host:port` for direct IP access. |
| `--password <pw>` | The peer's password. You can also set `RUSTDESK_PASSWORD`. If you give neither, the tool uses the password saved for that peer in the local RustDesk config. If none is saved, it waits for someone on the remote side to accept the session. |
| `--admin-user <user>` | Windows peers only. The peer checks that the account is a local or domain administrator, then runs the shell as SYSTEM. Use `.\Administrator` or `DOMAIN\user`, not a Microsoft online account. RustDesk must be installed on the peer, not running as the portable app. |
| `--admin-password <pw>` | The administrator password. You can also set `RUSTDESK_ADMIN_PASSWORD`. The tool refuses to send it over an unencrypted connection. |
| `--timeout <secs>` | The overall time limit. The default is 120 s for a command and no limit for a copy. `0` waits forever. A stalled connection still ends after 30 s with nothing received. |
| `--upload <local> <remote>` | Copies a local file or directory to the peer. |
| `--download <remote> <local>` | Copies a remote file or directory from the peer. |
| `--overwrite` | Replaces an existing destination file that differs from the source. Without it, a differing file is an error. Identical files are always skipped. |
| `command...` | The command to run, given as the remaining arguments. They are joined with spaces and run by the remote shell. If you give no command, it is read from stdin. |

The tool uses the local RustDesk configuration: the ID or relay server, the server key,
`access_token` and saved peer passwords. Point RustDesk at your own server once, and this
tool uses that server too.

### Copy rules

- If the destination is an existing directory, or ends with a path separator, the source is
  copied into it.
- Relative remote paths and `~` start at the remote home directory.
- The copy follows the peer's file-transfer permission and checks file names sent by the
  peer, the same as the file manager.

### Output and exit codes

- **stdout** gets the command's output with escape sequences and control characters removed,
  keeping `\n` and `\t`.
- **stderr** gets status and error messages. For debug logs, set `RUST_LOG=debug`; logging is
  off by default.

| Exit code | Meaning |
|-----------|---------|
| *n* | The remote command's own exit code (0 for a finished copy). |
| 124 | Timed out. Partial output is printed. |
| 255 | The connection, login or terminal failed. |
| 2 | Usage error. |

### Examples

```sh
# Script from stdin
rustdesk-term 123456789 < diagnose.sh

# SYSTEM shell on a Windows peer
RUSTDESK_ADMIN_PASSWORD=... rustdesk-term 123456789 --admin-user '.\Administrator' -- Get-Service rustdesk

# Copy a log directory out, and push a config in
rustdesk-term 123456789 --download /var/log/myapp ./logs/
rustdesk-term 123456789 --overwrite --upload ./app.toml ~/.config/myapp/app.toml
```

## How it works

1. **Connect.** `connect.rs` uses direct TCP for IP or `host:port` IDs. For other IDs it sends
   a punch request through the rendezvous server, tries a direct TCP hole punch, and falls back
   to the relay. It verifies the peer's key signed by the server. It refuses an insecure
   connection unless the ID is a direct IP.
2. **Log in** as a `TERMINAL` connection (`FILE_TRANSFER` for copies). The password hash is
   computed the same way as in `src/client.rs`. The tool sends no `terminal_persistent`
   option and an empty service ID, so each run gets a **fresh shell**. It never attaches to,
   or replaces, a persistent shell someone has open in the terminal window.
3. **Run.** It opens a 200×50 PTY and types the command as base64, wrapped between two
   markers that carry a random nonce:
   - On POSIX shells: `printf` begin marker, `eval` the decoded command in a subshell,
     `printf` the end marker with `$?`, then `exit`.
   - On Windows (PowerShell): the command runs as a script block, and its output goes through
     `Out-String` before the end marker is printed. The exit code is `$LASTEXITCODE` if set,
     otherwise 1 if a new entry was added to `$Error`.

   Each marker is printed from separate pieces, so the shell's echo of the typed line never
   contains the full marker. A leading space keeps the line out of shell history where the
   shell supports that.
4. **Scan.** It removes escape sequences from the PTY stream, turning ConPTY's cursor-forward
   sequences back into spaces. It finds the text between the markers, prints it, and exits
   with the code taken from the end marker.
5. **Close.** It sends a terminal close and a session close, so the remote shell ends right
   away instead of waiting for idle cleanup.

## Known limits

- **No interactive programs.** Anything that waits for input (prompts, `sudo` asking for a
  password, pagers, editors) hangs until the timeout.
- **stdout and stderr are merged.** A PTY has a single stream, so the remote command's stderr
  comes out on the local stdout.
- **Shell assumptions.** Windows peers are assumed to run PowerShell. Other peers must have a
  POSIX shell with `base64`.
- **No 2FA.** Peers that require two-factor authentication are rejected with a clear error.
- **Fewer connection paths** than the full client: no WebRTC, UDP/KCP, IPv6 punch, WebSocket
  or switch-sides. Some NAT setups end up on the relay where the full client could connect
  directly.
- **Peer version.** Remote terminal needs peer version 1.4.1 or newer. Before 1.5.0, a failed
  remote directory listing gets no answer, which affects detecting whether a remote
  destination is a directory.
- **Multi-session Windows peers:** copies stay in the current user session.
