//! `--upload` / `--download`: copies a file or directory over a file transfer connection with
//! the jobs the file manager window uses (`base::fs::TransferJob`), following the upload and
//! download flows of `src/client/io_loop.rs`.

use std::path::{Path, PathBuf};

use base::{
    fs::{self, DataSource, DigestCheckResult, JobType, TransferJob},
    message_proto::*,
};
use hbb_common::{
    get_version_number, log,
    rendezvous_proto::ConnType,
    timeout,
    tokio::{
        self,
        time::{Duration, Instant},
    },
    Stream,
};

use super::{
    connect_and_login, fail, incoming, next_message, Ended, Options, IDLE_TIMEOUT_MS,
    PLATFORM_WINDOWS,
};

const JOB_ID: i32 = 1;
const LIST_TIMEOUT_MS: u64 = 30_000;
const PROBE_TIMEOUT_MS: u64 = 10_000;
/// The error a job ends with when its only file was skipped, because the destination already
/// holds an identical copy.
const SKIPPED: &str = "skipped";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Direction {
    Upload,
    Download,
}

#[derive(Debug, PartialEq)]
pub struct Copy {
    pub direction: Direction,
    pub from: String,
    pub to: String,
}

struct Remote {
    windows: bool,
    overwrite_detection: bool,
}

pub async fn run(opts: &Options, copy: &Copy, peer_slot: &mut Option<Stream>) -> i32 {
    let pi = match connect_and_login(opts, ConnType::FILE_TRANSFER, peer_slot).await {
        Ok(pi) => pi,
        Err(code) => return code,
    };
    let Some(peer) = peer_slot.as_mut() else {
        return fail("Connection closed.");
    };
    let remote = Remote {
        windows: pi.platform == PLATFORM_WINDOWS,
        overwrite_detection: fs::can_enable_overwrite_detection(get_version_number(&pi.version)),
    };
    if let Err(e) = keep_windows_session(peer, &pi).await {
        return e.fail(peer_slot);
    }
    let result = match copy.direction {
        Direction::Upload => upload(peer, copy, &remote, opts.overwrite).await,
        Direction::Download => download(peer, copy, &remote, opts.overwrite).await,
    };
    match result {
        Ok(()) => 0,
        Err(e) => e.fail(peer_slot),
    }
}

async fn upload(
    peer: &mut Stream,
    copy: &Copy,
    remote: &Remote,
    overwrite: bool,
) -> Result<(), Ended> {
    // The remote side lists its home directory right after login.
    let home = next_listing(peer, "its home directory").await?;
    let source = PathBuf::from(&copy.from);
    let name = local_name(&source)?;
    let mut to = resolve_remote(&copy.to, home.as_deref(), remote.windows)?;
    if ends_with_separator(&copy.to, remote.windows) || is_remote_dir(peer, &to, remote.windows).await? {
        to = join_remote(&to, &name, remote.windows);
    }
    let job = TransferJob::new_read(
        JOB_ID,
        JobType::Generic,
        to.clone(),
        DataSource::FilePath(source),
        0,
        true,
        false,
        remote.overwrite_detection,
    )
    .map_err(|e| error(format!("Cannot read {}: {}", copy.from, e)))?;
    let mut files = job.files().clone();
    if cfg!(windows) && !remote.windows {
        fs::transform_windows_path(&mut files);
    }
    log::info!("uploading {} file(s) to {}", files.len(), to);
    send(
        peer,
        &fs::new_receive(JOB_ID, to.clone(), 0, files, job.total_size()),
    )
    .await?;
    let idle_timeout = Duration::from_millis(IDLE_TIMEOUT_MS);
    let mut jobs = vec![job];
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);
    loop {
        // `handle_read_jobs` sends a block per call and drops the job once it sent `Done`; the
        // copy has finished when the remote side answers that `Done` with its own.
        let union = tokio::select! {
            res = peer.next() => {
                idle.as_mut().reset(Instant::now() + idle_timeout);
                match incoming(res, peer).await? {
                    Some(union) => union,
                    None => continue,
                }
            }
            _ = tick.tick(), if !jobs.is_empty() => {
                fs::handle_read_jobs(&mut jobs, peer)
                    .await
                    .map_err(|e| error(format!("Failed to send {}: {}", copy.from, e)))?;
                continue;
            }
            _ = &mut idle => {
                return Err(error(
                    "Connection timed out: nothing received from the remote side.",
                ));
            }
        };
        match union {
            message::Union::FileAction(FileAction {
                union: Some(file_action::Union::SendConfirm(c)),
                ..
            }) => {
                if let Some(job) = fs::get_job(c.id, &mut jobs) {
                    job.confirm(&c).await;
                }
            }
            message::Union::FileResponse(FileResponse {
                union: Some(response),
                ..
            }) => match response {
                // The remote side already has a file at a destination path.
                file_response::Union::Digest(d) if d.id == JOB_ID && d.is_upload => {
                    let Some(job) = fs::get_job(JOB_ID, &mut jobs) else {
                        continue;
                    };
                    let replace = d.is_identical || overwrite;
                    if !replace {
                        let path = job
                            .files()
                            .get(d.file_num as usize)
                            .map(|f| join_remote(&to, &f.name, remote.windows))
                            .unwrap_or_else(|| to.clone());
                        cancel(peer).await;
                        return Err(exists(&path, "remote"));
                    }
                    let req = confirm_request(d.file_num, !d.is_identical);
                    job.confirm(&req).await;
                    send(peer, &fs::new_send_confirm(req)).await?;
                }
                file_response::Union::Done(d) if d.id == JOB_ID => return Ok(()),
                file_response::Union::Error(e) if e.id == JOB_ID => {
                    return finished(e.error, &copy.from);
                }
                _ => {}
            },
            _ => {}
        }
    }
}

async fn download(
    peer: &mut Stream,
    copy: &Copy,
    remote: &Remote,
    overwrite: bool,
) -> Result<(), Ended> {
    let home = next_listing(peer, "its home directory").await?;
    let from = resolve_remote(&copy.from, home.as_deref(), remote.windows)?;
    fs::download::validate_download_name(&from, remote.windows)
        .map_err(|e| error(format!("Cannot download {}: {}", from, e)))?;
    let mut target = PathBuf::from(&copy.to);
    if ends_with_separator(&copy.to, cfg!(windows)) || target.is_dir() {
        target.push(remote_name(&from, remote.windows));
    }
    let mut job = TransferJob::new_write(
        JOB_ID,
        JobType::Generic,
        from.clone(),
        DataSource::FilePath(target),
        0,
        true,
        true,
        remote.overwrite_detection,
    );
    log::info!("downloading {}", from);
    send(peer, &fs::new_send(JOB_ID, JobType::Generic, from.clone(), 0, true)).await?;
    let result = receive(peer, &mut job, &from, remote, overwrite).await;
    if result.is_err() {
        job.remove_download_file();
    }
    result
}

async fn receive(
    peer: &mut Stream,
    job: &mut TransferJob,
    from: &str,
    remote: &Remote,
    overwrite: bool,
) -> Result<(), Ended> {
    loop {
        let message::Union::FileResponse(FileResponse {
            union: Some(response),
            ..
        }) = next_message(peer).await?
        else {
            continue;
        };
        match response {
            file_response::Union::Dir(fd) if fd.id == JOB_ID => {
                let mut entries = fd.entries;
                if !cfg!(windows) && remote.windows {
                    fs::transform_windows_path(&mut entries);
                }
                if let Err(e) = job.set_files(entries) {
                    cancel(peer).await;
                    return Err(error(format!("Rejected the remote file list: {}", e)));
                }
            }
            file_response::Union::Digest(d) if d.id == JOB_ID => {
                job.set_digest(d.file_size, d.last_modified);
                let check = match job.download_digest(false, &d) {
                    Ok(check) => check,
                    Err(e) => {
                        cancel(peer).await;
                        return Err(error(format!("Cannot write {}: {}", from, e)));
                    }
                };
                let req = match check {
                    DigestCheckResult::IsSame => confirm_request(d.file_num, false),
                    DigestCheckResult::NeedConfirm(local) if local.is_identical || overwrite => {
                        confirm_request(d.file_num, !local.is_identical)
                    }
                    DigestCheckResult::NeedConfirm(_) => {
                        let path = job
                            .download_target(d.file_num)
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|_| from.to_owned());
                        cancel(peer).await;
                        return Err(exists(&path, "local"));
                    }
                    DigestCheckResult::NoSuchFile => {
                        // Not a confirmation to replace anything, so the job is not told.
                        send(peer, &fs::new_send_confirm(confirm_request(d.file_num, true)))
                            .await?;
                        continue;
                    }
                };
                job.confirm(&req).await;
                send(peer, &fs::new_send_confirm(req)).await?;
            }
            file_response::Union::Block(block) if block.id == JOB_ID => {
                if let Err(e) = job.write(block).await {
                    cancel(peer).await;
                    return Err(error(format!("Failed to write {}: {}", from, e)));
                }
            }
            file_response::Union::Done(d) if d.id == JOB_ID => {
                if let Err(e) = job.finish_download() {
                    return Err(error(format!("Failed to write {}: {}", from, e)));
                }
                return match job.job_error() {
                    Some(e) => finished(e, from),
                    None => Ok(()),
                };
            }
            file_response::Union::Error(e) if e.id == JOB_ID => return finished(e.error, from),
            _ => {}
        }
    }
}

/// A Windows peer with several user sessions holds back every file action until the client
/// picks one; stay in the session it already runs in.
async fn keep_windows_session(peer: &mut Stream, pi: &PeerInfo) -> Result<(), Ended> {
    let Some(sessions) = pi.windows_sessions.as_ref() else {
        return Ok(());
    };
    log::info!(
        "{} Windows sessions offered, keeping session {}",
        sessions.sessions.len(),
        sessions.current_sid
    );
    let mut misc = Misc::new();
    misc.set_selected_sid(sessions.current_sid);
    let mut msg = Message::new();
    msg.set_misc(misc);
    send(peer, &msg).await
}

/// Whether the remote `path` is a directory, from a listing of its parent. Listing `path` itself
/// does not work: before 1.5.0 the remote side does not answer a listing that fails.
async fn is_remote_dir(peer: &mut Stream, path: &str, windows: bool) -> Result<bool, Ended> {
    let trimmed = path.trim_end_matches(|c| is_separator(c, windows));
    let Some(at) = trimmed.rfind(|c| is_separator(c, windows)) else {
        // `/` or a drive such as `C:`.
        return Ok(trimmed.is_empty() || (windows && trimmed.ends_with(':')));
    };
    let (parent, name) = (&trimmed[..=at], &trimmed[at + 1..]);
    let mut action = FileAction::new();
    action.set_read_dir(ReadDir {
        path: parent.to_owned(),
        include_hidden: true,
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_file_action(action);
    send(peer, &msg).await?;
    // Only a missing parent goes unanswered, and then `path` does not exist either.
    let Ok(listing) = timeout(PROBE_TIMEOUT_MS, wait_listing(peer)).await else {
        log::info!("no listing of {} from the remote side, taking it as missing", parent);
        return Ok(false);
    };
    Ok(listing?.map_or(false, |dir| {
        dir.entries.iter().any(|entry| {
            let same = if windows {
                entry.name.eq_ignore_ascii_case(name)
            } else {
                entry.name == name
            };
            same && matches!(
                entry.entry_type.enum_value(),
                Ok(FileType::Dir | FileType::DirLink | FileType::DirDrive)
            )
        })
    }))
}

/// The path of the next directory listing the remote side sends, `None` when listing failed.
async fn next_listing(peer: &mut Stream, what: &str) -> Result<Option<String>, Ended> {
    match timeout(LIST_TIMEOUT_MS, wait_listing(peer)).await {
        Ok(listing) => Ok(listing?.map(|dir| dir.path)),
        Err(_) => Err(error(format!(
            "Timed out waiting for the remote side to list {}.",
            what
        ))),
    }
}

async fn wait_listing(peer: &mut Stream) -> Result<Option<FileDirectory>, Ended> {
    loop {
        if let message::Union::FileResponse(FileResponse {
            union: Some(response),
            ..
        }) = next_message(peer).await?
        {
            match response {
                file_response::Union::Dir(fd) if fd.id == 0 => return Ok(Some(fd)),
                file_response::Union::Error(e) if e.id == 0 => return Ok(None),
                _ => {}
            }
        }
    }
}

/// With `send_file` the file is sent whole, replacing the destination; without, it is skipped.
fn confirm_request(file_num: i32, send_file: bool) -> FileTransferSendConfirmRequest {
    FileTransferSendConfirmRequest {
        id: JOB_ID,
        file_num,
        union: Some(if send_file {
            file_transfer_send_confirm_request::Union::OffsetBlk(0)
        } else {
            file_transfer_send_confirm_request::Union::Skip(true)
        }),
        ..Default::default()
    }
}

async fn cancel(peer: &mut Stream) {
    let mut action = FileAction::new();
    action.set_cancel(FileTransferCancel {
        id: JOB_ID,
        ..Default::default()
    });
    let mut msg = Message::new();
    msg.set_file_action(action);
    if let Err(Ended::Error(e) | Ended::ClosedByPeer(e)) = send(peer, &msg).await {
        log::debug!("failed to cancel the transfer: {}", e);
    }
}

async fn send(peer: &mut Stream, msg: &Message) -> Result<(), Ended> {
    peer.send(msg)
        .await
        .map_err(|e| error(format!("Failed to send to the remote side: {}", e)))
}

fn finished(job_error: String, what: &str) -> Result<(), Ended> {
    if job_error == SKIPPED {
        return Ok(());
    }
    Err(error(format!("Failed to copy {}: {}", what, job_error)))
}

fn exists(path: &str, side: &str) -> Ended {
    error(format!(
        "{} already exists on the {} side and differs; pass --overwrite to replace it.",
        path, side
    ))
}

fn error(msg: impl Into<String>) -> Ended {
    Ended::Error(msg.into())
}

/// The name a copy of local `path` gets inside a destination directory.
fn local_name(path: &Path) -> Result<String, Ended> {
    let full = std::fs::canonicalize(path)
        .map_err(|e| error(format!("Cannot read {}: {}", path.display(), e)))?;
    full.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| error(format!("Cannot copy {}: it has no name", path.display())))
}

fn is_separator(c: char, windows: bool) -> bool {
    c == '/' || (windows && c == '\\')
}

fn ends_with_separator(path: &str, windows: bool) -> bool {
    path.ends_with(|c| is_separator(c, windows))
}

fn is_remote_absolute(path: &str, windows: bool) -> bool {
    if path.starts_with('/') {
        return true;
    }
    windows
        && (path.starts_with('\\')
            || matches!(path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()))
}

/// `path` on the remote side, where relative paths and `~` start at the remote home, as with scp.
fn resolve_remote(path: &str, home: Option<&str>, windows: bool) -> Result<String, Ended> {
    if is_remote_absolute(path, windows) {
        return Ok(path.to_owned());
    }
    let home = home.ok_or_else(|| {
        error(format!(
            "The remote home directory is unknown; give an absolute remote path instead of {}.",
            path
        ))
    })?;
    let rest = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(|c| is_separator(c, windows)) => {
            rest.trim_start_matches(|c| is_separator(c, windows))
        }
        _ => path,
    };
    Ok(join_remote(home, rest, windows))
}

fn join_remote(dir: &str, name: &str, windows: bool) -> String {
    if name.is_empty() {
        return dir.to_owned();
    }
    let separator = if windows { '\\' } else { '/' };
    let dir = dir.trim_end_matches(|c| is_separator(c, windows));
    format!("{dir}{separator}{name}")
}

fn remote_name(path: &str, windows: bool) -> &str {
    path.trim_end_matches(|c| is_separator(c, windows))
        .rsplit(|c| is_separator(c, windows))
        .next()
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_remote_paths_start_at_the_remote_home() {
        let linux = |p| resolve_remote(p, Some("/home/u"), false).ok();
        assert_eq!(linux("notes.txt"), Some("/home/u/notes.txt".to_owned()));
        assert_eq!(linux("~/a/b"), Some("/home/u/a/b".to_owned()));
        assert_eq!(linux("~"), Some("/home/u".to_owned()));
        assert_eq!(linux("/etc/hosts"), Some("/etc/hosts".to_owned()));
        let windows = |p| resolve_remote(p, Some("C:\\Users\\u"), true).ok();
        assert_eq!(windows("a\\b.txt"), Some("C:\\Users\\u\\a\\b.txt".to_owned()));
        assert_eq!(windows("D:\\x"), Some("D:\\x".to_owned()));
        assert_eq!(join_remote("/", "x", false), "/x");
        assert_eq!(remote_name("C:\\Users\\u\\dir\\", true), "dir");
        assert!(resolve_remote("x", None, false).is_err());
    }
}
