//! Filesystem-backed SFTP subsystem handler for the SSH server.
//!
//! Modern OpenSSH clients (9.0+) use the SFTP protocol for `scp` by default
//! (unless `-O` is passed to force the legacy SCP protocol). This module
//! implements a real, working SFTP server on top of [`russh_sftp`] so that
//! plain `scp` and `sftp` work against this server.
//!
//! It maps SFTP operations onto the local filesystem (relative to the process
//! working directory). Handles are opaque strings; per-handle state
//! (open files and directory streams) is kept in maps.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_READ_LEN: usize = 256 * 1024;
const READDIR_BATCH_SIZE: usize = 128;
const MAX_OPEN_HANDLES: usize = 1024;

// ---------------------------------------------------------------------------
// Stream adapter and status helpers
// ---------------------------------------------------------------------------

struct DisconnectAsEof<S> {
    inner: Option<S>,
    on_drop: Option<tokio::sync::oneshot::Sender<S>>,
}

impl<S> DisconnectAsEof<S> {
    fn new(inner: S, on_drop: Option<tokio::sync::oneshot::Sender<S>>) -> Self {
        Self {
            inner: Some(inner),
            on_drop,
        }
    }

    fn inner_mut(&mut self) -> &mut S {
        self.inner
            .as_mut()
            .expect("DisconnectAsEof used after drop")
    }
}

impl<S> Drop for DisconnectAsEof<S> {
    fn drop(&mut self) {
        // Move the stream to the finisher task so `exit-status` is sent before
        // `ChannelStream::drop` queues a competing `Close`.
        if let (Some(inner), Some(tx)) = (self.inner.take(), self.on_drop.take()) {
            let _ = tx.send(inner);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DisconnectAsEof<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(self.get_mut().inner_mut()).poll_read(cx, buf) {
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SFTP SSH channel closed",
            ))),
            result => result,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DisconnectAsEof<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(self.get_mut().inner_mut()).poll_write(cx, buf) {
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SFTP SSH channel closed",
            ))),
            result => result,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(self.get_mut().inner_mut()).poll_flush(cx) {
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SFTP SSH channel closed",
            ))),
            result => result,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(self.get_mut().inner_mut()).poll_shutdown(cx) {
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SFTP SSH channel closed",
            ))),
            result => result,
        }
    }
}

/// Map a std::io::Error to the closest SFTP status code.
fn io_to_status(e: &std::io::Error) -> StatusCode {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound => StatusCode::NoSuchFile,
        PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

/// Build a successful `Status` reply.
fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

/// Convert an `std::fs::Metadata` into SFTP `FileAttributes`.
fn meta_to_attrs(meta: &std::fs::Metadata) -> FileAttributes {
    FileAttributes::from(meta)
}

/// Stat one readdir batch away from the runtime. `symlink_metadata` does not
/// follow links, matching `DirEntry::metadata`. A failed stat still returns the
/// name, with empty attributes.
fn stat_dir_entries(entries: Vec<(String, PathBuf)>) -> Vec<File> {
    entries
        .into_iter()
        .map(|(name, path)| {
            let attrs = std::fs::symlink_metadata(&path)
                .map(|meta| meta_to_attrs(&meta))
                .unwrap_or_else(|_| FileAttributes::default());
            File::new(name, attrs)
        })
        .collect()
}

fn normalize_sftp_path(raw: &str) -> &str {
    if raw.is_empty() {
        return ".";
    }
    #[cfg(windows)]
    if let Some(rest) = raw.strip_prefix('/') {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return rest;
        }
    }
    raw
}

fn resolve_realpath(raw: &str) -> PathBuf {
    let normalized = normalize_sftp_path(raw);
    if let Ok(resolved) = std::fs::canonicalize(normalized) {
        return resolved;
    }
    let p = Path::new(normalized);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(p)
    }
}

/// Render a path as a forward-slash string. On Windows, canonicalize() yields
/// a `\\?\C:\...` extended-length path; strip the prefix and normalize slashes
/// so SFTP clients see a clean path.
fn path_to_string(p: &Path) -> String {
    let s = p.to_string_lossy();
    let owned = if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!("//{unc}")
    } else {
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    let s = owned.replace('\\', "/");
    if s.is_empty() {
        "/".to_string()
    } else {
        s
    }
}

// ---------------------------------------------------------------------------
// SFTP session state and Handler implementation
// ---------------------------------------------------------------------------

/// One open regular file, tracked by its handle id.
struct OpenFile {
    file: tokio::fs::File,
    /// Cursor after the last successful seek, read, or write.
    /// `None` forces the next request to seek.
    offset: Option<u64>,
    /// True when opened with `OpenFlags::APPEND`, where OS writes ignore seek.
    append: bool,
}

impl OpenFile {
    async fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        if self.offset == Some(offset) {
            return Ok(());
        }
        if let Err(error) = self.file.seek(io::SeekFrom::Start(offset)).await {
            self.offset = None;
            return Err(error);
        }
        self.offset = Some(offset);
        Ok(())
    }
}

/// One opened directory stream, yielded in bounded batches by `readdir`.
struct OpenDir {
    path: PathBuf,
    reader: tokio::fs::ReadDir,
    pending_dots: Vec<File>,
    pending_error: Option<StatusCode>,
    exhausted: bool,
}

/// The per-connection SFTP session handler.
pub struct SftpSession {
    version: Option<u32>,
    /// Open file handles keyed by their opaque handle string.
    files: HashMap<String, OpenFile>,
    /// Open directory handles keyed by their opaque handle string.
    dirs: HashMap<String, OpenDir>,
    /// Monotonic counter to mint unique handle strings.
    next_handle: AtomicU64,
}

impl Default for SftpSession {
    fn default() -> Self {
        Self {
            version: None,
            files: HashMap::new(),
            dirs: HashMap::new(),
            next_handle: AtomicU64::new(1),
        }
    }
}

impl SftpSession {
    fn new_handle(&self, kind: &str) -> String {
        let n = self.next_handle.fetch_add(1, Ordering::Relaxed);
        format!("{kind}-{n}")
    }
}

#[allow(unused_variables)]
impl russh_sftp::server::Handler for SftpSession {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        if self.version.is_some() {
            log::error!("duplicate SSH_FXP_INIT");
            return Err(StatusCode::ConnectionLost);
        }
        self.version = Some(version);
        log::info!("sftp: client version {version}");
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        // Resolve the requested path to an absolute, canonical path. The
        // OpenSSH client sends "." initially and relies on the answer to set
        // the remote working directory.
        let requested = if path.is_empty() {
            ".".to_string()
        } else {
            path
        };
        let lookup = requested.clone();
        let resolved = tokio::task::spawn_blocking(move || resolve_realpath(&lookup))
            .await
            .map_err(|_| StatusCode::Failure)?;
        let name = path_to_string(&resolved);
        log::info!("sftp realpath: {requested} -> {name}");
        Ok(Name {
            id,
            files: vec![File::dummy(name)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let meta = tokio::fs::metadata(normalize_sftp_path(&path))
            .await
            .map_err(|e| io_to_status(&e))?;
        Ok(Attrs {
            id,
            attrs: meta_to_attrs(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let meta = tokio::fs::symlink_metadata(normalize_sftp_path(&path))
            .await
            .map_err(|e| io_to_status(&e))?;
        Ok(Attrs {
            id,
            attrs: meta_to_attrs(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let of = self.files.get(&handle).ok_or(StatusCode::Failure)?;
        let meta = of.file.metadata().await.map_err(|e| io_to_status(&e))?;
        Ok(Attrs {
            id,
            attrs: meta_to_attrs(&meta),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        if self.files.len() + self.dirs.len() >= MAX_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }
        // Translate SFTP open flags into std OpenOptions (the crate provides a
        // direct conversion), then open asynchronously with Tokio.
        let append = pflags.contains(OpenFlags::APPEND);
        let std_opts: std::fs::OpenOptions = pflags.into();
        let file = tokio::fs::OpenOptions::from(std_opts)
            .open(normalize_sftp_path(&filename))
            .await
            .map_err(|e| {
                log::warn!("sftp open {filename} failed: {e}");
                io_to_status(&e)
            })?;
        let handle = self.new_handle("file");
        self.files.insert(
            handle.clone(),
            OpenFile {
                file,
                offset: Some(0),
                append,
            },
        );
        log::info!("sftp open: {filename} (flags {pflags:?}) -> {handle}");
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let of = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        if len == 0 {
            return Ok(Data {
                id,
                data: Vec::new(),
            });
        }
        of.seek_to(offset).await.map_err(|e| io_to_status(&e))?;
        let mut buf = Vec::with_capacity((len as usize).min(MAX_READ_LEN));
        let n = match of.file.read_buf(&mut buf).await {
            Ok(n) => n,
            Err(error) => {
                of.offset = None;
                return Err(io_to_status(&error));
            }
        };
        if n == 0 {
            // End of file: SFTP signals this with an EOF status.
            return Err(StatusCode::Eof);
        }
        of.offset = offset.checked_add(n as u64);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let of = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        of.seek_to(offset).await.map_err(|e| io_to_status(&e))?;
        if let Err(error) = of.file.write_all(&data).await {
            of.offset = None;
            return Err(io_to_status(&error));
        }
        of.offset = if of.append {
            None
        } else {
            offset.checked_add(data.len() as u64)
        };
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        // Dropping the entry closes the underlying file/dir.
        // Unknown handles are treated as closed as well, keeping close idempotent.
        self.files.remove(&handle);
        self.dirs.remove(&handle);
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        if self.files.len() + self.dirs.len() >= MAX_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }
        let normalized = normalize_sftp_path(&path);
        let meta = tokio::fs::metadata(normalized)
            .await
            .map_err(|e| io_to_status(&e))?;
        if !meta.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }

        let dir_path = PathBuf::from(normalized);
        let reader = tokio::fs::read_dir(&dir_path)
            .await
            .map_err(|e| io_to_status(&e))?;

        let mut pending_dots = Vec::new();
        pending_dots.push(File::new(".", meta_to_attrs(&meta)));
        if let Some(parent) = dir_path.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new("..")
            } else {
                parent
            };
            if let Ok(m) = tokio::fs::metadata(parent).await {
                pending_dots.push(File::new("..", meta_to_attrs(&m)));
            }
        }

        let handle = self.new_handle("dir");
        self.dirs.insert(
            handle.clone(),
            OpenDir {
                path: dir_path,
                reader,
                pending_dots,
                pending_error: None,
                exhausted: false,
            },
        );
        log::info!("sftp opendir: {path} -> {handle}");
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let dir = self.dirs.get_mut(&handle).ok_or(StatusCode::Failure)?;
        if let Some(err) = dir.pending_error.take() {
            return Err(err);
        }
        if dir.exhausted && dir.pending_dots.is_empty() {
            return Err(StatusCode::Eof);
        }

        let mut files = Vec::new();
        while !dir.pending_dots.is_empty() && files.len() < READDIR_BATCH_SIZE {
            files.push(dir.pending_dots.remove(0));
        }

        let mut pending = Vec::new();
        while !dir.exhausted && files.len() + pending.len() < READDIR_BATCH_SIZE {
            match dir.reader.next_entry().await {
                Ok(Some(entry)) => {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    pending.push((name, entry.path()));
                }
                Ok(None) => dir.exhausted = true,
                Err(e) => {
                    let status = io_to_status(&e);
                    if files.is_empty() && pending.is_empty() {
                        return Err(status);
                    }
                    dir.pending_error = Some(status);
                    break;
                }
            }
        }
        if !pending.is_empty() {
            let stat = tokio::task::spawn_blocking(move || stat_dir_entries(pending))
                .await
                .map_err(|_| StatusCode::Failure)?;
            files.extend(stat);
        }

        if files.is_empty() {
            return Err(StatusCode::Eof);
        }

        log::info!(
            "sftp readdir: {} -> {} entries",
            path_to_string(&dir.path),
            files.len()
        );
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_file(normalize_sftp_path(&filename))
            .await
            .map_err(|e| io_to_status(&e))?;
        Ok(ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        tokio::fs::create_dir(normalize_sftp_path(&path))
            .await
            .map_err(|e| io_to_status(&e))?;
        Ok(ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_dir(normalize_sftp_path(&path))
            .await
            .map_err(|e| io_to_status(&e))?;
        Ok(ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        tokio::fs::rename(normalize_sftp_path(&oldpath), normalize_sftp_path(&newpath))
            .await
            .map_err(|e| io_to_status(&e))?;
        Ok(ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        // Intentionally ignore permissions/uid/gid/timestamps so cross-platform
        // `scp`/`sftp` uploads succeed without requiring POSIX attrs on Windows.
        let normalized = normalize_sftp_path(&path);
        if let Some(size) = attrs.size {
            let file = tokio::fs::OpenOptions::new()
                .write(true)
                .open(normalized)
                .await
                .map_err(|e| io_to_status(&e))?;
            file.set_len(size).await.map_err(|e| io_to_status(&e))?;
        } else {
            tokio::fs::metadata(normalized)
                .await
                .map_err(|e| io_to_status(&e))?;
        }
        Ok(ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let of = self.files.get_mut(&handle).ok_or(StatusCode::Failure)?;
        if let Some(size) = attrs.size {
            of.file.set_len(size).await.map_err(|e| io_to_status(&e))?;
            of.offset = None;
        }
        Ok(ok_status(id))
    }
}

/// Run SFTP while converting a closed SSH channel into EOF for russh-sftp.
///
/// russh-sftp 3.0 retries every stream error other than `UnexpectedEof`. A
/// reset SSH connection therefore makes its detached server task spin forever
/// and repeatedly log the same error. Treating stream errors as EOF lets that
/// task terminate and drop the channel cleanly.
pub async fn run<S>(
    stream: S,
    session: SftpSession,
    on_done: Option<tokio::sync::oneshot::Sender<S>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    russh_sftp::server::run(DisconnectAsEof::new(stream, on_done), session).await;
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> io::Result<Self> {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            loop {
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("sshd-sftp-readdir-{}-{id}", std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error),
                }
            }
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct FailIo {
        kind: io::ErrorKind,
    }

    impl AsyncRead for FailIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(self.kind, "boom")))
        }
    }

    impl AsyncWrite for FailIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(self.kind, "boom")))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(self.kind, "boom")))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(self.kind, "boom")))
        }
    }

    struct OkIo {
        chunk: &'static [u8],
        read: bool,
    }

    impl AsyncRead for OkIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.read {
                let n = this.chunk.len().min(buf.remaining());
                buf.put_slice(&this.chunk[..n]);
                this.read = true;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for OkIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ResetStream {
        reads: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    }

    impl AsyncRead for ResetStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stop.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stop")));
            }
            let n = self.reads.fetch_add(1, Ordering::Relaxed);
            // Yield often enough that the runtime can finish the sleep and see
            // `stop` when the wrapper is not installed. The first read stays
            // ready so a working wrapper exits with a count of one.
            if n > 0 && n.is_multiple_of(64) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset")))
        }
    }

    impl AsyncWrite for ResetStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn assert_closed(error: io::Error) {
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(error.to_string(), "SFTP SSH channel closed");
    }

    async fn assert_rewritten(kind: io::ErrorKind) {
        let mut stream = super::DisconnectAsEof::new(FailIo { kind }, None);
        assert_closed(stream.read(&mut [0u8; 4]).await.expect_err("read"));

        let mut stream = super::DisconnectAsEof::new(FailIo { kind }, None);
        assert_closed(stream.write(&[1, 2, 3]).await.expect_err("write"));

        let mut stream = super::DisconnectAsEof::new(FailIo { kind }, None);
        assert_closed(stream.flush().await.expect_err("flush"));

        let mut stream = super::DisconnectAsEof::new(FailIo { kind }, None);
        assert_closed(stream.shutdown().await.expect_err("shutdown"));
    }

    /// Every failed read, write, flush, and shutdown becomes UnexpectedEof.
    /// russh-sftp exits its server loop only for that error.
    #[tokio::test]
    async fn disconnect_as_eof_rewrites_io_errors() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert_rewritten(kind).await;
        }
    }

    /// Successful IO, including a zero-byte read, is passed through unchanged.
    #[tokio::test]
    async fn disconnect_as_eof_passes_successful_io() {
        let mut stream = super::DisconnectAsEof::new(
            OkIo {
                chunk: b"ok",
                read: false,
            },
            None,
        );
        let mut buf = [0u8; 4];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(stream.write(b"abc").await.unwrap(), 3);
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
    }

    /// russh-sftp retries every stream error other than UnexpectedEof on a
    /// detached task. A reset that stays a reset never returns to this sleep.
    /// The occasional Pending only lets a broken loop be stopped and counted.
    #[test]
    fn sftp_reset_does_not_spin() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let stop_task = Arc::clone(&stop);

        let worker = std::thread::Builder::new()
            .name("sftp-reset".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .expect("runtime");
                let reads = Arc::new(AtomicUsize::new(0));
                runtime.block_on(async move {
                    let reads_for_send = Arc::clone(&reads);
                    super::run(
                        ResetStream {
                            reads,
                            stop: stop_task,
                        },
                        super::SftpSession::default(),
                        None,
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let _ = tx.send(reads_for_send.load(Ordering::Relaxed));
                });
            })
            .expect("spawn sftp reset thread");

        let result = rx.recv_timeout(Duration::from_secs(2));
        stop.store(true, Ordering::Relaxed);
        if let Err(panic) = worker.join() {
            std::panic::resume_unwind(panic);
        }
        match result {
            Ok(reads) => assert!(
                (1..=8).contains(&reads),
                "a reset should end the sftp task on the first read, saw {reads} reads"
            ),
            Err(error) => panic!("sftp task kept running after connection reset: {error}"),
        }
    }

    #[tokio::test]
    async fn readdir_streams_entries_in_batches() {
        use russh_sftp::protocol::StatusCode;
        use russh_sftp::server::Handler as _;

        let dir = TempDir::new().expect("create unique SFTP test directory");

        let total_files = super::READDIR_BATCH_SIZE + 5;
        for i in 0..total_files {
            std::fs::write(dir.path().join(format!("file-{i:03}.txt")), b"x").unwrap();
        }

        let mut session = super::SftpSession::default();
        let handle = session
            .opendir(1, dir.path().to_string_lossy().into_owned())
            .await
            .unwrap()
            .handle;

        let mut seen = Vec::new();
        let mut batches = 0;
        loop {
            match session.readdir(2, handle.clone()).await {
                Ok(name) => {
                    batches += 1;
                    assert!(name.files.len() <= super::READDIR_BATCH_SIZE);
                    seen.extend(name.files.into_iter().map(|f| f.filename));
                }
                Err(StatusCode::Eof) => break,
                Err(other) => panic!("unexpected readdir error: {other:?}"),
            }
        }

        session.close(3, handle).await.unwrap();

        assert!(batches >= 2, "expected multiple batches, got {batches}");
        assert!(seen.contains(&".".to_string()));
        assert!(seen.contains(&"..".to_string()));
        for i in 0..total_files {
            assert!(seen.contains(&format!("file-{i:03}.txt")));
        }
    }
}
