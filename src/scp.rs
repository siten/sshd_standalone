//! SCP protocol implementation over an SSH channel.
//!
//! Implements both the "sink" side (server receives files: `scp -t`) and the
//! "source" side (server sends files: `scp -f`), with recursive (`-r`) support.
//!
//! The SCP wire protocol is the classic OpenSSH one:
//!   * After the channel is opened, sink/source exchange protocol messages.
//!   * A single `\0` byte means "OK". A leading `\x01`/`\x02` byte followed by
//!     text and `\n` means a (fatal) error/warning message.
//!   * Control lines:
//!     `C<mode> <size> <filename>\n`  - regular file follows
//!     `D<mode> <size> <dirname>\n`   - enter directory (size ignored)
//!     `E\n`                          - leave directory
//!     `T<mtime> 0 <atime> 0\n`       - timestamps for the next entry (-p)

use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const OK: u8 = 0;
const WARN: u8 = 1;
const ERR: u8 = 2;
const MAX_CONTROL_LINE_LEN: usize = 64 * 1024;

/// Parsed `scp` command line coming from an `exec` request.
#[derive(Debug, Clone)]
pub struct ScpCommand {
    /// `-f` source mode (server -> client download).
    pub source: bool,
    /// `-t` sink mode (client -> server upload).
    pub sink: bool,
    /// `-r` recursive.
    pub recursive: bool,
    /// `-d` target should be a directory.
    pub directory: bool,
    /// The path operand.
    pub path: PathBuf,
}

/// Try to parse a command line into an `ScpCommand`.
///
/// Returns `None` if the command is not an `scp` invocation.
pub fn parse_scp_command(command: &str) -> Option<ScpCommand> {
    let args = shell_words::split(command).ok()?;
    let mut iter = args.iter();
    let first = iter.next()?;
    // Accept "scp" or any path ending in "scp".
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first.as_str());
    if base != "scp" && !base.eq_ignore_ascii_case("scp.exe") {
        return None;
    }

    let mut source = false;
    let mut sink = false;
    let mut recursive = false;
    let mut directory = false;
    let mut path: Option<PathBuf> = None;
    let mut after_double_dash = false;

    for arg in iter {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash {
            if let Some(flags) = arg.strip_prefix('-') {
                // A bundle of single-char flags, e.g. "-rt", "-f", "-pr".
                for c in flags.chars() {
                    match c {
                        'f' => source = true,
                        't' => sink = true,
                        'r' => recursive = true,
                        'd' => directory = true,
                        // Silently ignore the other transfer-tuning flags that the
                        // OpenSSH client may pass (-p, -v, -q, -B, etc.).
                        _ => {}
                    }
                }
                continue;
            }
        }
        // Last non-flag operand is the path.
        path = Some(PathBuf::from(arg));
    }

    Some(ScpCommand {
        source,
        sink,
        recursive,
        directory,
        path: path.unwrap_or_else(|| PathBuf::from(".")),
    })
}

// ---------------------------------------------------------------------------
// Wire-level helpers
// ---------------------------------------------------------------------------

fn io_err(msg: &str) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

/// Send a single OK (`\0`) byte.
async fn send_ok<W: AsyncWrite + Unpin>(w: &mut W) -> std::io::Result<()> {
    w.write_all(&[OK]).await?;
    w.flush().await
}

/// Send an SCP error message. `fatal = true` uses code `\x02`.
async fn send_error<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &str,
    fatal: bool,
) -> std::io::Result<()> {
    let code = if fatal { ERR } else { WARN };
    let mut buf = Vec::with_capacity(msg.len() + 2);
    buf.push(code);
    buf.extend_from_slice(msg.as_bytes());
    buf.push(b'\n');
    w.write_all(&buf).await?;
    w.flush().await
}

/// Read a `\n`-terminated line (the `\n` is consumed and dropped).
async fn read_line<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading scp line",
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() >= MAX_CONTROL_LINE_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "scp control line exceeds maximum length",
            ));
        }
        buf.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Read the client's status reply (`\0` = OK, otherwise an error message).
async fn read_reply<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<()> {
    let mut code = [0u8; 1];
    r.read_exact(&mut code).await?;
    match code[0] {
        OK => Ok(()),
        WARN | ERR => {
            let msg = read_line(r).await?;
            Err(std::io::Error::other(format!("scp client reported: {msg}")))
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected scp reply byte: {other}"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Sink: client uploads to the server (`scp -t <path>` / `scp -rt <path>`).
// ---------------------------------------------------------------------------

struct CdEntry {
    size: u64,
    name: String,
}

fn validate_entry_name(name: &str) -> std::io::Result<()> {
    use std::path::Component;

    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(['\0', '\n', '\r'])
    {
        return Err(io_err("invalid scp entry name"));
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(io_err("invalid scp entry name")),
    }
}

fn parse_cd_line(line: &str) -> Option<CdEntry> {
    // Format: "<octal-mode> <size> <name>", e.g. "0644 1234 hello.txt".
    // Mode is validated but not applied on disk for cross-platform simplicity.
    let mut parts = line.splitn(3, ' ');
    let mode = parts.next()?;
    if mode.is_empty() || mode.len() > 5 || u32::from_str_radix(mode, 8).is_err() {
        return None;
    }
    let size_str = parts.next()?;
    let name = parts.next()?.to_string();
    let size = size_str.parse::<u64>().ok()?;
    Some(CdEntry { size, name })
}

async fn target_is_existing_dir(p: &Path) -> bool {
    tokio::fs::metadata(p)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

/// Decide where to write `name` given the original target and current dir stack.
async fn current_dest(target: &Path, dir_stack: &[PathBuf], name: &str) -> PathBuf {
    if let Some(top) = dir_stack.last() {
        // Inside a directory we created: always join the name.
        top.join(name)
    } else if target_is_existing_dir(target).await {
        target.join(name)
    } else {
        // Target does not exist or is a file: use the target path as-is for a
        // single file upload, or join for directory mode.
        target.to_path_buf()
    }
}

async fn drain<R: AsyncRead + Unpin>(r: &mut R, mut n: u64) -> std::io::Result<()> {
    let mut buf = vec![0u8; 32 * 1024];
    while n > 0 {
        let want = n.min(buf.len() as u64) as usize;
        let got = r.read(&mut buf[..want]).await?;
        if got == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF while draining scp file body",
            ));
        }
        n -= got as u64;
    }
    Ok(())
}

/// Read exactly `size` bytes of file content, then the trailing status byte,
/// write the content to `dest`, and ack.
async fn receive_file<S>(stream: &mut S, dest: &Path, size: u64) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut file = match tokio::fs::File::create(dest).await {
        Ok(f) => f,
        Err(e) => {
            // Still drain the bytes so the protocol stays in sync.
            drain(stream, size).await?;
            // Consume trailing status byte (and error text if client reported WARN/ERR).
            let mut b = [0u8; 1];
            if stream.read_exact(&mut b).await.is_ok() && matches!(b[0], WARN | ERR) {
                let _ = read_line(stream).await;
            }
            send_error(stream, &format!("create failed: {e}"), false).await?;
            return Ok(());
        }
    };

    let mut remaining = size;
    let mut buf = vec![0u8; 32 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = stream.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(io_err("unexpected EOF while reading file body"));
        }
        file.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    file.flush().await?;

    // Read the trailing status byte sent by the client after the file body.
    let mut status = [0u8; 1];
    stream.read_exact(&mut status).await?;
    if status[0] != OK {
        let _ = tokio::fs::remove_file(dest).await;
        let msg = if matches!(status[0], WARN | ERR) {
            read_line(stream).await?
        } else {
            format!("unexpected status byte 0x{:02x}", status[0])
        };
        send_error(stream, &format!("transfer error: {msg}"), false).await?;
        return Ok(());
    }

    // Acknowledge successful receipt.
    send_ok(stream).await
}

/// Run the SCP sink protocol. `stream` is the bidirectional channel stream.
pub async fn run_sink<S>(stream: &mut S, cmd: &ScpCommand) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // The target path the client gave us. Whether it is a directory or a file
    // name is resolved per incoming entry.
    let target = cmd.path.clone();

    if cmd.directory && !target_is_existing_dir(&target).await {
        send_error(
            stream,
            &format!("{}: target is not an existing directory", target.display()),
            true,
        )
        .await?;
        return Err(io_err("scp -d target is not an existing directory"));
    }

    // Tell the client we are ready.
    send_ok(stream).await?;

    // Stack of directories we have descended into (for `D`/`E`).
    let mut dir_stack: Vec<PathBuf> = Vec::new();

    loop {
        // Read the next control byte.
        let mut first = [0u8; 1];
        let n = stream.read(&mut first).await?;
        if n == 0 {
            break; // EOF: client finished.
        }

        match first[0] {
            b'C' | b'D' => {
                let line = read_line(stream).await?;
                // line is like "0644 1234 filename"
                let entry = match parse_cd_line(&line) {
                    Some(e) => e,
                    None => {
                        send_error(stream, "bad C/D line", true).await?;
                        return Err(io_err("malformed scp control line"));
                    }
                };

                if validate_entry_name(&entry.name).is_err() {
                    send_error(stream, "invalid entry name", true).await?;
                    return Err(io_err("invalid scp entry name"));
                }

                // Compute destination path for this entry.
                let dest = current_dest(&target, &dir_stack, &entry.name).await;

                if first[0] == b'D' {
                    // Enter directory.
                    if let Err(e) = tokio::fs::create_dir_all(&dest).await {
                        send_error(stream, &format!("mkdir failed: {e}"), true).await?;
                        return Err(e);
                    }
                    dir_stack.push(dest);
                    send_ok(stream).await?;
                } else {
                    // Regular file: ack header, then read `size` bytes.
                    send_ok(stream).await?;
                    receive_file(stream, &dest, entry.size).await?;
                }
            }
            b'E' => {
                // Leave the current directory.
                let _ = read_line(stream).await?; // consume the rest (just "\n")
                if dir_stack.pop().is_none() {
                    send_error(stream, "unexpected E", true).await?;
                    return Err(io_err("unexpected E outside directory"));
                }
                send_ok(stream).await?;
            }
            b'T' => {
                // Timestamp line: "T<mtime> 0 <atime> 0". We acknowledge it.
                let _ = read_line(stream).await?;
                send_ok(stream).await?;
            }
            0 => {
                // A stray OK from the client; ignore.
            }
            other => {
                send_error(stream, &format!("unexpected scp byte: 0x{other:02x}"), true).await?;
                return Err(io_err("unexpected scp control byte"));
            }
        }
    }

    if !dir_stack.is_empty() {
        return Err(io_err("unexpected EOF before closing all directories"));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Source: server sends files to the client (`scp -f <path>` / `scp -rf`).
// ---------------------------------------------------------------------------

/// Send a single regular file.
async fn send_file<S>(stream: &mut S, path: &Path, name: &str, size: u64) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if name.contains(['\n', '\r', '\0']) {
        return Err(io_err("invalid filename for scp header"));
    }

    let mut file = match tokio::fs::File::open(path).await {
        Ok(f) => f,
        Err(e) => {
            send_error(stream, &format!("{}: {}", path.display(), e), false).await?;
            return Ok(());
        }
    };

    // C<mode> <size> <name>
    let header = format!("C0644 {size} {name}\n");
    stream.write_all(header.as_bytes()).await?;
    stream.flush().await?;
    read_reply(stream).await?;

    // File body.
    let mut remaining = size;
    let mut buf = vec![0u8; 32 * 1024];
    let mut shrank = false;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            // Keep wire framing intact if the file shrank mid-transfer.
            shrank = true;
            buf[..want].fill(0);
            stream.write_all(&buf[..want]).await?;
            remaining -= want as u64;
            continue;
        }
        stream.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    stream.flush().await?;

    if shrank {
        send_error(
            stream,
            &format!("{}: file shrank during transfer", path.display()),
            false,
        )
        .await?;
    } else {
        // Trailing OK byte to signal end of file body.
        send_ok(stream).await?;
    }
    // Read the client's acknowledgement.
    read_reply(stream).await?;
    Ok(())
}

/// Recursively send a directory.
fn send_dir<'a, S>(
    stream: &'a mut S,
    dir: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    Box::pin(async move {
        let dir_name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "dir".to_string());
        validate_entry_name(&dir_name)?;

        // D<mode> 0 <name>
        let header = format!("D0755 0 {dir_name}\n");
        stream.write_all(header.as_bytes()).await?;
        stream.flush().await?;
        read_reply(stream).await?;

        let mut entries = tokio::fs::read_dir(dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            // Use symlink_metadata to avoid broken-symlink aborts and symlink loops.
            let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if meta.is_dir() {
                send_dir(stream, &path).await?;
            } else if meta.is_file() {
                send_file(stream, &path, &name, meta.len()).await?;
            }
        }

        // E
        stream.write_all(b"E\n").await?;
        stream.flush().await?;
        read_reply(stream).await?;
        Ok(())
    })
}

/// Run the SCP source protocol, sending the requested path to the client.
pub async fn run_source<S>(stream: &mut S, cmd: &ScpCommand) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Wait for the client's initial OK.
    read_reply(stream).await?;

    let meta = match tokio::fs::metadata(&cmd.path).await {
        Ok(m) => m,
        Err(e) => {
            send_error(stream, &format!("{}: {}", cmd.path.display(), e), false).await?;
            return Ok(());
        }
    };

    if meta.is_dir() {
        if !cmd.recursive {
            send_error(
                stream,
                &format!("{}: not a regular file", cmd.path.display()),
                false,
            )
            .await?;
            return Ok(());
        }
        send_dir(stream, &cmd.path).await?;
    } else {
        let name = cmd
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file")
            .to_string();
        send_file(stream, &cmd.path, &name, meta.len()).await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_cd_line, parse_scp_command, validate_entry_name};

    #[test]
    fn parse_scp_supports_windows_exe_and_double_dash() {
        let cmd = parse_scp_command("scp.exe -rt -- -leading-dash").unwrap();
        assert!(cmd.sink);
        assert!(cmd.recursive);
        assert_eq!(cmd.path, std::path::PathBuf::from("-leading-dash"));
    }

    #[test]
    fn validate_entry_name_rejects_traversal_and_separators() {
        assert!(validate_entry_name("hello.txt").is_ok());
        assert!(validate_entry_name(".").is_err());
        assert!(validate_entry_name("..").is_err());
        assert!(validate_entry_name("../evil").is_err());
        assert!(validate_entry_name("sub/file").is_err());
        assert!(validate_entry_name(r"sub\file").is_err());
        assert!(validate_entry_name("").is_err());
        assert!(validate_entry_name("bad\nname").is_err());
    }

    #[test]
    fn parse_cd_line_validates_octal_mode() {
        assert!(parse_cd_line("0644 12 hello.txt").is_some());
        assert!(parse_cd_line("0755 0 dir").is_some());
        assert!(parse_cd_line("9999 12 bad_octal.txt").is_none());
        assert!(parse_cd_line(" 12 empty_mode.txt").is_none());
    }
}
