//! SSH server and per-connection protocol handler (`russh`).

use std::collections::HashMap;
use std::sync::Arc;

use portable_pty::PtySize;
use russh::server::{Auth, Handler, Msg, Session};
use russh::{Channel, ChannelId, Pty};
use tokio::sync::Mutex;

use crate::scp;
use crate::server_config::ServerConfig;
use crate::session::{self, clamp_pty_size, PtyMasterHandle, SpawnedPtyShell, DEFAULT_PTY_SIZE};
use crate::sftp;

/// `pty-req` parameters. The PTY is opened later, in `spawn_pty_session`.
#[derive(Clone)]
struct RequestedPty {
    size: PtySize,
    term: String,
}

/// Per-connection SSH handler: authentication, channel tracking, and request dispatch.
pub struct ClientHandler {
    config: Arc<ServerConfig>,
    /// Session channels opened by the client and awaiting exec/sftp/shell.
    pending_channels: HashMap<ChannelId, Channel<Msg>>,
    /// Client terminal name and window size from `pty-req`.
    requested_ptys: HashMap<ChannelId, RequestedPty>,
    /// Active PTY masters keyed by channel, used to apply window resizes.
    pty_masters: Arc<Mutex<HashMap<ChannelId, PtyMasterHandle>>>,
    pty_allowed: bool,
}

impl ClientHandler {
    fn take_channel(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> Result<Option<Channel<Msg>>, russh::Error> {
        match self.pending_channels.remove(&channel_id) {
            Some(channel) => Ok(Some(channel)),
            None => {
                session.channel_failure(channel_id)?;
                Ok(None)
            }
        }
    }

    async fn spawn_pty_session(
        &mut self,
        channel_id: ChannelId,
        channel: Channel<Msg>,
        requested: Option<RequestedPty>,
        command: Option<&str>,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let size = clamp_pty_size(
            requested
                .as_ref()
                .map(|pty| pty.size)
                .unwrap_or(DEFAULT_PTY_SIZE),
        );
        let term = requested.map(|pty| pty.term).unwrap_or_default();

        let SpawnedPtyShell { master, child } =
            match session::spawn_pty_shell(size, &term, command).await {
                Ok(spawned) => spawned,
                Err(()) => {
                    let _ = session.channel_failure(channel_id);
                    return Ok(());
                }
            };

        self.pty_masters
            .lock()
            .await
            .insert(channel_id, Arc::clone(&master));

        if let Err(err) = session.channel_success(channel_id) {
            self.pty_masters.lock().await.remove(&channel_id);
            session::release_pty_child(child).await;
            #[cfg(windows)]
            session::finish_windows_pty(&master).await;
            return Err(err);
        }

        let handle = session.handle();
        let pty_masters = Arc::clone(&self.pty_masters);

        tokio::spawn(async move {
            let exit_code = session::run_pty_shell(channel, master, child).await;
            pty_masters.lock().await.remove(&channel_id);
            finish_session_channel(handle, channel_id, exit_code).await;
        });

        Ok(())
    }
}

fn pty_size_from_u32(col_width: u32, row_height: u32, pix_width: u32, pix_height: u32) -> PtySize {
    clamp_pty_size(PtySize {
        rows: u16::try_from(row_height).unwrap_or(u16::MAX),
        cols: u16::try_from(col_width).unwrap_or(u16::MAX),
        pixel_width: u16::try_from(pix_width).unwrap_or(u16::MAX),
        pixel_height: u16::try_from(pix_height).unwrap_or(u16::MAX),
    })
}

fn reject_auth() -> Auth {
    Auth::Reject {
        proceed_with_methods: None,
        partial_success: false,
    }
}

async fn finish_session_channel(
    handle: russh::server::Handle,
    channel_id: ChannelId,
    exit_code: u32,
) {
    let _ = handle.exit_status_request(channel_id, exit_code).await;
    let _ = handle.eof(channel_id).await;
    let _ = handle.close(channel_id).await;
}

impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.config.accepts_password(user, password) {
            log::info!("User {user:?} authenticated via password");
            self.pty_allowed = true;
            Ok(Auth::Accept)
        } else {
            log::warn!("Failed password auth for user {user:?}");
            Ok(reject_auth())
        }
    }

    /// Tell the client which configured methods it may try.
    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject {
            proceed_with_methods: Some(self.config.method_set()),
            partial_success: false,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // A certificate probe only carries the certified key, not the CA.
        // When certificate login is enabled, the offer has to proceed so the
        // signed request can reach `auth_openssh_certificate`.
        if self.config.accepts_public_key(offer.public_key) || self.config.allows_certificate() {
            Ok(Auth::Accept)
        } else {
            Ok(reject_auth())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.config.accepts_public_key(key.public_key) {
            log::info!("User {user:?} authenticated via public key");
            self.pty_allowed = true;
            Ok(Auth::Accept)
        } else {
            log::warn!("Failed public key auth for user {user:?}");
            Ok(reject_auth())
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        match self.config.reject_certificate_reason(user, certificate) {
            None => {
                log::info!(
                    "User {user:?} authenticated via certificate key ID {:?}",
                    certificate.key_id()
                );
                self.pty_allowed = self.config.certificate_allows_pty(certificate);
                Ok(Auth::Accept)
            }
            Some(reason) => {
                log::warn!("Failed certificate auth for user {user:?}: {reason}");
                Ok(reject_auth())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_channels.insert(channel.id(), channel);
        // Dropping the handle rejects the channel.
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_masters.lock().await.remove(&channel);
        self.requested_ptys.remove(&channel);
        self.pending_channels.remove(&channel);
        Ok(())
    }

    /// Record the client terminal name and size. The PTY is opened in `spawn_pty_session`.
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.pty_allowed {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.requested_ptys.insert(
            channel,
            RequestedPty {
                size: pty_size_from_u32(col_width, row_height, pix_width, pix_height),
                term: term.to_string(),
            },
        );
        session.channel_success(channel)?;
        Ok(())
    }

    /// Resize the PTY when the client's terminal window changes.
    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let size = pty_size_from_u32(col_width, row_height, pix_width, pix_height);
        let master = self.pty_masters.lock().await.get(&channel).cloned();
        if let Some(master) = master {
            // resize is a quick blocking ioctl; run it on a blocking thread.
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(m) = master.lock() {
                    let _ = m.resize(size);
                }
            })
            .await;
        } else if let Some(requested) = self.requested_ptys.get_mut(&channel) {
            requested.size = size;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(channel) = self.take_channel(channel_id, session)? else {
            return Ok(());
        };
        let requested = self.requested_ptys.remove(&channel_id);

        let command = String::from_utf8_lossy(data).into_owned();
        let scp_cmd = scp::parse_scp_command(&command);
        if scp_cmd.is_none() {
            if let Some(requested) = requested {
                log::info!(
                    "exec request on {channel_id:?}: command ({} bytes, pty)",
                    command.len()
                );
                return self
                    .spawn_pty_session(
                        channel_id,
                        channel,
                        Some(requested),
                        Some(&command),
                        session,
                    )
                    .await;
            }
        }
        if scp_cmd.is_some() {
            log::info!("exec request on {channel_id:?}: scp");
        } else {
            log::info!(
                "exec request on {channel_id:?}: command ({} bytes)",
                command.len()
            );
        }

        // Tell the client the exec request itself succeeded.
        session.channel_success(channel_id)?;

        let handle = session.handle();
        tokio::spawn(async move {
            let exit_code = match scp_cmd {
                Some(scp_cmd) => session::run_scp(channel, scp_cmd).await,
                None => session::run_command(channel, &command).await,
            };
            finish_session_channel(handle, channel_id, exit_code).await;
        });

        Ok(())
    }

    /// Handle a subsystem request. Modern OpenSSH clients use the `sftp`
    /// subsystem for `scp` (unless `-O` forces the legacy SCP protocol), so we
    /// run a real SFTP server here. Without this, plain `scp`/`sftp` hang.
    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        log::info!("subsystem request on {channel_id:?}: {name}");

        if name == "sftp" {
            let Some(channel) = self.take_channel(channel_id, session)? else {
                return Ok(());
            };
            self.requested_ptys.remove(&channel_id);

            // Acknowledge the subsystem request, then hand the channel stream
            // to the SFTP server. It runs in its own task; the wrapper maps
            // SSH disconnect errors to EOF so that task exits instead of
            // retrying a reset stream indefinitely.
            session.channel_success(channel_id)?;

            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let handle = session.handle();
            tokio::spawn(async move {
                if let Ok(stream) = done_rx.await {
                    finish_session_channel(handle, channel_id, 0).await;
                    drop(stream);
                }
            });

            let sftp = sftp::SftpSession::default();
            sftp::run(channel.into_stream(), sftp, Some(done_tx)).await;
        } else {
            log::warn!("unsupported subsystem: {name}");
            session.channel_failure(channel_id)?;
        }

        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel_id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.pty_allowed {
            session.channel_failure(channel_id)?;
            return Ok(());
        }
        let Some(channel) = self.take_channel(channel_id, session)? else {
            return Ok(());
        };

        let requested = self.requested_ptys.remove(&channel_id);
        self.spawn_pty_session(channel_id, channel, requested, None, session)
            .await
    }
}

/// Top-level SSH server. Produces a fresh [`ClientHandler`] per connection.
#[derive(Clone)]
pub struct SshServer {
    pub config: Arc<ServerConfig>,
}

impl russh::server::Server for SshServer {
    type Handler = ClientHandler;

    fn new_client(&mut self, peer: Option<std::net::SocketAddr>) -> ClientHandler {
        if let Some(addr) = peer {
            log::info!("New connection from {addr}");
        }
        ClientHandler {
            config: Arc::clone(&self.config),
            pending_channels: HashMap::new(),
            requested_ptys: HashMap::new(),
            pty_masters: Arc::new(Mutex::new(HashMap::new())),
            pty_allowed: false,
        }
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        match &error {
            russh::Error::IO(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                log::debug!("Client disconnected: {error:?}");
            }
            _ => log::warn!("Session error: {error:?}"),
        }
    }
}
