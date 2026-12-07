//! Asking an SSH server whether it would accept a public key, without a private key.
//!
//! RFC 4252 §7 lets a client send a `publickey` userauth request without a
//! signature. The server answers `SSH_MSG_USERAUTH_PK_OK` if the key would be
//! accepted for that user, and `SSH_MSG_USERAUTH_FAILURE` otherwise.
//!
//! russh's future-based publickey auth sends this probe, and only calls the
//! [`Signer`] after PK_OK arrives. Our signer never signs: being called is the
//! answer. russh then abandons the attempt and the connection stays usable for
//! the next probe.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::client::AuthResult;
use russh::keys::agent::AgentIdentity;
use russh::keys::{Algorithm, HashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{MethodKind, Signer};
use serde::Serialize;

use crate::input::Server;

#[derive(Debug, Clone)]
pub struct Options {
    pub timeout: Duration,
    /// Probes sent on one connection before reconnecting, to stay under MaxAuthTries.
    pub probes_per_conn: usize,
    /// If set, the host key must be in this known_hosts file.
    pub strict_known_hosts: Option<PathBuf>,
    /// How often to retry a connection the server dropped before the SSH
    /// handshake (OpenSSH PerSourcePenalties, MaxStartups).
    pub drop_retries: u32,
    /// First wait before such a retry; doubles on each attempt.
    pub drop_backoff: Duration,
}

const PENALTY_HINT: &str = "server dropped the connection; likely OpenSSH PerSourcePenalties \
     or MaxStartups (add the scanner to PerSourcePenaltyExemptList, or raise --drop-retries)";

struct ConnectError {
    msg: String,
    /// Dropped before or during the handshake: worth retrying after a pause.
    dropped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Accepted,
    Rejected,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub server: String,
    pub user: String,
    pub key_type: String,
    pub key_fingerprint: String,
    pub key_comment: String,
    pub status: Status,
    pub detail: String,
    pub host_key_type: String,
    pub host_key_fingerprint: String,
}

#[derive(Debug, Clone, Default)]
struct HostKeyInfo {
    key_type: String,
    fingerprint: String,
}

struct ProbeHandler {
    host: String,
    port: u16,
    strict_known_hosts: Option<PathBuf>,
    host_key: Arc<Mutex<Option<HostKeyInfo>>>,
    rejection: Arc<Mutex<Option<String>>>,
}

impl client::Handler for ProbeHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key: PublicKey = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                PublicKey::new(cert.public_key().clone(), "")
            }
        };
        let key_type = match server_key {
            PublicKeyOrCertificate::Certificate(cert) => {
                format!("{} (cert)", cert.algorithm().as_str())
            }
            _ => key.algorithm().as_str().to_string(),
        };
        *self.host_key.lock().unwrap() = Some(HostKeyInfo {
            key_type,
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        });

        // Probes carry no secrets, so by default any host key is accepted
        // and recorded. Strict mode refuses unknown or changed host keys.
        let Some(path) = &self.strict_known_hosts else {
            return Ok(true);
        };
        let verdict = russh::keys::check_known_hosts_path(&self.host, self.port, &key, path);
        let reason = match verdict {
            Ok(true) => return Ok(true),
            Ok(false) => "host key not in known_hosts".to_string(),
            Err(russh::keys::Error::KeyChanged { line }) => {
                format!("HOST KEY CHANGED (known_hosts line {line})")
            }
            Err(e) => format!("known_hosts check failed: {e}"),
        };
        *self.rejection.lock().unwrap() = Some(reason);
        Ok(false)
    }
}

/// Signer that never signs: being asked to sign means the server sent PK_OK.
struct ProbeSigner;

#[derive(Debug)]
enum SignOutcome {
    PkOk,
    ConnectionLost,
}

impl From<russh::SendError> for SignOutcome {
    fn from(_: russh::SendError) -> Self {
        SignOutcome::ConnectionLost
    }
}

impl Signer for ProbeSigner {
    type Error = SignOutcome;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        _hash_alg: Option<HashAlg>,
        _to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        Err(SignOutcome::PkOk)
    }
}

struct Conn {
    handle: client::Handle<ProbeHandler>,
    probes: usize,
    /// Signature hash to name for RSA keys, looked up when first needed.
    rsa_hash: Option<Option<HashAlg>>,
}

async fn connect(
    server: &Server,
    opts: &Options,
    host_key: &Arc<Mutex<Option<HostKeyInfo>>>,
) -> Result<Conn, ConnectError> {
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(opts.timeout * 3),
        nodelay: true,
        ..Default::default()
    });
    let rejection = Arc::new(Mutex::new(None));
    let handler = ProbeHandler {
        host: server.host.clone(),
        port: server.port,
        strict_known_hosts: opts.strict_known_hosts.clone(),
        host_key: host_key.clone(),
        rejection: rejection.clone(),
    };
    let fut = client::connect(config, (server.host.as_str(), server.port), handler);
    match tokio::time::timeout(opts.timeout, fut).await {
        Ok(Ok(handle)) => Ok(Conn {
            handle,
            probes: 0,
            rsa_hash: None,
        }),
        Ok(Err(e)) => {
            if let Some(msg) = rejection.lock().unwrap().take() {
                return Err(ConnectError {
                    msg,
                    dropped: false,
                });
            }
            let dropped = match &e {
                russh::Error::Disconnect | russh::Error::HUP => true,
                russh::Error::IO(io) => matches!(
                    io.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                ),
                _ => false,
            };
            let msg = if dropped {
                PENALTY_HINT.to_string()
            } else {
                format!("connect: {e}")
            };
            Err(ConnectError { msg, dropped })
        }
        Err(_) => Err(ConnectError {
            msg: "connect timed out".into(),
            dropped: false,
        }),
    }
}

/// [`connect`], waiting and retrying when the server drops us before the handshake.
async fn connect_with_backoff(
    server: &Server,
    opts: &Options,
    host_key: &Arc<Mutex<Option<HostKeyInfo>>>,
) -> Result<Conn, String> {
    let mut wait = opts.drop_backoff;
    for attempt in 0.. {
        match connect(server, opts, host_key).await {
            Ok(c) => return Ok(c),
            Err(e) if e.dropped && attempt < opts.drop_retries => {
                eprintln!(
                    "{}: connection dropped, retrying in {}s ({}/{})",
                    server.label(),
                    wait.as_secs(),
                    attempt + 1,
                    opts.drop_retries
                );
                tokio::time::sleep(wait).await;
                wait *= 2;
            }
            Err(e) => return Err(e.msg),
        }
    }
    unreachable!()
}

enum Outcome {
    Done(Status, String),
    /// The connection went away mid-probe (e.g. MaxAuthTries): retry on a new one.
    Retry(String),
}

async fn probe_one(conn: &mut Conn, user: &str, key: &PublicKey, opts: &Options) -> Outcome {
    let hash_alg = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
        if conn.rsa_hash.is_none() {
            // Older servers don't send server-sig-algs; fall back to ssh-rsa there,
            // as the OpenSSH client does.
            let best = tokio::time::timeout(opts.timeout, conn.handle.best_supported_rsa_hash())
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten()
                .unwrap_or(None);
            conn.rsa_hash = Some(best);
        }
        conn.rsa_hash.unwrap()
    } else {
        None
    };

    conn.probes += 1;
    let mut signer = ProbeSigner;
    let fut = conn
        .handle
        .authenticate_publickey_with(user, key.clone(), hash_alg, &mut signer);
    match tokio::time::timeout(opts.timeout, fut).await {
        Err(_) => Outcome::Retry("probe timed out".into()),
        Ok(Err(SignOutcome::PkOk)) => Outcome::Done(Status::Accepted, String::new()),
        Ok(Err(SignOutcome::ConnectionLost)) => Outcome::Retry("connection lost".into()),
        Ok(Ok(AuthResult::Success)) => Outcome::Done(
            Status::Error,
            "server granted access without any signature".into(),
        ),
        Ok(Ok(AuthResult::Failure {
            remaining_methods,
            partial_success,
        })) => {
            // russh reports a closed connection as a failure with no methods;
            // a real FAILURE message always lists some.
            if remaining_methods.is_empty() || conn.handle.is_closed() {
                Outcome::Retry("connection closed by server".into())
            } else if partial_success {
                Outcome::Done(
                    Status::Accepted,
                    "partial success: another factor is required".into(),
                )
            } else if !remaining_methods.contains(&MethodKind::PublicKey) {
                Outcome::Done(Status::Error, "publickey auth not offered".into())
            } else {
                Outcome::Done(Status::Rejected, String::new())
            }
        }
    }
}

/// Probe every key for every user against one server, one user at a time.
pub async fn probe_server(
    server: &Server,
    users: &[String],
    keys: &[PublicKey],
    opts: &Options,
) -> Vec<ProbeResult> {
    let label = server.label();
    let host_key = Arc::new(Mutex::new(None::<HostKeyInfo>));
    let mut raw: Vec<(&str, &PublicKey, Status, String)> = Vec::new();
    // Lowered when the server cuts a connection short (MaxAuthTries below our limit).
    let mut limit = opts.probes_per_conn;

    'users: for (ui, user) in users.iter().enumerate() {
        let mut conn: Option<Conn> = None;
        let mut i = 0;
        let mut retried = false;
        while i < keys.len() {
            let needs_new = match &conn {
                None => true,
                Some(c) => c.probes >= limit || c.handle.is_closed(),
            };
            if needs_new {
                if let Some(old) = conn.take() {
                    disconnect(old).await;
                }
                match connect_with_backoff(server, opts, &host_key).await {
                    Ok(c) => conn = Some(c),
                    Err(e) => {
                        // The server is unreachable (or its host key refused):
                        // every remaining probe on it fails the same way.
                        for (uj, u) in users.iter().enumerate().skip(ui) {
                            let start = if uj == ui { i } else { 0 };
                            for k in &keys[start..] {
                                raw.push((u, k, Status::Error, e.clone()));
                            }
                        }
                        break 'users;
                    }
                }
            }
            let c = conn.as_mut().unwrap();
            match probe_one(c, user, &keys[i], opts).await {
                Outcome::Done(status, detail) => {
                    raw.push((user, &keys[i], status, detail));
                }
                Outcome::Retry(why) => {
                    // Probes the server took before closing; the failed one doesn't count.
                    let served = c.probes - 1;
                    if served > 0 && served < limit {
                        limit = served;
                    }
                    conn = None;
                    if !retried {
                        retried = true;
                        continue;
                    }
                    raw.push((user, &keys[i], Status::Error, why));
                }
            }
            retried = false;
            i += 1;
        }
        if let Some(c) = conn {
            disconnect(c).await;
        }
    }

    let hk = host_key.lock().unwrap().clone().unwrap_or_default();
    raw.into_iter()
        .map(|(user, key, status, detail)| ProbeResult {
            server: label.clone(),
            user: user.to_string(),
            key_type: key.algorithm().as_str().to_string(),
            key_fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            key_comment: key.comment().to_string(),
            status,
            detail,
            host_key_type: hk.key_type.clone(),
            host_key_fingerprint: hk.fingerprint.clone(),
        })
        .collect()
}

async fn disconnect(conn: Conn) {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        conn.handle
            .disconnect(russh::Disconnect::ByApplication, "", "en"),
    )
    .await;
}
