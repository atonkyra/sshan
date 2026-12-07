//! Parsing of the keys file and the servers file.

use anyhow::{Context, Result, bail};
use russh::keys::PublicKey;
use russh::keys::ssh_key::authorized_keys;

/// A server to probe.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    /// `host:port`, with IPv6 hosts in brackets.
    pub fn label(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Lines that are neither blank nor `#` comments, with 1-based line numbers.
fn content_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// Parse an authorized_keys file: `[options] <key-type> <base64> [comment]` per line.
/// Duplicate keys (same key material, e.g. with different options) are kept once.
pub fn parse_authorized_keys(text: &str) -> Result<Vec<PublicKey>> {
    let mut keys: Vec<PublicKey> = Vec::new();
    for (n, line) in content_lines(text) {
        let entry: authorized_keys::Entry = line
            .parse()
            .with_context(|| format!("line {n}: invalid authorized_keys entry"))?;
        let key = entry.public_key();
        if !keys.iter().any(|k| k.key_data() == key.key_data()) {
            keys.push(key.clone());
        }
    }
    Ok(keys)
}

/// Validate and de-duplicate usernames, keeping their order.
pub fn parse_users(raw: &[String]) -> Result<Vec<String>> {
    let mut users: Vec<String> = Vec::new();
    for u in raw.iter().map(|u| u.trim()) {
        if u.is_empty() || u.contains(|c: char| c.is_whitespace() || c.is_control()) {
            bail!("invalid username {u:?}");
        }
        if !users.iter().any(|x| x == u) {
            users.push(u.to_string());
        }
    }
    Ok(users)
}

/// Parse the servers file: `host`, `host:port` or `[ipv6]:port` per line.
pub fn parse_servers(text: &str, default_port: u16) -> Result<Vec<Server>> {
    content_lines(text)
        .map(|(n, line)| parse_server(line, default_port).with_context(|| format!("line {n}")))
        .collect()
}

pub fn parse_server(s: &str, default_port: u16) -> Result<Server> {
    let parse_port = |p: &str| -> Result<u16> {
        p.parse()
            .with_context(|| format!("invalid port {p:?} in {s:?}"))
    };
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .with_context(|| format!("missing `]` in {s:?}"))?;
        let port = match after {
            "" => default_port,
            p => parse_port(
                p.strip_prefix(':')
                    .with_context(|| format!("unexpected text after `]` in {s:?}"))?,
            )?,
        };
        (host, port)
    } else {
        match s.matches(':').count() {
            0 => (s, default_port),
            1 => {
                let (h, p) = s.split_once(':').unwrap();
                (h, parse_port(p)?)
            }
            // Bare IPv6 address without brackets: no port.
            _ => (s, default_port),
        }
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        bail!("invalid host in {s:?}");
    }
    Ok(Server {
        host: host.to_string(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn authorized_keys_ok() {
        let text = format!(
            "# comment\n\n{ED} alice@laptop\nfrom=\"10.0.0.0/8\",no-pty {ED} same key again\n"
        );
        let keys = parse_authorized_keys(&text).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment().to_string(), "alice@laptop");
    }

    #[test]
    fn authorized_keys_errors_have_line_numbers() {
        let err = parse_authorized_keys(&format!("{ED}\n\nssh-ed25519 notbase64\n")).unwrap_err();
        assert!(format!("{err:#}").contains("line 3"), "{err:#}");
    }

    #[test]
    fn users() {
        let raw = ["alice", " bob ", "alice"].map(String::from);
        assert_eq!(parse_users(&raw).unwrap(), ["alice", "bob"]);
        assert!(parse_users(&["".into()]).is_err());
        assert!(parse_users(&["a b".into()]).is_err());
    }

    #[test]
    fn servers() {
        let s = |x| parse_server(x, 22).unwrap();
        assert_eq!(s("host").port, 22);
        assert_eq!(
            s("host:2222"),
            Server {
                host: "host".into(),
                port: 2222
            }
        );
        assert_eq!(
            s("[::1]:2200"),
            Server {
                host: "::1".into(),
                port: 2200
            }
        );
        assert_eq!(
            s("[::1]"),
            Server {
                host: "::1".into(),
                port: 22
            }
        );
        assert_eq!(
            s("fe80::1"),
            Server {
                host: "fe80::1".into(),
                port: 22
            }
        );
        assert_eq!(s("[::1]:2200").label(), "[::1]:2200");
        assert!(parse_server("host:abc", 22).is_err());
        assert!(parse_server("[::1", 22).is_err());
        assert!(parse_server("[::1]x", 22).is_err());
        assert!(parse_server(":22", 22).is_err());
    }
}
