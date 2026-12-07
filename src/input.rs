//! Parsing of the keys file and the servers file.

use anyhow::{Context, Result, bail};
use russh::keys::PublicKey;

/// One `<username> <authorized_keys-style public key>` line.
#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub user: String,
    pub key: PublicKey,
}

/// A server to probe.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Parse the keys file: `<username> <key-type> <base64> [comment]` per line.
pub fn parse_keys(text: &str) -> Result<Vec<KeyEntry>> {
    content_lines(text)
        .map(|(n, line)| {
            let (user, key) = line
                .split_once(char::is_whitespace)
                .with_context(|| format!("line {n}: expected `<username> <public key>`"))?;
            let key = PublicKey::from_openssh(key.trim())
                .with_context(|| format!("line {n}: invalid public key for user {user:?}"))?;
            Ok(KeyEntry {
                user: user.to_string(),
                key,
            })
        })
        .collect()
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

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn keys_ok() {
        let text = format!("# comment\n\nalice {ED} alice@laptop\n  bob   {ED}\n");
        let keys = parse_keys(&text).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].user, "alice");
        assert_eq!(keys[0].key.comment().to_string(), "alice@laptop");
        assert_eq!(keys[1].user, "bob");
    }

    #[test]
    fn keys_errors_have_line_numbers() {
        let err = parse_keys("alice\n").unwrap_err();
        assert!(format!("{err:#}").contains("line 1"));
        let err = parse_keys(&format!("alice {ED}\nbob ssh-ed25519 notbase64\n")).unwrap_err();
        assert!(format!("{err:#}").contains("line 2"));
    }

    #[test]
    fn servers() {
        let s = |x| parse_server(x, 22).unwrap();
        assert_eq!(s("host").port, 22);
        assert_eq!(s("host:2222"), Server { host: "host".into(), port: 2222 });
        assert_eq!(s("[::1]:2200"), Server { host: "::1".into(), port: 2200 });
        assert_eq!(s("[::1]"), Server { host: "::1".into(), port: 22 });
        assert_eq!(s("fe80::1"), Server { host: "fe80::1".into(), port: 22 });
        assert_eq!(s("[::1]:2200").label(), "[::1]:2200");
        assert!(parse_server("host:abc", 22).is_err());
        assert!(parse_server("[::1", 22).is_err());
        assert!(parse_server("[::1]x", 22).is_err());
        assert!(parse_server(":22", 22).is_err());
    }
}
