mod input;
mod output;
mod probe;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use tokio::sync::Semaphore;

use input::KeyEntry;
use output::Format;
use probe::{Options, Status};

/// Check which SSH public keys servers would accept for which users.
///
/// For each (server, user, key) sshan sends an unsigned `publickey` auth
/// request (RFC 4252 §7). The server says whether it would accept the key
/// without anyone logging in, and no private key is needed.
///
/// Caveats:
///   * Every probe shows up in the server's auth log as a failed publickey
///     attempt, and may trigger fail2ban or similar. Allow-list the scanning host.
///   * "rejected" also covers keys refused because of PubkeyAcceptedAlgorithms,
///     `from=` restrictions that exclude the scanning host, or unknown users. The
///     key is not usable *from here*, but may still be usable from elsewhere.
///   * OpenSSH >= 9.8 penalizes sources with repeated failed logins
///     (PerSourcePenalties) and then drops their connections for a while. sshan
///     waits and retries, but scans are much faster with the scanning host listed
///     in PerSourcePenaltyExemptList.
///   * Only scan servers you are authorized to audit.
///
/// Exit status: 0 = no key accepted, 1 = at least one key accepted,
/// 2 = usage or input error, 3 = no key accepted but some probes failed.
#[derive(Parser, Debug)]
#[command(version, verbatim_doc_comment)]
struct Cli {
    /// File with one `<username> <key-type> <base64> [comment]` per line
    #[arg(short, long)]
    keys: PathBuf,

    /// File with one `host`, `host:port` or `[ipv6]:port` per line
    #[arg(short, long)]
    servers: PathBuf,

    /// Output format
    #[arg(short, long, value_enum, default_value = "table")]
    format: Format,

    /// Servers probed in parallel
    #[arg(short, long, default_value_t = 32)]
    concurrency: usize,

    /// Timeout in seconds for connecting and for each probe
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,

    /// Default SSH port
    #[arg(short, long, default_value_t = 22)]
    port: u16,

    /// Probe every key against every user, not only the listed pairs
    #[arg(long)]
    cross: bool,

    /// Probes per connection before reconnecting (keep below the server's MaxAuthTries)
    #[arg(long, default_value_t = 5)]
    probes_per_conn: usize,

    /// Retries when a server drops connections before the handshake
    /// (OpenSSH >= 9.8 PerSourcePenalties temporarily refuses sources with failed logins)
    #[arg(long, default_value_t = 4)]
    drop_retries: u32,

    /// Seconds to wait before the first such retry; doubles each time
    #[arg(long, default_value_t = 15)]
    drop_backoff: u64,

    /// Refuse servers whose host key is not in known_hosts
    #[arg(long)]
    strict_host_keys: bool,

    /// known_hosts file for --strict-host-keys [default: ~/.ssh/known_hosts]
    #[arg(long, requires = "strict_host_keys")]
    known_hosts: Option<PathBuf>,
}

/// Group the probes by user, keeping file order, and drop duplicates.
fn build_jobs(entries: &[KeyEntry], cross: bool) -> Vec<(String, Vec<KeyEntry>)> {
    let mut jobs: Vec<(String, Vec<KeyEntry>)> = Vec::new();
    let mut add = |user: &str, e: &KeyEntry| {
        let idx = match jobs.iter().position(|(u, _)| u == user) {
            Some(i) => i,
            None => {
                jobs.push((user.to_string(), Vec::new()));
                jobs.len() - 1
            }
        };
        let keys = &mut jobs[idx].1;
        if !keys.iter().any(|k| k.key.key_data() == e.key.key_data()) {
            keys.push(e.clone());
        }
    };
    if cross {
        let mut users: Vec<&str> = Vec::new();
        for e in entries {
            if !users.contains(&e.user.as_str()) {
                users.push(&e.user);
            }
        }
        for u in &users {
            for e in entries {
                add(u, e);
            }
        }
    } else {
        for e in entries {
            add(&e.user, e);
        }
    }
    jobs
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let read = |p: &PathBuf| {
        std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
    };
    let entries = input::parse_keys(&read(&cli.keys)?)
        .with_context(|| format!("parsing {}", cli.keys.display()))?;
    let servers = input::parse_servers(&read(&cli.servers)?, cli.port)
        .with_context(|| format!("parsing {}", cli.servers.display()))?;
    if entries.is_empty() {
        bail!("no keys in {}", cli.keys.display());
    }
    if servers.is_empty() {
        bail!("no servers in {}", cli.servers.display());
    }
    if cli.probes_per_conn == 0 || cli.concurrency == 0 {
        bail!("--probes-per-conn and --concurrency must be at least 1");
    }

    let strict_known_hosts = if cli.strict_host_keys {
        Some(match cli.known_hosts {
            Some(p) => p,
            None => std::env::home_dir()
                .context("no home directory; pass --known-hosts")?
                .join(".ssh/known_hosts"),
        })
    } else {
        None
    };
    let opts = Arc::new(Options {
        timeout: Duration::from_secs(cli.timeout),
        probes_per_conn: cli.probes_per_conn,
        strict_known_hosts,
        drop_retries: cli.drop_retries,
        drop_backoff: Duration::from_secs(cli.drop_backoff),
    });
    let jobs = Arc::new(build_jobs(&entries, cli.cross));
    let total: usize = jobs.iter().map(|(_, k)| k.len()).sum::<usize>() * servers.len();
    eprintln!(
        "probing {} servers × {} (user, key) pairs = {total} probes",
        servers.len(),
        total / servers.len()
    );

    let sem = Arc::new(Semaphore::new(cli.concurrency));
    let tasks: Vec<_> = servers
        .into_iter()
        .map(|server| {
            let (sem, jobs, opts) = (sem.clone(), jobs.clone(), opts.clone());
            tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.unwrap();
                probe::probe_server(&server, &jobs, &opts).await
            })
        })
        .collect();
    let mut results = Vec::with_capacity(total);
    for t in tasks {
        results.extend(t.await.context("probe task panicked")?);
    }

    output::render(&results, cli.format, &mut std::io::stdout().lock())?;
    eprintln!("{}", output::summary(&results));

    let any = |s| results.iter().any(|r| r.status == s);
    Ok(if any(Status::Accepted) {
        ExitCode::from(1)
    } else if any(Status::Error) {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    const B: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFX4/OgeyOjAFO3qzTjQBDZmPLo3IO7f11pfr0oJkurjGcj4XhRgaESH5pV7zrMIPtsSovyEd/SrJ58iXr3sbWk=";

    fn entries() -> Vec<KeyEntry> {
        input::parse_keys(&format!("alice {A}\nbob {B}\nalice {A} dup\n")).unwrap()
    }

    #[test]
    fn jobs_pairs() {
        let j = build_jobs(&entries(), false);
        assert_eq!(j.len(), 2);
        assert_eq!((j[0].0.as_str(), j[0].1.len()), ("alice", 1));
        assert_eq!((j[1].0.as_str(), j[1].1.len()), ("bob", 1));
    }

    #[test]
    fn jobs_cross() {
        let j = build_jobs(&entries(), true);
        assert_eq!(j.len(), 2);
        assert!(j.iter().all(|(_, k)| k.len() == 2));
    }
}
