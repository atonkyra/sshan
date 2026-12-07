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
    /// Usernames to test; repeat the option or separate with commas
    #[arg(
        short,
        long = "user",
        value_name = "USER",
        value_delimiter = ',',
        required = true
    )]
    users: Vec<String>,

    /// authorized_keys-style file with the public keys to test; `-` reads stdin
    #[arg(short, long)]
    keys: PathBuf,

    /// Server to probe as `host`, `host:port` or `[ipv6]:port`; repeat the option or
    /// separate with commas
    #[arg(
        short,
        long = "server",
        value_name = "HOST[:PORT]",
        value_delimiter = ',',
        required_unless_present = "servers_file"
    )]
    servers: Vec<String>,

    /// File with one server per line, in the same formats as --server
    #[arg(short = 'S', long, value_name = "FILE")]
    servers_file: Option<PathBuf>,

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

async fn run(cli: Cli) -> Result<ExitCode> {
    let read = |p: &PathBuf| {
        if p.as_os_str() == "-" {
            std::io::read_to_string(std::io::stdin()).context("reading stdin")
        } else {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
        }
    };
    let keys_name = if cli.keys.as_os_str() == "-" {
        "stdin".to_string()
    } else {
        cli.keys.display().to_string()
    };
    let users = input::parse_users(&cli.users)?;
    let keys = input::parse_authorized_keys(&read(&cli.keys)?)
        .with_context(|| format!("parsing {keys_name}"))?;
    let mut servers = Vec::new();
    for s in &cli.servers {
        servers.push(input::parse_server(s.trim(), cli.port).context("--server")?);
    }
    if let Some(path) = &cli.servers_file {
        servers.extend(
            input::parse_servers(&read(path)?, cli.port)
                .with_context(|| format!("parsing {}", path.display()))?,
        );
    }
    let mut seen = std::collections::HashSet::new();
    servers.retain(|s| seen.insert(s.clone()));
    if keys.is_empty() {
        bail!("no keys in {keys_name}");
    }
    if servers.is_empty() {
        bail!("no servers given");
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
    let total = servers.len() * users.len() * keys.len();
    eprintln!(
        "probing {} servers × {} users × {} keys = {total} probes",
        servers.len(),
        users.len(),
        keys.len()
    );
    let (users, keys) = (Arc::new(users), Arc::new(keys));

    let sem = Arc::new(Semaphore::new(cli.concurrency));
    let tasks: Vec<_> = servers
        .into_iter()
        .map(|server| {
            let (sem, users, keys, opts) = (sem.clone(), users.clone(), keys.clone(), opts.clone());
            tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.unwrap();
                probe::probe_server(&server, &users, &keys, &opts).await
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
