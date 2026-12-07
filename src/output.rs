//! Rendering results as a table, JSON or CSV.

use std::io::Write;

use anyhow::Result;
use comfy_table::{Cell, Color, ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};

use crate::probe::{ProbeResult, Status};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Format {
    Table,
    Json,
    Csv,
}

pub fn render(results: &[ProbeResult], format: Format, out: &mut impl Write) -> Result<()> {
    match format {
        Format::Table => table(results, out),
        Format::Json => {
            serde_json::to_writer_pretty(&mut *out, results)?;
            writeln!(out)?;
            Ok(())
        }
        Format::Csv => {
            let mut w = csv::Writer::from_writer(out);
            for r in results {
                w.serialize(r)?;
            }
            w.flush()?;
            Ok(())
        }
    }
}

fn table(results: &[ProbeResult], out: &mut impl Write) -> Result<()> {
    let mut t = Table::new();
    t.load_style(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header([
            "SERVER",
            "USER",
            "KEY TYPE",
            "FINGERPRINT",
            "COMMENT",
            "RESULT",
            "DETAIL",
            "HOST KEY",
        ]);
    for r in results {
        let (text, color) = match r.status {
            Status::Accepted => ("ACCEPTED", Color::Red),
            Status::Rejected => ("rejected", Color::Green),
            Status::Error => ("ERROR", Color::Yellow),
        };
        t.add_row(vec![
            Cell::new(&r.server),
            Cell::new(&r.user),
            Cell::new(&r.key_type),
            Cell::new(&r.key_fingerprint),
            Cell::new(&r.key_comment),
            Cell::new(text).fg(color),
            Cell::new(&r.detail),
            Cell::new(&r.host_key_type),
        ]);
    }
    writeln!(out, "{t}")?;
    Ok(())
}

/// One-line summary for stderr.
pub fn summary(results: &[ProbeResult]) -> String {
    let count = |s| results.iter().filter(|r| r.status == s).count();
    let mut p256_hosts: Vec<&str> = results
        .iter()
        .filter(|r| r.host_key_type.starts_with("ecdsa-sha2-nistp256"))
        .map(|r| r.server.as_str())
        .collect();
    p256_hosts.dedup();
    let mut s = format!(
        "{} probes: {} accepted, {} rejected, {} errors",
        results.len(),
        count(Status::Accepted),
        count(Status::Rejected),
        count(Status::Error),
    );
    if !p256_hosts.is_empty() {
        s.push_str(&format!(
            "\nnote: these servers presented a P-256 host key: {}",
            p256_hosts.join(", ")
        ));
    }
    s
}
