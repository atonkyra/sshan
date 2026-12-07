# sshan

Checks which SSH public keys servers would accept for which users, without logging in and without any private key.

It was written to find out where `ecdsa-sha2-nistp256` (P-256) keys still give access, but it works for any key type.

## How it works

For each (server, user, key), sshan sends a `publickey` userauth request **without a signature** (RFC 4252 §7). The server replies in one of two ways:
- `SSH_MSG_USERAUTH_PK_OK` if it would accept the key for that user → **ACCEPTED**
- `SSH_MSG_USERAUTH_FAILURE` otherwise → **rejected**

This covers `authorized_keys`, `AuthorizedKeysCommand` and the like. sshan is built on [russh](https://crates.io/crates/russh) with the `ring` crypto backend. It doesn't need OpenSSL, cmake or the ssh binary.

## Usage

```
cargo build --release
./target/release/sshan --user alice,deploy --keys keys.pub --server web1,db1:2222 [--format table|json|csv]
./target/release/sshan -u alice -k keys.pub -S servers.txt
```

`--user`/`-u` gives the usernames to test. Repeat the option (`-u alice -u bob`) or separate names with commas (`-u alice,bob`).

`--keys`/`-k` is a file in `authorized_keys` format, or `-` to read it from stdin (e.g. `cat *.pub | sshan -k - …`). Every key in it is tested for every user. Option prefixes (`from="…",no-pty …`), comments, and blank lines are allowed, so you can point it at an existing `authorized_keys` file or concatenate `.pub` files:

```
# keys to look for
ecdsa-sha2-nistp256 AAAAE2VjZHNh... alice@laptop
from="10.0.0.0/8" ssh-ed25519 AAAAC3NzaC1lZDI1... ci
```

Servers are given with `--server`/`-s` as `host`, `host:port`, or `[ipv6]:port`. Repeat the option or separate servers with commas. You can also use `--servers-file`/`-S`, a file with one server per line. Both can be combined; duplicates are probed once.

Useful options:

| Option | Meaning |
|---|---|
| `--concurrency N` | servers probed in parallel (default 32); probes on one server run one after another |
| `--probes-per-conn N` | probes per connection (default 5); lowered automatically if a server's MaxAuthTries is lower |
| `--drop-retries N`, `--drop-backoff S` | wait and retry when a server drops connections (see below) |
| `--strict-host-keys [--known-hosts F]` | refuse servers whose host key isn't in known_hosts (by default any host key is accepted and recorded, since probes carry no secrets) |

Exit status:
- `0`: no key accepted
- `1`: at least one key accepted
- `2`: usage or input error
- `3`: nothing accepted, but some probes failed

The table also shows each server's host key type. The summary flags servers that present a P-256 host key.

## Caveats

- **Probes show up in auth logs** as failed publickey attempts and may trip fail2ban or similar. Allow-list the scanning host.
- **OpenSSH ≥ 9.8 `PerSourcePenalties`**: each connection that ends without authenticating adds 5s of penalty to the source address. From 15s on, sshd drops new connections from it for a while. sshan detects the drops, then waits and retries with exponential backoff (15s, 30s, …). For large scans, put the scanner in `PerSourcePenaltyExemptList`.
- **"rejected" means not usable from the scanning host.** That covers:
  - keys disabled through `PubkeyAcceptedAlgorithms`
  - `from=` restrictions that exclude the scanner, so the key may still work from elsewhere
  - users that don't exist
- Only scan servers you're authorized to audit.

## Tests

```
cargo test                 # unit tests
cargo build && tests/e2e.sh  # end-to-end, needs sshd + ssh-keygen; no root
```

`tests/e2e.sh` starts an unprivileged OpenSSH sshd on 127.0.0.1:22022 with throwaway keys. It then checks:
- accepted and rejected results per user, and the exit codes
- keys read from stdin
- unreachable servers
- reconnecting when there are more keys than MaxAuthTries allows
- combining `--server` with `--servers-file`
- strict host-key checking

CI (`.github/workflows/ci.yml`) runs formatting, clippy, the unit tests, a release build, and the end-to-end test on every push and pull request.

## Releases

Prebuilt binaries for Linux (static musl), Windows and macOS on x86_64 and arm64 are on the GitHub Releases page, with a `SHA256SUMS` file.

To cut a release, bump `version` in `Cargo.toml`, commit, then tag and push:

```
git tag v0.2.0 && git push origin v0.2.0
```

`.github/workflows/release.yml` checks that the tag matches `Cargo.toml`, builds all six targets, and publishes the release.

The macOS binaries are not notarized. If macOS blocks one downloaded through a browser, run `xattr -d com.apple.quarantine sshan`.

## License

MIT, see [LICENSE](LICENSE).
