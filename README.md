<h1 align="center">🛡️ guardkit</h1>
<p align="center">
  <img src="https://img.shields.io/badge/Rust-DEA584?style=for-the-badge&logo=rust&logoColor=black" />
  <img src="https://img.shields.io/badge/Blue_Team-1F6FEB?style=for-the-badge&logo=hackthebox&logoColor=white" />
  <img src="https://img.shields.io/badge/dependencies-0-B6FF3B?style=for-the-badge" />
  <img src="https://img.shields.io/badge/tests-24_passing-3DDC84?style=for-the-badge" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" />
</p>
<p align="center">
  <a href="https://github.com/Bahut/guardkit/actions/workflows/ci.yml"><img src="https://github.com/Bahut/guardkit/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
</p>
<p align="center">A <b>zero-dependency defensive security toolkit</b> written in Rust: file integrity monitoring, SSH brute-force detection, password strength checking and a from-scratch SHA-256.</p>

Built as a learning project while I study cybersecurity (blue team side) and Rust. It uses only the standard library, so you can read every line of how it works.

> ⚠️ Educational project. For production security work use audited tools and crates. Only run guardkit on systems and logs you own or are authorised to inspect.

## Install

```bash
git clone https://github.com/Bahut/guardkit
cd guardkit
cargo install --path .
```

## What it does

| Command | Security concept | Example |
|---|---|---|
| `hash` | Cryptographic hashing (SHA-256, FIPS 180-4, written from the spec) | `guardkit hash file.iso` |
| `baseline` / `verify` | **File Integrity Monitoring** (like a mini Tripwire/AIDE): detect tampered, added or deleted files | `guardkit verify /etc/nginx nginx.baseline` |
| `logscan` | **Detection engineering**: find SSH brute-force sources in `auth.log` | `guardkit logscan /var/log/auth.log 10` |
| `password` | Entropy, common-password and pattern checks, offline cracking time estimate | `echo 'secret' \| guardkit password` |

### Sample output

```text
$ guardkit verify /etc/nginx nginx.baseline
CHANGES DETECTED
  modified  conf.d/site.conf
  added     conf.d/backdoor.conf
  removed   ssl/old.pem

$ guardkit logscan auth.log
1 suspicious IP(s) with 5+ failed logins:
  203.0.113.9        6 failures  users: root, admin, test
Consider: fail2ban, key-only SSH auth, a non-default port, or blocking these IPs.

$ echo 'password' | guardkit password
Entropy: ~10 bits   Rating: very weak
  ! appears in lists of very common passwords
```

`verify` and `logscan` exit with code `1` when they find something, so they work in cron jobs and CI.

## Design notes

- **SHA-256 verified against the official test vectors** (empty string, `abc`, the two-block NIST message, one million `a`) and cross-checked with `sha256sum`. It streams files in 64 KiB chunks, so large files do not need to fit in memory.
- **File monitor never follows symlinks**, which avoids loops and escaping the target directory.
- **Baseline format is `sha256sum` compatible**: `<hash>  <path>`.
- **The password is read from stdin, never from an argument**, so it does not land in shell history or the process list, and it is never printed or stored.
- Password scoring is an **estimate**: passphrases made of dictionary words are overestimated, because a real attacker guesses words rather than letters.

## What this project practises (Rust)

Modules and a library crate, custom error type with `From<io::Error>` and the `?` operator, iterators, `BTreeMap`/`BTreeSet`, slice patterns and `let ... else`, streaming I/O, wrapping integer arithmetic for the hash, and 24 unit tests plus `clippy -D warnings` and `rustfmt` in CI.

## Project layout

```text
src/
  main.rs      CLI and exit codes
  sha256.rs    SHA-256 from scratch
  fim.rs       file integrity monitor
  logscan.rs   SSH log analysis
  password.rs  password strength checks
  error.rs     error type
```

## Roadmap

- [ ] Parallel hashing with `std::thread`
- [ ] JSON output and `--watch` mode
- [ ] More log formats (nginx access log, Windows event export)
- [ ] HTTP security header checker
- [ ] Compare against an audited crate in a benchmark

## License

MIT
