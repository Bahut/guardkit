use guardkit::error::{Error, Result};
use guardkit::{fim, logscan, password, sha256};
use std::io::{self, BufRead};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "\
guardkit - defensive security toolkit (zero dependencies)

USAGE:
  guardkit <command> [args]

COMMANDS:
  hash <file>...                     SHA-256 of one or more files
  baseline <dir> <baseline-file>     Record SHA-256 of every file in <dir>
  verify <dir> <baseline-file>       Report added / removed / modified files (exit 1 if changed)
  logscan <logfile> [threshold]      Find SSH brute-force sources (default threshold: 5 failures)
  password                           Check password strength (reads one line from stdin, nothing is stored)
  help | version

EXAMPLES:
  guardkit baseline /etc/nginx nginx.baseline
  guardkit verify   /etc/nginx nginx.baseline
  guardkit logscan  /var/log/auth.log 10
  echo 'correct horse battery staple' | guardkit password

Only use guardkit on systems and logs you own or are authorised to inspect.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok((out, code)) => {
            println!("{out}");
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("error: {e}\n\nRun `guardkit help` for usage.");
            ExitCode::from(2)
        }
    }
}

/// Returns (text to print, exit code).
fn run(args: &[String]) -> Result<(String, u8)> {
    let Some((cmd, rest)) = args.split_first() else {
        return Ok((HELP.to_string(), 0));
    };
    match cmd.as_str() {
        "help" | "--help" | "-h" => Ok((HELP.to_string(), 0)),
        "version" | "--version" | "-V" => {
            Ok((format!("guardkit {}", env!("CARGO_PKG_VERSION")), 0))
        }

        "hash" => {
            if rest.is_empty() {
                return Err(Error::Usage("usage: guardkit hash <file>...".into()));
            }
            let mut lines = Vec::new();
            for f in rest {
                lines.push(format!("{}  {}", sha256::hash_file(Path::new(f))?, f));
            }
            Ok((lines.join("\n"), 0))
        }

        "baseline" => {
            let [dir, out] = rest else {
                return Err(Error::Usage(
                    "usage: guardkit baseline <dir> <baseline-file>".into(),
                ));
            };
            let snap = fim::snapshot(Path::new(dir))?;
            std::fs::write(out, fim::serialize(&snap))?;
            Ok((
                format!("Baseline of {} files saved to {out}", snap.len()),
                0,
            ))
        }

        "verify" => {
            let [dir, base] = rest else {
                return Err(Error::Usage(
                    "usage: guardkit verify <dir> <baseline-file>".into(),
                ));
            };
            let old = fim::parse(&std::fs::read_to_string(base)?)?;
            let diff = fim::compare(&old, &fim::snapshot(Path::new(dir))?);
            if diff.is_clean() {
                return Ok((format!("OK: {} files unchanged", old.len()), 0));
            }
            let mut out = String::from("CHANGES DETECTED\n");
            for p in &diff.modified {
                out.push_str(&format!("  modified  {p}\n"));
            }
            for p in &diff.added {
                out.push_str(&format!("  added     {p}\n"));
            }
            for p in &diff.removed {
                out.push_str(&format!("  removed   {p}\n"));
            }
            Ok((out.trim_end().to_string(), 1))
        }

        "logscan" => {
            let (file, threshold) = match rest {
                [f] => (f, 5),
                [f, t] => (
                    f,
                    t.parse::<u32>()
                        .map_err(|_| Error::Invalid(format!("invalid threshold: '{t}'")))?,
                ),
                _ => {
                    return Err(Error::Usage(
                        "usage: guardkit logscan <logfile> [threshold]".into(),
                    ))
                }
            };
            let text = String::from_utf8_lossy(&std::fs::read(file)?).into_owned();
            let stats = logscan::scan(&text);
            let found = logscan::findings(&stats, threshold);
            if found.is_empty() {
                return Ok((
                    format!(
                        "No IP has {threshold} or more failed logins ({} IPs seen).",
                        stats.len()
                    ),
                    0,
                ));
            }
            let mut out = format!(
                "{} suspicious IP(s) with {threshold}+ failed logins:\n",
                found.len()
            );
            for f in &found {
                let shown: Vec<&str> = f.users.iter().take(5).map(String::as_str).collect();
                let more = if f.users.len() > 5 {
                    format!(" (+{} more)", f.users.len() - 5)
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "  {:<40} {:>5} failures  users: {}{}\n",
                    f.ip,
                    f.failures,
                    shown.join(", "),
                    more
                ));
            }
            out.push_str("\nConsider: fail2ban, key-only SSH auth, a non-default port, or blocking these IPs.");
            Ok((out, 1))
        }

        "password" => {
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line)?;
            let pw = line.trim_end_matches(['\r', '\n']);
            let r = password::analyze(pw);
            let mut out = format!(
                "Length: {}   Character pool: {}\nEntropy: ~{} bits   Rating: {}\nOffline cracking (fast hash, 10B guesses/s): {}",
                r.length,
                r.charset,
                r.entropy_bits,
                r.rating.label(),
                password::crack_time(r.entropy_bits)
            );
            for w in &r.warnings {
                out.push_str(&format!("\n  ! {w}"));
            }
            Ok((out, 0))
        }

        other => Err(Error::Usage(format!("unknown command '{other}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn unknown_command() {
        assert!(matches!(run(&s(&["nope"])), Err(Error::Usage(_))));
    }

    #[test]
    fn help_and_version() {
        assert!(run(&s(&[])).unwrap().0.contains("USAGE"));
        assert!(run(&s(&["version"])).unwrap().0.starts_with("guardkit "));
    }

    #[test]
    fn verify_flow_exit_codes() {
        let dir = std::env::temp_dir().join(format!("guardkit-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), "one").unwrap();
        let base = dir
            .join("..")
            .join(format!("guardkit-base-{}.txt", std::process::id()));
        let d = dir.to_str().unwrap();
        let b = base.to_str().unwrap();

        run(&s(&["baseline", d, b])).unwrap();
        assert_eq!(run(&s(&["verify", d, b])).unwrap().1, 0);
        std::fs::write(dir.join("f.txt"), "two").unwrap();
        let (out, code) = run(&s(&["verify", d, b])).unwrap();
        assert_eq!(code, 1);
        assert!(out.contains("modified  f.txt"));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&base);
    }

    #[test]
    fn logscan_bad_threshold() {
        assert!(run(&s(&["logscan", "x.log", "abc"])).is_err());
    }
}
