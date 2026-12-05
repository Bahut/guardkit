//! File Integrity Monitor: record SHA-256 of every file, later report what changed.

use crate::error::{Error, Result};
use crate::sha256::hash_file;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// path (relative, `/` separated) -> sha256 hex
pub type Snapshot = BTreeMap<String, String>;

#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
}

impl Diff {
    pub fn is_clean(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let ft = e.file_type()?;
        if ft.is_symlink() {
            continue; // never follow links: avoids loops and escaping the directory
        }
        if ft.is_dir() {
            walk(&p, out)?;
        } else if ft.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

pub fn snapshot(root: &Path) -> Result<Snapshot> {
    if !root.is_dir() {
        return Err(Error::Invalid(format!(
            "not a directory: {}",
            root.display()
        )));
    }
    let mut files = Vec::new();
    walk(root, &mut files)?;
    let mut snap = Snapshot::new();
    for f in files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        snap.insert(rel, hash_file(&f)?);
    }
    Ok(snap)
}

pub fn compare(old: &Snapshot, new: &Snapshot) -> Diff {
    let mut d = Diff::default();
    for (path, hash) in new {
        match old.get(path) {
            None => d.added.push(path.clone()),
            Some(h) if h != hash => d.modified.push(path.clone()),
            _ => {}
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            d.removed.push(path.clone());
        }
    }
    d
}

/// Baseline file format: `<sha256>  <path>` per line (same as `sha256sum`).
pub fn serialize(s: &Snapshot) -> String {
    s.iter().map(|(p, h)| format!("{h}  {p}\n")).collect()
}

pub fn parse(text: &str) -> Result<Snapshot> {
    let mut s = Snapshot::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let (hash, path) = line
            .split_once("  ")
            .ok_or_else(|| Error::Invalid(format!("bad baseline line {}", i + 1)))?;
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::Invalid(format!(
                "bad hash on baseline line {}",
                i + 1
            )));
        }
        s.insert(path.to_string(), hash.to_string());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(items: &[(&str, &str)]) -> Snapshot {
        items
            .iter()
            .map(|(p, h)| (p.to_string(), h.to_string()))
            .collect()
    }

    #[test]
    fn detects_all_change_types() {
        let old = snap(&[("a", "1"), ("b", "2"), ("c", "3")]);
        let new = snap(&[("a", "1"), ("b", "X"), ("d", "4")]);
        let d = compare(&old, &new);
        assert_eq!(d.added, vec!["d"]);
        assert_eq!(d.removed, vec!["c"]);
        assert_eq!(d.modified, vec!["b"]);
        assert!(!d.is_clean());
        assert!(compare(&old, &old).is_clean());
    }

    #[test]
    fn serialize_roundtrip() {
        let h = "a".repeat(64);
        let s = snap(&[("dir/file one.txt", &h), ("z", &h)]);
        assert_eq!(parse(&serialize(&s)).unwrap(), s);
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse("not a baseline").is_err());
        assert!(parse(&format!("{}  x\nzz  y", "a".repeat(64))).is_err());
    }

    #[test]
    fn snapshot_real_directory() {
        let dir = std::env::temp_dir().join(format!("guardkit-fim-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), "hello").unwrap();
        fs::write(dir.join("sub/b.txt"), "world").unwrap();

        let before = snapshot(&dir).unwrap();
        assert_eq!(before.len(), 2);

        fs::write(dir.join("a.txt"), "tampered").unwrap();
        fs::write(dir.join("new.txt"), "x").unwrap();
        fs::remove_file(dir.join("sub/b.txt")).unwrap();

        let d = compare(&before, &snapshot(&dir).unwrap());
        assert_eq!(d.modified, vec!["a.txt"]);
        assert_eq!(d.added, vec!["new.txt"]);
        assert_eq!(d.removed, vec!["sub/b.txt"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_a_directory_is_error() {
        assert!(snapshot(Path::new("/definitely/not/here")).is_err());
    }
}
