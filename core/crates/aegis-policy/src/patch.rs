//! Strict unified-diff applier and canonical tree hash (ADR 0001 Phase 3). Pure Rust: no `git`, no process.
//!
//! Accepts the `git diff` format for text files: modify, new file (mode 100644/100755), deleted file. Hunks must
//! apply at exactly the stated line with exactly matching context: no fuzz, no offset, no whitespace leniency.
//! Bytes are preserved exactly (CRLF, `\ No newline at end of file`). Refused: renames, copies, mode changes,
//! binary patches, quoted (escaped) paths, absolute paths, `..`, and anything under `.git`.
//!
//! Tree hash `aegis-tree/v1`: SHA-256 over b"aegis-tree/v1\n" then, for every regular file in byte-sorted path
//! order, `path NUL x|- NUL decimal-length NUL bytes` (x = any execute bit set). The top-level `.git` is skipped;
//! empty directories do not contribute; a symlink or any other non-regular entry is an error.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub exec: bool,
    pub data: Vec<u8>,
}

pub type Tree = BTreeMap<String, Entry>;

pub const TREE_DOMAIN: &[u8] = b"aegis-tree/v1\n";

pub fn tree_hash(t: &Tree) -> String {
    let mut h = Sha256::new();
    h.update(TREE_DOMAIN);
    for (p, e) in t {
        h.update(p.as_bytes());
        h.update(if e.exec { b"\0x\0" } else { b"\0-\0" });
        h.update(e.data.len().to_string().as_bytes());
        h.update(b"\0");
        h.update(&e.data);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Name of the one tree filter a candidate may declare. Fixed in the Core (never supplied by the candidate), so a
/// candidate cannot hide a file from the rollback check by excluding it.
pub const IGNORE_V1: &str = "aegis-ignore/v1";

/// `aegis-ignore/v1`: build and tool caches that are not source. A path is ignored when any component is one of
/// these names, when it ends in `.pyc`, or when it is under the top-level `.aegis/mcp` (earlier Aegis runs).
pub fn ignored_v1(rel: &str) -> bool {
    const NAMES: [&str; 6] = [".git", "__pycache__", ".venv", "target", "node_modules", ".pytest_cache"];
    rel.split('/').any(|c| NAMES.contains(&c)) || rel.ends_with(".pyc") || rel == ".aegis/mcp"
        || rel.starts_with(".aegis/mcp/")
}

pub fn load_tree(root: &Path) -> Result<Tree, String> {
    load_tree_filtered(root, false)
}

/// `ignore_v1`: skip (without reading or following) every path `ignored_v1` matches.
pub fn load_tree_filtered(root: &Path, ignore_v1: bool) -> Result<Tree, String> {
    fn walk(root: &Path, rel: &str, t: &mut Tree, ig: bool) -> Result<(), String> {
        let dir = if rel.is_empty() { root.to_path_buf() } else { root.join(rel) };
        let mut names = Vec::new();
        for e in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let n = e.file_name().into_string().map_err(|n| format!("non-UTF-8 name {n:?} in {}", dir.display()))?;
            names.push(n);
        }
        names.sort();
        for n in names {
            if rel.is_empty() && n == ".git" {
                continue;
            }
            let r = if rel.is_empty() { n.clone() } else { format!("{rel}/{n}") };
            if ig && ignored_v1(&r) {
                continue;
            }
            let p = root.join(&r);
            let md = std::fs::symlink_metadata(&p).map_err(|e| format!("{r}: {e}"))?;
            let ft = md.file_type();
            if ft.is_symlink() {
                return Err(format!("{r}: symlinks are not supported by aegis-tree/v1"));
            } else if ft.is_dir() {
                walk(root, &r, t, ig)?;
            } else if ft.is_file() {
                #[cfg(unix)]
                let exec = { use std::os::unix::fs::PermissionsExt; md.permissions().mode() & 0o111 != 0 };
                #[cfg(not(unix))]
                let exec = false;
                let data = std::fs::read(&p).map_err(|e| format!("{r}: {e}"))?;
                t.insert(r, Entry { exec, data });
            } else {
                return Err(format!("{r}: not a regular file or directory"));
            }
        }
        Ok(())
    }
    let mut t = Tree::new();
    walk(root, "", &mut t, ignore_v1)?;
    Ok(t)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Modify,
    New { exec: bool },
    Delete,
}

#[derive(Debug, Clone)]
pub struct Hunk {
    old_start: usize,
    old: Vec<Vec<u8>>,
    new: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct FilePatch {
    pub path: String,
    pub kind: Kind,
    hunks: Vec<Hunk>,
}

fn lines_keep(b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut s = 0;
    for (i, c) in b.iter().enumerate() {
        if *c == b'\n' {
            v.push(b[s..=i].to_vec());
            s = i + 1;
        }
    }
    if s < b.len() {
        v.push(b[s..].to_vec());
    }
    v
}

fn safe_path(p: &str) -> Result<(), String> {
    if p.is_empty() || p.starts_with('/') || p.starts_with('"') || p.contains('\\') {
        return Err(format!("unsafe or quoted path {p:?}"));
    }
    for c in p.split('/') {
        if c.is_empty() || c == "." || c == ".." || c == ".git" {
            return Err(format!("unsafe path component in {p:?}"));
        }
    }
    Ok(())
}

fn range(s: &str) -> Result<(usize, usize), String> {
    let (a, b) = s.split_once(',').unwrap_or((s, "1"));
    Ok((a.parse().map_err(|_| format!("bad hunk range {s}"))?, b.parse().map_err(|_| format!("bad hunk range {s}"))?))
}

pub fn parse(patch: &[u8]) -> Result<Vec<FilePatch>, String> {
    let lines = lines_keep(patch);
    if lines.last().is_some_and(|l| !l.ends_with(b"\n")) {
        return Err("patch does not end with a newline".into());
    }
    let text = |l: &[u8]| String::from_utf8(l.to_vec()).map_err(|_| "non-UTF-8 header line".to_string());
    let mut out: Vec<FilePatch> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let h = text(&lines[i])?;
        let h = h.trim_end_matches('\n');
        let rest = h.strip_prefix("diff --git ").ok_or(format!("line {}: expected 'diff --git', got {h:?}", i + 1))?;
        let (a, b) = rest.split_once(' ').ok_or("malformed diff --git line")?;
        let (a, b) = (a.strip_prefix("a/").ok_or("missing a/ prefix")?, b.strip_prefix("b/").ok_or("missing b/ prefix")?);
        if a != b {
            return Err(format!("rename or copy {a} -> {b} refused"));
        }
        safe_path(a)?;
        if out.iter().any(|f| f.path == a) {
            return Err(format!("{a} appears twice in one patch"));
        }
        let mut fp = FilePatch { path: a.to_string(), kind: Kind::Modify, hunks: Vec::new() };
        i += 1;
        let (mut minus, mut plus) = (None, None);
        while i < lines.len() {
            let l = text(&lines[i])?;
            let l = l.trim_end_matches('\n');
            if l.starts_with("diff --git ") || l.starts_with("@@ ") {
                break;
            }
            match l {
                "new file mode 100644" => fp.kind = Kind::New { exec: false },
                "new file mode 100755" => fp.kind = Kind::New { exec: true },
                "deleted file mode 100644" | "deleted file mode 100755" => fp.kind = Kind::Delete,
                _ if l.starts_with("index ") => {}
                _ if l.starts_with("--- ") => minus = Some(l[4..].to_string()),
                _ if l.starts_with("+++ ") => plus = Some(l[4..].to_string()),
                _ => return Err(format!("{a}: refused header line {l:?} (renames, mode changes and binary patches are not accepted)")),
            }
            i += 1;
        }
        let want_minus = if fp.kind == Kind::Modify || fp.kind == Kind::Delete { format!("a/{a}") } else { "/dev/null".into() };
        let want_plus = if fp.kind == Kind::Delete { "/dev/null".to_string() } else { format!("b/{a}") };
        match (&minus, &plus) {
            (Some(m), Some(p)) if *m == want_minus && *p == want_plus => {}
            (None, None) if fp.kind != Kind::Modify => {} // empty new or deleted file: no hunks
            _ => return Err(format!("{a}: ---/+++ lines {minus:?}/{plus:?} do not match the file header")),
        }
        while i < lines.len() && lines[i].starts_with(b"@@ ") {
            let hh = text(&lines[i])?;
            let parts: Vec<&str> = hh.split(' ').collect();
            if parts.len() < 4 || parts[0] != "@@" || !parts[3].starts_with("@@") {
                return Err(format!("{a}: malformed hunk header {hh:?}"));
            }
            let (os, oc) = range(parts[1].strip_prefix('-').ok_or("hunk header without -")?)?;
            let (_ns, nc) = range(parts[2].strip_prefix('+').ok_or("hunk header without +")?)?;
            i += 1;
            let mut hk = Hunk { old_start: os, old: Vec::new(), new: Vec::new() };
            // Each entry: (target old?, target new?) for the most recent line, to apply "\ No newline".
            let mut last: (bool, bool) = (false, false);
            while i < lines.len() && (hk.old.len() < oc || hk.new.len() < nc || lines[i].starts_with(b"\\")) {
                let l = &lines[i];
                if l.contains(&0) {
                    return Err(format!("{a}: binary content (NUL byte) refused"));
                }
                match l.first() {
                    Some(b' ') => { hk.old.push(l[1..].to_vec()); hk.new.push(l[1..].to_vec()); last = (true, true); }
                    Some(b'-') => { hk.old.push(l[1..].to_vec()); last = (true, false); }
                    Some(b'+') => { hk.new.push(l[1..].to_vec()); last = (false, true); }
                    Some(b'\\') => {
                        if last == (false, false) {
                            return Err(format!("{a}: '\\ No newline' without a preceding line"));
                        }
                        if last.0 { if let Some(x) = hk.old.last_mut() { x.pop(); } }
                        if last.1 { if let Some(x) = hk.new.last_mut() { x.pop(); } }
                        last = (false, false);
                    }
                    _ => return Err(format!("{a}: unexpected line in hunk {:?}", String::from_utf8_lossy(l))),
                }
                i += 1;
            }
            if hk.old.len() != oc || hk.new.len() != nc {
                return Err(format!("{a}: hunk line counts do not match its header"));
            }
            fp.hunks.push(hk);
        }
        if fp.kind == Kind::Modify && fp.hunks.is_empty() {
            return Err(format!("{a}: modification without hunks"));
        }
        out.push(fp);
    }
    if out.is_empty() {
        return Err("empty patch".into());
    }
    Ok(out)
}

fn apply_hunks(path: &str, base: &[u8], hunks: &[Hunk]) -> Result<Vec<u8>, String> {
    let src = lines_keep(base);
    let mut out: Vec<u8> = Vec::new();
    let mut cur = 0usize;
    for (n, h) in hunks.iter().enumerate() {
        let start = if h.old.is_empty() { h.old_start } else { h.old_start.checked_sub(1).ok_or("hunk at line 0")? };
        if start < cur || start + h.old.len() > src.len() {
            return Err(format!("{path}: hunk {} out of order or past end of file", n + 1));
        }
        if src[start..start + h.old.len()] != h.old[..] {
            return Err(format!("{path}: hunk {} context does not match at line {} (no fuzz)", n + 1, h.old_start));
        }
        for l in &src[cur..start] {
            out.extend_from_slice(l);
        }
        for l in &h.new {
            out.extend_from_slice(l);
        }
        cur = start + h.old.len();
    }
    for l in &src[cur..] {
        out.extend_from_slice(l);
    }
    Ok(out)
}

/// Apply a parsed patch to a tree, all or nothing.
pub fn apply(tree: &Tree, patch: &[FilePatch]) -> Result<Tree, String> {
    let mut t = tree.clone();
    for fp in patch {
        match &fp.kind {
            Kind::New { exec } => {
                if t.contains_key(&fp.path) {
                    return Err(format!("{}: new file already exists", fp.path));
                }
                let data = apply_hunks(&fp.path, b"", &fp.hunks)?;
                t.insert(fp.path.clone(), Entry { exec: *exec, data });
            }
            Kind::Modify => {
                let e = t.get(&fp.path).ok_or(format!("{}: file to modify does not exist", fp.path))?;
                let data = apply_hunks(&fp.path, &e.data, &fp.hunks)?;
                let exec = e.exec;
                t.insert(fp.path.clone(), Entry { exec, data });
            }
            Kind::Delete => {
                let e = t.get(&fp.path).ok_or(format!("{}: file to delete does not exist", fp.path))?;
                if !apply_hunks(&fp.path, &e.data, &fp.hunks)?.is_empty() {
                    return Err(format!("{}: delete patch does not remove the whole file", fp.path));
                }
                t.remove(&fp.path);
            }
        }
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &[u8])]) -> Tree {
        files.iter().map(|(p, d)| (p.to_string(), Entry { exec: false, data: d.to_vec() })).collect()
    }

    #[test]
    fn modify_new_delete_roundtrip_with_crlf_and_no_newline() {
        let base = tree(&[("a.txt", b"one\ntwo\nthree\n"), ("w.txt", b"x\r\ny\r\n"), ("gone.txt", b"bye\n")]);
        let fwd = b"diff --git a/a.txt b/a.txt\nindex 1..2 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+TWO\n three\n\
diff --git a/w.txt b/w.txt\n--- a/w.txt\n+++ b/w.txt\n@@ -2 +2 @@\n-y\r\n+z\n\\ No newline at end of file\n\
diff --git a/n.py b/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/n.py\n@@ -0,0 +1 @@\n+print(1)\n\
diff --git a/gone.txt b/gone.txt\ndeleted file mode 100644\n--- a/gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n";
        let post = apply(&base, &parse(fwd).unwrap()).unwrap();
        assert_eq!(post["a.txt"].data, b"one\nTWO\nthree\n");
        assert_eq!(post["w.txt"].data, b"x\r\nz");
        assert_eq!(post["n.py"].data, b"print(1)\n");
        assert!(!post.contains_key("gone.txt"));
        let rev = b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,3 @@\n one\n-TWO\n+two\n three\n\
diff --git a/w.txt b/w.txt\n--- a/w.txt\n+++ b/w.txt\n@@ -2 +2 @@\n-z\n\\ No newline at end of file\n+y\r\n\
diff --git a/n.py b/n.py\ndeleted file mode 100644\n--- a/n.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-print(1)\n\
diff --git a/gone.txt b/gone.txt\nnew file mode 100644\n--- /dev/null\n+++ b/gone.txt\n@@ -0,0 +1 @@\n+bye\n";
        let back = apply(&post, &parse(rev).unwrap()).unwrap();
        assert_eq!(tree_hash(&back), tree_hash(&base));
    }

    #[test]
    fn strictness() {
        let base = tree(&[("a.txt", b"one\ntwo\n")]);
        let shifted = b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -2,1 +2,1 @@\n-one\n+ONE\n";
        assert!(apply(&base, &parse(shifted).unwrap()).unwrap_err().contains("no fuzz"));
        for bad in [&b"diff --git a/a.txt b/b.txt\n"[..], b"diff --git a/../x b/../x\n", b"diff --git a/.git/config b/.git/config\n",
                    b"diff --git a/a.txt b/a.txt\nold mode 100644\nnew mode 100755\n",
                    b"diff --git a/a.txt b/a.txt\nBinary files a/a.txt and b/a.txt differ\n"] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        for (p, ig) in [("a/__pycache__/x.pyc", true), ("x.pyc", true), (".venv/bin/python", true),
                        (".aegis/mcp/run/t.py", true), (".aegis/policy.json", false), ("targets.txt", false),
                        ("src/main.py", false)] {
            assert_eq!(ignored_v1(p), ig, "{p}");
        }
        let nul = b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+o\0e\n";
        assert!(parse(nul).unwrap_err().contains("NUL"));
        let ws = b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one \n+ONE\n";
        assert!(apply(&base, &parse(ws).unwrap()).is_err(), "whitespace must match exactly");
    }

    #[test]
    fn tree_hash_covers_exec_bit_and_every_file() {
        let a = tree(&[("x", b"1")]);
        let mut b = a.clone();
        b.get_mut("x").unwrap().exec = true;
        assert_ne!(tree_hash(&a), tree_hash(&b));
        let mut c = a.clone();
        c.insert("deploy/config.yaml".into(), Entry { exec: false, data: vec![] });
        assert_ne!(tree_hash(&a), tree_hash(&c));
    }
}
