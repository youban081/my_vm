//! Offline Markdown link and requirement-traceability checker.
//!
//! * Every relative link in the repository's Markdown files must point to an existing path.
//! * A document that will be published (tracked, or untracked but not ignored by Git) must
//!   not link to a path that stays private (ignored by Git); such a link breaks on GitHub.
//! * Every requirement row of `docs/rtm.md` (when the private file exists) must carry at
//!   least one link to code, documentation, or evidence.
//!
//! Only the Rust standard library and the system `git` binary are used. Messages print
//! repository-relative paths only, so logs do not reveal the local home directory.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

/// Upper bound for a single Markdown file; larger files are reported instead of read.
const MAX_DOC_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct Link {
    line: usize,
    target: String,
}

/// Extract inline link targets (`[text](target)`), skipping fenced code blocks and
/// inline code spans. Titles (`"..."`) after the target are ignored.
fn links(text: &str) -> Vec<Link> {
    let mut out = Vec::new();
    let mut fenced = false;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let bytes = line.as_bytes();
        let mut in_code = false;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'`' => in_code = !in_code,
                b']' if !in_code && bytes.get(i + 1) == Some(&b'(') => {
                    let start = i + 2;
                    if let Some(len) = line[start..].find(')') {
                        let inner = line[start..start + len].trim();
                        let target = inner.split_whitespace().next().unwrap_or("");
                        let target = target.trim_start_matches('<').trim_end_matches('>');
                        if !target.is_empty() {
                            out.push(Link {
                                line: idx + 1,
                                target: target.to_string(),
                            });
                        }
                        i = start + len;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    out
}

/// True for links that are not repository paths (URLs, mail, in-page anchors).
fn is_external(target: &str) -> bool {
    if target.starts_with('#') {
        return true;
    }
    match target.find(':') {
        Some(colon) => !target[..colon].contains('/'),
        None => false,
    }
}

/// Absolute links into the host file system (not repository-root links such as `/README.md`).
fn is_local_absolute(target: &str) -> bool {
    const HOST_DIRS: [&str; 9] = [
        "home", "root", "tmp", "var", "etc", "usr", "mnt", "media", "run",
    ];
    target
        .strip_prefix('/')
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|first| HOST_DIRS.contains(&first))
}

/// Decode `%XX` escapes; invalid sequences are kept verbatim.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Resolve `target` relative to the repository-relative directory `base` without touching
/// the file system. Returns `None` when the path climbs above the repository root.
fn normalize(base: &Path, target: &str) -> Option<PathBuf> {
    let path = target.split('#').next().unwrap_or("");
    let path = percent_decode(path);
    let joined = if let Some(abs) = path.strip_prefix('/') {
        PathBuf::from(abs)
    } else {
        base.join(path)
    };
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for c in joined.components() {
        match c {
            Component::Normal(p) => parts.push(p),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.iter().collect())
}

/// Requirement rows (`| SEC-01 | ... |`) of the traceability table that carry no link.
fn rtm_rows_without_links(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let Some(rest) = line.strip_prefix('|') else {
            continue;
        };
        let id = rest.split('|').next().unwrap_or("").trim();
        let mut halves = id.splitn(2, '-');
        let (Some(prefix), Some(number)) = (halves.next(), halves.next()) else {
            continue;
        };
        let is_id = !prefix.is_empty()
            && prefix.bytes().all(|c| c.is_ascii_uppercase())
            && !number.is_empty()
            && number.bytes().all(|c| c.is_ascii_digit());
        if is_id && links(line).is_empty() {
            out.push((idx + 1, id.to_string()));
        }
    }
    out
}

/// Paths Git would publish: tracked files plus untracked files that are not ignored.
fn publishable(root: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let mut set = BTreeSet::new();
    for extra in [&[][..], &["--others", "--exclude-standard"][..]] {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-z"])
            .args(extra)
            .output()
            .map_err(|_| "git is required for the public link check".to_string())?;
        if !out.status.success() {
            return Err("git ls-files failed; run inside the repository".into());
        }
        for name in out.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()) {
            let path = PathBuf::from(String::from_utf8_lossy(name).into_owned());
            // Directories that contain a publishable file are publishable link targets.
            let mut dir = path.parent();
            while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
                set.insert(d.to_path_buf());
                dir = d.parent();
            }
            set.insert(path);
        }
    }
    Ok(set)
}

fn markdown_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in ["", "docs"] {
        let Ok(entries) = fs::read_dir(root.join(dir)) else {
            continue;
        };
        for e in entries.flatten() {
            let rel = Path::new(dir).join(e.file_name());
            let is_md = rel.extension().is_some_and(|x| x == "md");
            if is_md && e.file_type().is_ok_and(|t| t.is_file()) {
                files.push(rel);
            }
        }
    }
    files.sort();
    files
}

fn check(root: &Path) -> Result<(usize, usize, Vec<String>), String> {
    let public = publishable(root)?;
    let mut problems = Vec::new();
    let mut checked = 0;
    let files = markdown_files(root);
    for rel in &files {
        let full = root.join(rel);
        let size = fs::metadata(&full).map_err(|e| e.to_string())?.len();
        if size > MAX_DOC_BYTES {
            problems.push(format!("{}: file too large to check", rel.display()));
            continue;
        }
        let text = fs::read_to_string(&full).map_err(|e| format!("{}: {e}", rel.display()))?;
        let is_public = public.contains(rel);
        let base = rel.parent().unwrap_or(Path::new(""));
        for link in links(&text) {
            if is_external(&link.target) {
                continue;
            }
            checked += 1;
            if is_local_absolute(&link.target) {
                // Never echo the path itself: it may contain the local user name.
                problems.push(format!(
                    "{}:{}: absolute local file path (breaks on GitHub, reveals local layout)",
                    rel.display(),
                    link.line
                ));
                continue;
            }
            let at = format!("{}:{}: {}", rel.display(), link.line, link.target);
            let Some(target) = normalize(base, &link.target) else {
                problems.push(format!("{at}: points outside the repository"));
                continue;
            };
            if target.as_os_str().is_empty() {
                continue;
            }
            if !root.join(&target).exists() {
                problems.push(format!("{at}: missing target"));
            } else if is_public && !public.contains(&target) {
                problems.push(format!(
                    "{at}: public document links to a private (ignored) path"
                ));
            }
        }
        if rel == Path::new("docs/rtm.md") {
            for (line, id) in rtm_rows_without_links(&text) {
                problems.push(format!(
                    "docs/rtm.md:{line}: {id} has no code or evidence link"
                ));
            }
        }
    }
    Ok((files.len(), checked, problems))
}

fn main() -> ExitCode {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    match check(&root) {
        Ok((files, links, problems)) if problems.is_empty() => {
            println!("doc-check passed: {files} Markdown files, {links} repository links");
            ExitCode::SUCCESS
        }
        Ok((_, _, problems)) => {
            for p in &problems {
                eprintln!("doc-check: {p}");
            }
            eprintln!("doc-check failed: {} problem(s)", problems.len());
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("doc-check: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_links_outside_code() {
        let text = "a [x](one.md) `[y](no.md)` [z](<two.md> \"t\")\n```\n[c](no2.md)\n```\n[w](three.md#s)";
        let got: Vec<_> = links(text)
            .into_iter()
            .map(|l| (l.line, l.target))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, "one.md".into()),
                (1, "two.md".into()),
                (5, "three.md#s".into())
            ]
        );
    }

    #[test]
    fn classifies_external_links() {
        for t in ["https://example.org", "mailto:a@b", "#top"] {
            assert!(is_external(t), "{t}");
        }
        for t in ["docs/a.md", "../x.rs", "a/b:c.md"] {
            assert!(!is_external(t), "{t}");
        }
    }

    #[test]
    fn normalizes_without_escaping_root() {
        let docs = Path::new("docs");
        assert_eq!(
            normalize(docs, "../SECURITY.md#x"),
            Some("SECURITY.md".into())
        );
        assert_eq!(
            normalize(docs, "evidence/a%20b.json"),
            Some("docs/evidence/a b.json".into())
        );
        assert_eq!(normalize(docs, "/README.md"), Some("README.md".into()));
        assert_eq!(normalize(docs, "../../etc/passwd"), None);
        assert_eq!(percent_decode("bad%zz%4"), "bad%zz%4");
        assert!(is_local_absolute("/home/user/x.md"));
        assert!(!is_local_absolute("/README.md"));
        assert!(!is_local_absolute("docs/home/x.md"));
    }

    #[test]
    fn finds_rtm_rows_without_links() {
        let text = "| ID | a | b |\n| --- | --- | --- |\n| SEC-01 | [x](a.md) | ok |\n| FUNC-02 | none | todo |\n| note | - | - |";
        assert_eq!(
            rtm_rows_without_links(text),
            vec![(4, "FUNC-02".to_string())]
        );
    }
}
