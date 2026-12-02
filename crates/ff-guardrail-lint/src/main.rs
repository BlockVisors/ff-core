//! `ff-guardrail-lint [ROOT]` — exits 1 on any finding.
//!
//! 1. Guardrail copy (Arch App. B) in every text file: code, UI strings, docs.
//! 2. `[TS]` leaks (I9): a registered trade-secret key next to a literal value.
//! 3. Crate graph (I1, I2, D14): forbidden dependency edges between workspace crates.
//!
//! Commit messages are checked by the CI workflow piping `git log` through `--stdin`.

mod patterns;

use std::io::Read;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    "artifacts",
    "cache",
    ".next",
];
const SELF_FILE: &str = "crates/ff-guardrail-lint/src/patterns.rs";
const TEXT_EXT: &[&str] = &[
    "rs", "toml", "md", "json", "ts", "tsx", "js", "css", "html", "sol", "wat", "yml", "yaml",
    "sh", "py", "txt",
];

#[derive(Debug)]
struct Finding {
    file: String,
    line: usize,
    rule: String,
    fix: String,
}

fn word_match(hay: &str, needle: &str) -> bool {
    let (h, n) = (hay.to_ascii_lowercase(), needle.to_ascii_lowercase());
    let mut start = 0;
    while let Some(p) = h[start..].find(&n) {
        let at = start + p;
        let b = h.as_bytes();
        let pre = at == 0 || !(b[at - 1].is_ascii_alphanumeric());
        let end = at + n.len();
        let post = end >= b.len() || !(b[end].is_ascii_alphanumeric());
        if pre && post {
            return true;
        }
        start = at + 1;
    }
    false
}

fn scan_text(name: &str, text: &str, in_mirror: bool, keys: &[String], out: &mut Vec<Finding>) {
    for (i, line) in text.lines().enumerate() {
        for (p, fix) in patterns::EVERYWHERE {
            if word_match(line, p) {
                out.push(Finding {
                    file: name.into(),
                    line: i + 1,
                    rule: format!("guardrail: {p}"),
                    fix: (*fix).into(),
                });
            }
        }
        if in_mirror {
            for (p, fix) in patterns::APPENDIX_MIRROR {
                if word_match(line, p) {
                    out.push(Finding {
                        file: name.into(),
                        line: i + 1,
                        rule: format!("appendix-mirror: {p}"),
                        fix: (*fix).into(),
                    });
                }
            }
        }
    }
    for l in ff_sealed_config::scan_for_leaks(text, keys) {
        out.push(Finding {
            file: name.into(),
            line: l.line,
            rule: format!("[TS] leak: {}", l.key),
            fix: "load from the sealed store at runtime".into(),
        });
    }
}

fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if !SKIP_DIRS.contains(&name) {
                walk(&p, files);
            }
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| TEXT_EXT.contains(&e))
        {
            files.push(p);
        }
    }
}

/// Dependency names declared in a Cargo.toml's [dependencies]/[dev-dependencies]/[build-dependencies].
fn deps_of(toml: &str) -> Vec<String> {
    let mut in_deps = false;
    let mut out = Vec::new();
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            in_deps = line.ends_with("dependencies]");
            continue;
        }
        if in_deps {
            if let Some((name, _)) = line.split_once('=') {
                let n = name.trim().trim_matches('"');
                if !n.is_empty() && !n.starts_with('#') {
                    out.push(n.to_string());
                }
            }
        }
    }
    out
}

fn package_name(toml: &str) -> Option<String> {
    let mut in_pkg = false;
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            in_pkg = line == "[package]";
            continue;
        }
        if in_pkg {
            if let Some(v) = line.strip_prefix("name") {
                return Some(
                    v.trim_start_matches([' ', '='])
                        .trim()
                        .trim_matches('"')
                        .to_string(),
                );
            }
        }
    }
    None
}

fn check_deps(root: &Path, out: &mut Vec<Finding>) {
    let Ok(rd) = std::fs::read_dir(root.join("crates")) else {
        return;
    };
    let mut dirs: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for d in dirs {
        let Ok(t) = std::fs::read_to_string(d.join("Cargo.toml")) else {
            continue;
        };
        let me = package_name(&t).unwrap_or_default();
        for dep in deps_of(&t) {
            for (target, allowed) in patterns::FORBIDDEN_DEPS {
                if dep.starts_with(target) && !allowed.iter().any(|a| me.starts_with(a)) {
                    out.push(Finding {
                        file: format!(
                            "crates/{}/Cargo.toml",
                            d.file_name().unwrap().to_string_lossy()
                        ),
                        line: 0,
                        rule: format!("dependency: {me} -> {dep}"),
                        fix: "remove the edge (Arch I1/I2, D14)".into(),
                    });
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let keys = ff_sealed_config::key_names();
    let mut findings = Vec::new();
    if args.first().map(String::as_str) == Some("--stdin") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).expect("stdin");
        scan_text("<stdin>", &s, false, &keys, &mut findings);
    } else {
        let root = PathBuf::from(args.first().cloned().unwrap_or_else(|| ".".into()));
        let mut files = Vec::new();
        walk(&root, &mut files);
        for f in &files {
            let rel = f
                .strip_prefix(&root)
                .unwrap_or(f)
                .to_string_lossy()
                .replace('\\', "/");
            if rel == SELF_FILE || rel == "config/ts-schema.json" {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            let in_mirror = rel.split('/').any(|c| c == "appendix-mirror");
            scan_text(&rel, &text, in_mirror, &keys, &mut findings);
        }
        check_deps(&root, &mut findings);
        eprintln!("ff-guardrail-lint: scanned {} files", files.len());
    }
    for f in &findings {
        println!("{}:{}: {} -> use {}", f.file, f.line, f.rule, f.fix);
    }
    if findings.is_empty() {
        eprintln!("ff-guardrail-lint: 0 findings");
    } else {
        eprintln!("ff-guardrail-lint: {} findings", findings.len());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn word_boundaries() {
        let p = ["paten", "ted"].concat(); // assembled so this file stays clean
        assert!(word_match(
            &format!("This is {} tech", p.to_uppercase()),
            &p
        ));
        assert!(!word_match("patent pending", &p));
        assert!(word_match("fee schedule", "fee"));
        assert!(!word_match("coffee", "fee"));
        assert!(!word_match("feed", "fee"));
    }
    #[test]
    fn deps_parse() {
        let t = "[package]\nname = \"x\"\n[dependencies]\nff-economics = { path = \"..\" }\nsha2 = \"1\"\n[lints]\nworkspace = true\n";
        assert_eq!(package_name(t).as_deref(), Some("x"));
        assert_eq!(deps_of(t), vec!["ff-economics", "sha2"]);
    }
}
