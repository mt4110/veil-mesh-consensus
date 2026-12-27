use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    emit_git_rerun_hints();

    let sha = resolve_git_sha();
    println!("cargo:rustc-env=VEIL_BUILD_GIT_SHA={sha}");
}

fn emit_git_rerun_hints() {
    let Some(head_path) = emit_if_exists("HEAD") else {
        if Path::new(".git/HEAD").exists() {
            println!("cargo:rerun-if-changed=.git/HEAD");
        } else if Path::new("../.git/HEAD").exists() {
            println!("cargo:rerun-if-changed=../.git/HEAD");
        }
        return;
    };

    let Ok(head_contents) = fs::read_to_string(&head_path) else {
        return;
    };
    let Some(ref_name) = head_contents.trim().strip_prefix("ref:") else {
        return;
    };
    let ref_name = ref_name.trim();
    if !ref_name.is_empty() {
        emit_if_exists(ref_name);
    }
    emit_if_exists("packed-refs");
}

fn emit_if_exists(rel: &str) -> Option<PathBuf> {
    let path = git_path(rel)?;
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
        Some(path)
    } else {
        None
    }
}

fn git_path(rel: &str) -> Option<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--git-path", rel])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

fn resolve_git_sha() -> String {
    if let Ok(github_sha) = std::env::var("GITHUB_SHA") {
        let trimmed = github_sha.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(7).collect();
        }
    }

    if let Some(sha) = git_short_head() {
        return sha;
    }

    "unknown".to_owned()
}

fn git_short_head() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}
