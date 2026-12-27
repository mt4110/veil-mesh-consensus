use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    if Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    } else if Path::new("../.git/HEAD").exists() {
        println!("cargo:rerun-if-changed=../.git/HEAD");
    } else {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }

    let sha = resolve_git_sha();
    println!("cargo:rustc-env=VEIL_BUILD_GIT_SHA={sha}");
}

fn resolve_git_sha() -> String {
    if let Ok(github_sha) = std::env::var("GITHUB_SHA") {
        let trimmed = github_sha.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(7).collect();
        }
    }

    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let trimmed = stdout.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }

    "unknown".to_owned()
}
