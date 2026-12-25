//! Pure-Rust port of `scripts/pi-node-nix-rebuild.py`:
//! unprivileged transient systemd-run vendored rebuild without Python workers.

#[cfg(target_os = "linux")]
use crate::pki::{create_dir_exclusive, sha256_hex};
#[cfg(not(target_os = "linux"))]
use anyhow::bail;
use anyhow::Result;
#[cfg(target_os = "linux")]
use anyhow::{ensure, Context};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
const COPY_NIX: &str =
    "/home/maakie/veil-arena-validation/run-1791624441124999000/results/kvm-runtime-copy/nix";
#[cfg(target_os = "linux")]
const OLD_SRC: &str = "/home/maakie/vlbsd-dohBzYcq";
#[cfg(target_os = "linux")]
const VENDOR_DIR: &str = "/home/maakie/veil-mesh-consensus/target/vendor";
#[cfg(target_os = "linux")]
const CARGO_REL: &str = "gmgfpzc0w2pgby0lmq9r88m39albiyfw-cargo-1.98.1/bin/cargo";
#[cfg(target_os = "linux")]
const RUSTC_REL: &str = "53lvgpxsb3b9ghkgb4v0jra6zzlnyw8n-rustc-1.98.1/bin/rustc";

#[cfg(target_os = "linux")]
fn collect_rs_and_c(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_dir() {
            collect_rs_and_c(&p, out)?;
        } else if matches!(p.extension().and_then(|e| e.to_str()), Some("rs" | "c")) {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemd_properties(base: &Path) -> Vec<String> {
    let b = base.display();
    vec![
        "User=1000".into(),
        "Group=1000".into(),
        "PrivateMounts=yes".into(),
        "PrivateNetwork=yes".into(),
        "PrivateTmp=yes".into(),
        "PrivateDevices=yes".into(),
        "ProtectSystem=strict".into(),
        "ProtectHome=tmpfs".into(),
        format!("BindPaths={b}"),
        format!("ReadWritePaths={b}"),
        format!("BindReadOnlyPaths={COPY_NIX}:/nix {VENDOR_DIR}"),
        "InaccessiblePaths=/run".into(),
        "NoNewPrivileges=yes".into(),
        "CapabilityBoundingSet=".into(),
        "AmbientCapabilities=".into(),
        "ProtectKernelTunables=yes".into(),
        "ProtectKernelModules=yes".into(),
        "ProtectKernelLogs=yes".into(),
        "ProtectControlGroups=yes".into(),
        "ProtectClock=yes".into(),
        "RestrictSUIDSGID=yes".into(),
        "MemoryMax=6G".into(),
        "TasksMax=256".into(),
        "Nice=10".into(),
        "IOWeight=50".into(),
    ]
}

pub fn run_nix_rebuild(apply: bool) -> Result<serde_json::Value> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = apply;
        bail!("nix-rebuild is only supported on pi-node Linux x86_64");
    }

    #[cfg(target_os = "linux")]
    {
        ensure!(
            unsafe { libc::geteuid() } == 1000
                && unsafe { libc::getegid() } == 1000
                && std::env::consts::ARCH == "x86_64",
            "run as pi-node UID/GID 1000 on x86_64"
        );
        let copy = Path::new(COPY_NIX);
        let old = Path::new(OLD_SRC);
        let vendor = Path::new(VENDOR_DIR);
        let cargo_p = copy.join("store").join(CARGO_REL);
        let rustc_p = copy.join("store").join(RUSTC_REL);

        for p in [copy, &copy.join("store"), &cargo_p, &rustc_p, old, vendor] {
            let meta = fs::symlink_metadata(p)
                .with_context(|| format!("missing existing dependency: {}", p.display()))?;
            ensure!(
                !meta.file_type().is_symlink(),
                "symlink dependency refused: {}",
                p.display()
            );
        }

        let mut facts = BTreeMap::new();
        for p in [&cargo_p, &rustc_p] {
            let meta = fs::metadata(p)?;
            facts.insert(
                p.display().to_string(),
                serde_json::json!({
                    "sha256": sha256_hex(&fs::read(p)?),
                    "inode": meta.ino(),
                    "device": meta.dev(),
                    "mode": meta.mode(),
                }),
            );
        }

        if !apply {
            return Ok(serde_json::json!({
                "existing_runtime": facts,
                "host_store_visible": Path::new("/nix/store").exists(),
            }));
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let base =
            PathBuf::from("/home/maakie").join(format!("vnr-{}-{stamp}", std::process::id()));
        create_dir_exclusive(&base)?;
        for name in ["source", "home", "tmp", "cargo-home", "cache"] {
            create_dir_exclusive(&base.join(name))?;
        }

        let mut paths = vec![
            old.join("Cargo.toml"),
            old.join("Cargo.lock"),
            old.join("veil-node/Cargo.toml"),
            old.join("veil-common/Cargo.toml"),
            old.join("xtask/Cargo.toml"),
            old.join("veil-ebpf/Cargo.toml"),
            old.join("assets/veil_xdp_kern.o"),
        ];
        for crate_dir in ["veil-node", "veil-common", "veil-ebpf", "xtask"] {
            collect_rs_and_c(&old.join(crate_dir).join("src"), &mut paths)?;
        }

        let mut manifest = BTreeMap::new();
        for path in &paths {
            let rel = path.strip_prefix(old)?;
            let meta = fs::symlink_metadata(path)?;
            ensure!(
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && fs::canonicalize(path)? == *path,
                "unknown source path: {}",
                path.display()
            );
            let target = base.join("source").join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = fs::read(path)?;
            fs::write(&target, &bytes)?;
            manifest.insert(rel.display().to_string(), sha256_hex(&bytes));
        }

        fs::write(
            base.join("source-manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        let unit = format!(
            "veil-nix-build-{}.service",
            base.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("run")
                .trim_start_matches("vnr-")
        );
        let state = Command::new("systemctl")
            .args(["show", &unit, "-p", "LoadState", "--value"])
            .output()?;
        ensure!(
            String::from_utf8_lossy(&state.stdout).trim() == "not-found",
            "preserve existing transient unit"
        );

        let host_mnt_ns = fs::metadata("/proc/self/ns/mnt")?.ino();
        let self_exe = std::env::current_exe()?;
        let mut cmd = vec![
            "systemd-run".to_string(),
            format!("--unit={unit}"),
            "--wait".into(),
            "--pipe".into(),
            "--collect".into(),
            "--service-type=exec".into(),
            format!("--working-directory={}", base.join("source").display()),
        ];
        for prop in systemd_properties(&base) {
            cmd.push(format!("--property={prop}"));
        }
        cmd.extend([
            self_exe.display().to_string(),
            "nix-rebuild-worker".into(),
            base.display().to_string(),
            host_mnt_ns.to_string(),
        ]);

        let status = Command::new("sudo").arg("-n").args(&cmd).status()?;
        ensure!(status.success(), "transient nix-rebuild worker failed");

        for (rel, expected_hash) in &manifest {
            ensure!(
                sha256_hex(&fs::read(old.join(rel))?) == *expected_hash,
                "existing workspace source changed: {rel}"
            );
        }

        let out = serde_json::json!({
            "exit_code": status.code().unwrap_or(0),
            "workspace": base.display().to_string(),
            "unit": unit,
            "runtime_unchanged": true,
            "old_source_unchanged": true,
        });
        fs::write(
            base.join("launcher-result.json"),
            serde_json::to_string_pretty(&out)?,
        )?;
        Ok(out)
    }
}

pub fn run_nix_rebuild_worker(base: &Path, host_mnt_ns: u64) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (base, host_mnt_ns);
        bail!("nix-rebuild-worker requires Linux");
    }

    #[cfg(target_os = "linux")]
    {
        ensure!(
            unsafe { libc::geteuid() } == 1000 && unsafe { libc::getegid() } == 1000,
            "build must be unprivileged"
        );
        let status_txt = fs::read_to_string("/proc/self/status")?;
        let mut status_map = BTreeMap::new();
        for line in status_txt.lines() {
            if let Some((k, v)) = line.split_once(':') {
                status_map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        for cap in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
            let hex = status_map.get(cap).map(String::as_str).unwrap_or("1");
            ensure!(
                u64::from_str_radix(hex, 16).unwrap_or(1) == 0,
                "unexpected privilege in {cap}"
            );
        }
        ensure!(
            status_map.get("NoNewPrivs").map(String::as_str) == Some("1"),
            "NoNewPrivs must be 1"
        );
        let my_mnt_ns = fs::metadata("/proc/self/ns/mnt")?.ino();
        ensure!(my_mnt_ns != host_mnt_ns, "mount namespace must be private");
        ensure!(
            !Path::new("/home/maakie/.ssh").exists() && !Path::new("/run/docker.sock").exists(),
            "host credentials/API must be hidden"
        );

        let manifest: BTreeMap<String, String> =
            serde_json::from_slice(&fs::read(base.join("source-manifest.json"))?)?;
        let cargo = format!("/nix/store/{CARGO_REL}");
        let rustc = format!("/nix/store/{RUSTC_REL}");

        let vendor_cfg = format!("source.vendored-sources.directory=\"{VENDOR_DIR}\"");
        let commands = [
            (
                "build",
                vec![
                    "--config",
                    "source.crates-io.replace-with=\"vendored-sources\"",
                    "--config",
                    vendor_cfg.as_str(),
                    "build",
                    "--offline",
                    "--locked",
                    "--jobs",
                    "2",
                    "-p",
                    "veil-node",
                    "--bin",
                    "veil-local-ban",
                ],
            ),
            (
                "regression",
                vec![
                    "--config",
                    "source.crates-io.replace-with=\"vendored-sources\"",
                    "--config",
                    vendor_cfg.as_str(),
                    "test",
                    "--offline",
                    "--locked",
                    "--jobs",
                    "2",
                    "-p",
                    "veil-node",
                    "--lib",
                ],
            ),
        ];

        let mut results = Vec::new();
        for (label, args) in &commands {
            println!("START {label}");
            let start = Instant::now();
            let log = fs::File::create(base.join(format!("{label}.log")))?;
            let log_err = log.try_clone()?;
            let status = Command::new(&cargo)
                .args(args)
                .current_dir(base.join("source"))
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", base.join("home"))
                .env("CARGO_HOME", base.join("cargo-home"))
                .env("CARGO_TARGET_DIR", base.join("target"))
                .env("CARGO_INCREMENTAL", "0")
                .env("TMPDIR", base.join("tmp"))
                .env("XDG_CACHE_HOME", base.join("cache"))
                .env("LANG", "C.UTF-8")
                .env("RUSTC", &rustc)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log))
                .stderr(Stdio::from(log_err))
                .status()?;
            results.push(serde_json::json!({
                "label": label,
                "exit_code": status.code().unwrap_or(-1),
                "elapsed_seconds": start.elapsed().as_secs_f64(),
            }));
            ensure!(status.success(), "{label} failed; see retained log");
            println!("PASS {label}");
        }

        for (rel, expected_hash) in &manifest {
            ensure!(
                sha256_hex(&fs::read(base.join("source").join(rel))?) == *expected_hash,
                "source changed during build: {rel}"
            );
        }

        let bin = base.join("target/debug/veil-local-ban");
        let report = serde_json::json!({
            "commands": results,
            "binary": {
                "path": bin.display().to_string(),
                "sha256": sha256_hex(&fs::read(&bin)?),
                "size": fs::metadata(&bin)?.len(),
            },
            "source_unchanged": true,
            "complete": true,
        });
        fs::write(
            base.join("worker-result.json"),
            serde_json::to_string_pretty(&report)?,
        )?;
        Ok(())
    }
}
