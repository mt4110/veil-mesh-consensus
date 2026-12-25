//! Pure-Rust port of `scripts/wal-startup-check.py`:
//! black-box initial state/recovery checks retaining all evidence and fixture keys.

use crate::pki::{create_dir_exclusive, run_pki_check, sha256_hex};
use anyhow::{bail, ensure, Context, Result};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn run_bin(binary: &Path, args: &[String], expect_ok: bool) -> Result<(String, String)> {
    let output = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to run {}", binary.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if output.status.success() != expect_ok {
        bail!(
            "unexpected exit {:?} (expected ok={expect_ok}): {}",
            output.status.code(),
            &stderr[..stderr.len().min(500)]
        );
    }
    Ok((stdout, stderr))
}

fn stop_child(child: &mut Child) {
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGINT);
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn make_control_dir() -> Result<PathBuf> {
    let base = env::var("VEIL_TEST_TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = PathBuf::from(base).join(format!("veil-wal-control-{}-{stamp}", std::process::id()));
    create_dir_exclusive(&dir)?;
    Ok(dir)
}

fn parse_field<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::trim))
}

pub fn run_wal_startup_check(binary: &Path, output_dir: &Path) -> Result<serde_json::Value> {
    let binary = fs::canonicalize(binary)
        .with_context(|| format!("binary not found: {}", binary.display()))?;
    create_dir_exclusive(output_dir)?;
    let root = fs::canonicalize(output_dir)?;
    let control_root = make_control_dir()?;
    let mut checks = Vec::new();

    let fixture = root.join("pki");
    let _ = run_pki_check(&binary, &fixture)?;

    let key = fixture.join("consensus.pk8");
    let permit = fixture.join("consensus.pk8.bootstrap");
    let permit_text = fs::read_to_string(&permit)?;
    let public = permit_text
        .lines()
        .nth(2)
        .ok_or_else(|| anyhow::anyhow!("malformed bootstrap permit"))?
        .trim()
        .to_string();

    let base: Vec<String> = vec![
        "--node-id".into(),
        "a".into(),
        "--listen".into(),
        "127.0.0.1:5100".into(),
        "--cluster-id".into(),
        "pki-check".into(),
        "--config-epoch".into(),
        "1".into(),
        "--member".into(),
        format!("a@127.0.0.1:5100={public}"),
        "--key-file".into(),
        key.display().to_string(),
        "--approval-public-key".into(),
        "1122334455667788112233445566778811223344556677881122334455667788".into(),
        "--scope".into(),
        "192.0.2.10/tcp/443".into(),
    ];

    let wal = root.join("state/node.wal");
    let mut normal = base.clone();
    normal.extend([
        "--tls-dir".into(),
        fixture.join("tls").display().to_string(),
        "--wal-file".into(),
        wal.display().to_string(),
    ]);

    let key_hash = sha256_hex(&fs::read(&key)?);
    let initial = fs::read(&permit)?;

    let mut missing_args = normal.clone();
    missing_args.extend([
        "--control-socket".into(),
        root.join("missing.sock").display().to_string(),
        "--ebpf-obj".into(),
        root.join("does-not-exist.o").display().to_string(),
    ]);
    let (_, stderr) = run_bin(&binary, &missing_args, false)?;
    ensure!(
        stderr.contains("Existing WAL required"),
        "expected missing WAL error, got: {stderr}"
    );
    ensure!(
        !wal.parent().expect("wal parent").exists() && !root.join("missing.sock").exists(),
        "startup created state/socket on missing WAL"
    );
    ensure!(fs::read(&permit)? == initial, "permit changed unexpectedly");
    checks.push("normal startup with missing WAL fails before XDP/control/state creation");

    let _ = run_bin(
        &binary,
        &[
            "--init-key".into(),
            "--node-id".into(),
            "a".into(),
            "--key-file".into(),
            key.display().to_string(),
        ],
        false,
    )?;
    ensure!(fs::read(&permit)? == initial, "init-key modified permit");
    checks.push("init-key cannot reissue initial-state permission for existing identity");

    let sentinel = root.join("retained-existing.wal");
    fs::write(&sentinel, b"existing evidence")?;
    #[cfg(unix)]
    fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o600))?;
    let mut init_existing = base.clone();
    init_existing.extend([
        "--init-state".into(),
        "--wal-file".into(),
        sentinel.display().to_string(),
    ]);
    let _ = run_bin(&binary, &init_existing, false)?;
    ensure!(
        fs::read(&sentinel)? == b"existing evidence" && fs::read(&permit)? == initial,
        "init-state mutated existing WAL or permit"
    );
    checks.push("init-state refuses an existing WAL without consuming permission");

    let mut init_fresh = base.clone();
    init_fresh.extend([
        "--init-state".into(),
        "--wal-file".into(),
        wal.display().to_string(),
    ]);
    let _ = run_bin(&binary, &init_fresh, true)?;
    let claimed = fs::read(&permit)?;
    ensure!(
        fs::metadata(&wal)?.len() > 0 && claimed.ends_with(b"CLAIMED\n"),
        "initial WAL or CLAIMED permit missing"
    );
    checks.push("explicit initial WAL succeeds once without listeners or XDP");

    let mut init_second = base.clone();
    init_second.extend([
        "--init-state".into(),
        "--wal-file".into(),
        root.join("second/node.wal").display().to_string(),
    ]);
    let _ = run_bin(&binary, &init_second, false)?;
    ensure!(
        !root.join("second").exists(),
        "second bootstrap created directory"
    );
    checks.push("same identity cannot bootstrap another state path");

    let launch_and_stop = |label: &str| -> Result<u64> {
        let sock = control_root.join(format!("{label}.sock"));
        let stdout_f = fs::File::create(root.join(format!("{label}.stdout")))?;
        let stderr_f = fs::File::create(root.join(format!("{label}.stderr")))?;
        let mut launch_args = normal.clone();
        launch_args.extend(["--control-socket".into(), sock.display().to_string()]);
        let mut child = Command::new(&binary)
            .args(&launch_args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_f))
            .stderr(Stdio::from(stderr_f))
            .spawn()?;

        let res = (|| -> Result<u64> {
            let deadline = Instant::now() + Duration::from_secs(12);
            while Instant::now() < deadline {
                if let Some(status) = child.try_wait()? {
                    let err_txt = fs::read_to_string(root.join(format!("{label}.stderr")))
                        .unwrap_or_default();
                    bail!(
                        "daemon exited ({status}): {}",
                        &err_txt[..err_txt.len().min(500)]
                    );
                }
                if sock.exists() {
                    let (status_out, _) = run_bin(
                        &binary,
                        &[
                            "--status-local".into(),
                            "--control-socket".into(),
                            sock.display().to_string(),
                        ],
                        true,
                    )?;
                    let role = parse_field(&status_out, "role");
                    let commit_idx: u64 = parse_field(&status_out, "commit_index")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if role == Some("Leader") && commit_idx >= 1 {
                        let alternate = root.join(format!("{label}-alternate.wal"));
                        fs::write(&alternate, fs::read(&wal)?)?;
                        #[cfg(unix)]
                        fs::set_permissions(&alternate, fs::Permissions::from_mode(0o600))?;
                        let dup_sock = root.join(format!("{label}-duplicate.sock"));
                        let mut dup_args = base.clone();
                        dup_args.extend([
                            "--tls-dir".into(),
                            fixture.join("tls").display().to_string(),
                            "--wal-file".into(),
                            alternate.display().to_string(),
                            "--control-socket".into(),
                            dup_sock.display().to_string(),
                        ]);
                        let (_, dup_err) = run_bin(&binary, &dup_args, false)?;
                        ensure!(
                            dup_err.contains("already in use"),
                            "expected lock refusal, got: {dup_err}"
                        );
                        ensure!(!dup_sock.exists(), "duplicate daemon created socket");
                        let term: u64 = parse_field(&status_out, "term")
                            .ok_or_else(|| anyhow::anyhow!("missing term in status"))?
                            .parse()?;
                        return Ok(term);
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
            bail!("daemon did not elect/commit within 12s");
        })();

        stop_child(&mut child);
        res
    };

    let term = launch_and_stop("first")?;
    checks.push("actual daemon elects/commits and locks signing identity across WAL paths");

    let saved = fs::read(&wal)?;
    let retained = root.join("retained-after-vote.wal");
    fs::rename(&wal, &retained)?;

    let mut lost_args = normal.clone();
    lost_args.extend([
        "--control-socket".into(),
        root.join("lost.sock").display().to_string(),
    ]);
    let (_, lost_err) = run_bin(&binary, &lost_args, false)?;
    ensure!(lost_err.contains("Existing WAL required"));
    ensure!(!wal.exists() && !root.join("lost.sock").exists());

    let _ = run_bin(&binary, &init_fresh, false)?;
    ensure!(
        !wal.exists() && fs::read(&retained)? == saved && fs::read(&permit)? == claimed,
        "lost WAL was reinitialized"
    );
    checks.push("after a durable vote, lost WAL cannot restart or be reinitialized");

    for (label, data) in [
        ("empty", b"".as_slice()),
        ("corrupt", b"not a WAL".as_slice()),
    ] {
        let bad = root.join(format!("{label}.wal"));
        fs::write(&bad, data)?;
        #[cfg(unix)]
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o600))?;
        let bad_sock = root.join(format!("{label}.sock"));
        let mut bad_args = base.clone();
        bad_args.extend([
            "--tls-dir".into(),
            fixture.join("tls").display().to_string(),
            "--wal-file".into(),
            bad.display().to_string(),
            "--control-socket".into(),
            bad_sock.display().to_string(),
        ]);
        let _ = run_bin(&binary, &bad_args, false)?;
        ensure!(fs::read(&bad)? == data && !bad_sock.exists());
    }
    checks.push("empty/corrupted WALs are preserved and cannot start voting");

    fs::rename(&retained, &wal)?;
    ensure!(fs::read(&wal)? == saved);
    let restored_term = launch_and_stop("restored")?;
    ensure!(restored_term > term, "restored term did not advance");
    checks.push("exact retained WAL restores progress using unchanged signing key");

    ensure!(
        sha256_hex(&fs::read(&key)?) == key_hash && fs::read(&permit)? == claimed,
        "signing key or permit mutated"
    );

    let result = serde_json::json!({
        "success": true,
        "checks": checks,
        "scope": "loopback daemon; no XDP attachment",
        "control_directory": control_root.display().to_string(),
    });
    fs::write(
        root.join("result.json"),
        format!("{}\n", serde_json::to_string_pretty(&result)?),
    )?;
    for c in &checks {
        println!("PASS: {c}");
    }
    Ok(result)
}
