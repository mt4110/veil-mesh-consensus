//! Explicit offline TLS provisioning & preflight verification in pure Rust
//! (with OpenSSL >= 3 for X.509/PKCS#8 DER compatibility).
//!
//! All outputs are created exclusively (`O_CREAT | O_EXCL`); nothing is
//! overwritten or removed. Keep `init-ca` and `issue` on a separate
//! administrative host.

use anyhow::{bail, ensure, Context, Result};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

pub const LIMIT: usize = 16_384;
pub const REVOKED_LIMIT: usize = 65 * 4096;

pub fn sha256_hex(data: &[u8]) -> String {
    digest(&SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates exact configuration-bound TLS SAN:
/// `n<32hex>.n<32hex>.c<32hex>.c<32hex>.veil.invalid`
pub fn is_valid_tls_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() != 6 || parts[4] != "veil" || parts[5] != "invalid" {
        return false;
    }
    let check_label = |label: &str, prefix: u8| -> bool {
        label.len() == 33 && label.as_bytes()[0] == prefix && is_lower_hex(&label[1..], 32)
    };
    check_label(parts[0], b'n')
        && check_label(parts[1], b'n')
        && check_label(parts[2], b'c')
        && check_label(parts[3], b'c')
}

pub fn check_openssl_v3() -> Result<String> {
    let out = openssl(&["version"], None)?;
    let version = String::from_utf8(out)
        .context("openssl version output is not UTF-8")?
        .trim()
        .to_string();
    let rest = version
        .strip_prefix("OpenSSL ")
        .ok_or_else(|| anyhow::anyhow!("OpenSSL >= 3 is required (got: {version})"))?;
    let major_str = rest
        .split('.')
        .next()
        .ok_or_else(|| anyhow::anyhow!("OpenSSL >= 3 is required (got: {version})"))?;
    let major: u32 = major_str
        .parse()
        .with_context(|| format!("OpenSSL >= 3 is required (got: {version})"))?;
    ensure!(major >= 3, "OpenSSL >= 3 is required (got: {version})");
    Ok(version)
}

fn openssl(args: &[&str], stdin_data: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut cmd = Command::new("openssl");
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn openssl {}", args.first().unwrap_or(&"")))?;

    if let Some(data) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data)?;
        }
    }

    let output = child.wait_with_output()?;
    if !output.status.success() {
        // Never echo stdout: genpkey/pkcs8 stdout can contain private key bytes.
        bail!(
            "openssl {} failed (exit {:?})",
            args.first().unwrap_or(&""),
            output.status.code()
        );
    }
    Ok(output.stdout)
}

pub fn read_bounded(path: &Path, secret: bool, limit: usize) -> Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)
        .with_context(|| format!("cannot stat input: {}", path.display()))?;
    ensure!(
        before.is_file() && !before.file_type().is_symlink(),
        "input must be a regular file: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        let mode = before.permissions().mode();
        ensure!(
            mode & 0o022 == 0,
            "input must not be group/other writable: {}",
            path.display()
        );
        if secret {
            ensure!(
                mode & 0o777 == 0o600,
                "private key must have mode 0600: {}",
                path.display()
            );
        }
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        let opened = file.metadata()?;
        ensure!(
            before.dev() == opened.dev() && before.ino() == opened.ino(),
            "input changed while opening: {}",
            path.display()
        );
    }
    let mut value = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut value)?;
    ensure!(
        value.len() <= limit,
        "input exceeds size limit ({limit} bytes): {}",
        path.display()
    );
    Ok(value)
}

pub fn create_dir_exclusive(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("failed to create exclusive directory: {}", path.display()))
}

pub fn write_exclusive(path: &Path, value: &[u8], mode: u32) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(mode);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create exclusive file: {}", path.display()))?;
    file.write_all(value)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn validate_revoked(value: &[u8]) -> Result<BTreeSet<String>> {
    ensure!(
        value.is_ascii(),
        "revoked fingerprint list must be valid ASCII"
    );
    let text = std::str::from_utf8(value)?;
    let mut set = BTreeSet::new();
    let mut count = 0usize;
    for line in text.lines() {
        count += 1;
        ensure!(count <= 4096, "too many revoked certificate fingerprints");
        ensure!(
            is_lower_hex(line, 64),
            "malformed revoked certificate fingerprint"
        );
        ensure!(
            set.insert(line.to_string()),
            "duplicate revoked certificate fingerprint"
        );
    }
    Ok(set)
}

fn random_serial_hex() -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 16];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("0x{hex}"))
}

fn generate_p256_pkcs8_der() -> Result<Vec<u8>> {
    let pem = openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ],
        None,
    )?;
    openssl(
        &["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"],
        Some(&pem),
    )
}

fn certificate_pem(der: &[u8]) -> Result<Vec<u8>> {
    openssl(&["x509", "-inform", "DER", "-outform", "PEM"], Some(der))
}

pub fn init_ca(out: &Path, days: u32) -> Result<()> {
    check_openssl_v3()?;
    ensure!(
        (2..=3650).contains(&days),
        "CA validity must be 2..3650 days"
    );
    create_dir_exclusive(out)?;
    let key_path = out.join("ca.key.der");
    write_exclusive(&key_path, &generate_p256_pkcs8_der()?, 0o600)?;
    let serial = random_serial_hex()?;
    let days_s = days.to_string();
    let key_s = key_path.to_str().context("non-UTF-8 path")?;
    let cert = openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            key_s,
            "-keyform",
            "DER",
            "-subj",
            "/CN=Veil mesh offline CA",
            "-days",
            &days_s,
            "-sha256",
            "-set_serial",
            &serial,
            "-outform",
            "DER",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ],
        None,
    )?;
    write_exclusive(&out.join("ca.cert.der"), &cert, 0o600)?;
    Ok(())
}

pub fn request(out: &Path) -> Result<()> {
    check_openssl_v3()?;
    create_dir_exclusive(out)?;
    let key_path = out.join("node.key.der");
    write_exclusive(&key_path, &generate_p256_pkcs8_der()?, 0o600)?;
    let key_s = key_path.to_str().context("non-UTF-8 path")?;
    let csr = openssl(
        &[
            "req",
            "-new",
            "-key",
            key_s,
            "-keyform",
            "DER",
            "-subj",
            "/CN=Veil mesh node",
            "-outform",
            "DER",
        ],
        None,
    )?;
    write_exclusive(&out.join("node.csr.der"), &csr, 0o600)?;
    Ok(())
}

fn verify_public_pair(out: &Path, ca: &[u8], cert: &[u8], name: &str) -> Result<()> {
    let ca_pem_path = out.join("verification-ca.pem");
    let node_pem_path = out.join("verification-node.pem");
    write_exclusive(&ca_pem_path, &certificate_pem(ca)?, 0o600)?;
    write_exclusive(&node_pem_path, &certificate_pem(cert)?, 0o600)?;
    let ca_s = ca_pem_path.to_str().context("non-UTF-8 path")?;
    let node_s = node_pem_path.to_str().context("non-UTF-8 path")?;
    for purpose in ["sslclient", "sslserver"] {
        openssl(
            &[
                "verify",
                "-CAfile",
                ca_s,
                "-no-CApath",
                "-no-CAstore",
                "-purpose",
                purpose,
                "-verify_hostname",
                name,
                node_s,
            ],
            None,
        )?;
    }
    Ok(())
}

pub fn issue(ca_dir: &Path, csr: &Path, tls_name: &str, out: &Path, days: u32) -> Result<()> {
    check_openssl_v3()?;
    ensure!(
        is_valid_tls_name(tls_name) && (1..=90).contains(&days),
        "expected exact configuration-bound TLS name and 1..90 validity days"
    );
    let ca_key_path = ca_dir.join("ca.key.der");
    let ca_cert_path = ca_dir.join("ca.cert.der");
    // Validate permissions before handing paths to OpenSSL.
    let _ = read_bounded(&ca_key_path, true, LIMIT)?;
    let ca = read_bounded(&ca_cert_path, false, LIMIT)?;
    let csr_bytes = read_bounded(csr, false, LIMIT)?;
    openssl(
        &["req", "-verify", "-inform", "DER", "-noout"],
        Some(&csr_bytes),
    )?;
    let checkend_secs = (u64::from(days) * 86_400 + 60).to_string();
    openssl(
        &[
            "x509",
            "-inform",
            "DER",
            "-checkend",
            &checkend_secs,
            "-noout",
        ],
        Some(&ca),
    )?;

    create_dir_exclusive(out)?;
    let extensions = format!(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{tls_name}\n"
    );
    let ext_path = out.join("leaf.ext");
    write_exclusive(&ext_path, extensions.as_bytes(), 0o600)?;

    let serial = random_serial_hex()?;
    let days_s = days.to_string();
    let csr_s = csr.to_str().context("non-UTF-8 path")?;
    let ca_cert_s = ca_cert_path.to_str().context("non-UTF-8 path")?;
    let ca_key_s = ca_key_path.to_str().context("non-UTF-8 path")?;
    let ext_s = ext_path.to_str().context("non-UTF-8 path")?;

    let cert = openssl(
        &[
            "x509",
            "-req",
            "-inform",
            "DER",
            "-in",
            csr_s,
            "-CA",
            ca_cert_s,
            "-CAform",
            "DER",
            "-CAkey",
            ca_key_s,
            "-CAkeyform",
            "DER",
            "-set_serial",
            &serial,
            "-days",
            &days_s,
            "-sha256",
            "-extfile",
            ext_s,
            "-outform",
            "DER",
        ],
        None,
    )?;

    verify_public_pair(out, &ca, &cert, tls_name)?;
    write_exclusive(&out.join("ca.cert.der"), &ca, 0o600)?;
    write_exclusive(&out.join("node.cert.der"), &cert, 0o600)?;
    write_exclusive(&out.join("revoked.txt"), b"", 0o600)?;
    let identity = format!("{tls_name}\nsha256={}\n", sha256_hex(&cert));
    write_exclusive(&out.join("identity.txt"), identity.as_bytes(), 0o600)?;
    Ok(())
}

pub fn bundle(
    request_dir: &Path,
    issued_dir: &Path,
    revoked_path: &Path,
    out: &Path,
) -> Result<()> {
    check_openssl_v3()?;
    let private = read_bounded(&request_dir.join("node.key.der"), true, LIMIT)?;
    let cert = read_bounded(&issued_dir.join("node.cert.der"), false, LIMIT)?;
    let ca = read_bounded(&issued_dir.join("ca.cert.der"), false, LIMIT)?;
    let revoked = read_bounded(revoked_path, false, REVOKED_LIMIT)?;
    let deny = validate_revoked(&revoked)?;
    ensure!(
        !deny.contains(&sha256_hex(&cert)),
        "cannot install a revoked certificate"
    );
    let pub_key = openssl(&["pkey", "-inform", "DER", "-pubout"], Some(&private))?;
    let cert_key = openssl(
        &["x509", "-inform", "DER", "-pubkey", "-noout"],
        Some(&cert),
    )?;
    ensure!(
        pub_key == cert_key,
        "certificate and private key do not match"
    );
    create_dir_exclusive(out)?;
    for (filename, value) in [
        ("node.key.der", private.as_slice()),
        ("node.cert.der", cert.as_slice()),
        ("ca.cert.der", ca.as_slice()),
        ("revoked.txt", revoked.as_slice()),
    ] {
        write_exclusive(&out.join(filename), value, 0o600)?;
    }
    Ok(())
}

pub fn revoke(certificate: &Path, previous: &Path, out: &Path) -> Result<()> {
    check_openssl_v3()?;
    let cert = read_bounded(certificate, false, LIMIT)?;
    openssl(&["x509", "-inform", "DER", "-noout"], Some(&cert))?;
    let prev_bytes = read_bounded(previous, false, REVOKED_LIMIT)?;
    let mut set = validate_revoked(&prev_bytes)?;
    set.insert(sha256_hex(&cert));
    let mut body = String::new();
    for entry in &set {
        body.push_str(entry);
        body.push('\n');
    }
    validate_revoked(body.as_bytes())?;
    write_exclusive(out, body.as_bytes(), 0o600)?;
    Ok(())
}

pub fn inspect(certificate: &Path) -> Result<String> {
    check_openssl_v3()?;
    let value = read_bounded(certificate, false, LIMIT)?;
    let details = openssl(
        &[
            "x509",
            "-inform",
            "DER",
            "-noout",
            "-dates",
            "-subject",
            "-ext",
            "subjectAltName",
        ],
        Some(&value),
    )?;
    let mut out = String::from_utf8(details)?;
    out.push_str(&format!("sha256={}\n", sha256_hex(&value)));
    Ok(out)
}

fn run_cmd(binary: &Path, args: &[String], expect_ok: bool) -> Result<String> {
    let output = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to execute {}", binary.display()))?;
    if output.status.success() != expect_ok {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "unexpected exit {:?} (expected ok={expect_ok}): {} {}",
            output.status.code(),
            binary.display(),
            &stderr[..stderr.len().min(500)]
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn extract_node_pubkey(stdout: &str, node_id: &str) -> Result<String> {
    let prefix = format!("{node_id} ");
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            let trimmed = rest.trim();
            if is_lower_hex(trimmed, 64) {
                return Ok(trimmed.to_string());
            }
        }
    }
    bail!("missing public key output for node '{node_id}'")
}

/// Pure-Rust port of `scripts/tls-pki-check.py`:
/// offline issuance + daemon startup rejection checks before WAL/control creation.
pub fn run_pki_check(binary: &Path, output_dir: &Path) -> Result<serde_json::Value> {
    let binary = fs::canonicalize(binary)
        .with_context(|| format!("binary not found: {}", binary.display()))?;
    create_dir_exclusive(output_dir)?;
    let root = fs::canonicalize(output_dir)?;
    let mut passed = Vec::new();

    let key_file = root.join("consensus.pk8");
    let init_out = run_cmd(
        &binary,
        &[
            "--init-key".into(),
            "--node-id".into(),
            "a".into(),
            "--key-file".into(),
            key_file.display().to_string(),
        ],
        true,
    )?;
    let public = extract_node_pubkey(&init_out, "a")?;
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
        "--approval-public-key".into(),
        "1122334455667788112233445566778811223344556677881122334455667788".into(),
        "--scope".into(),
        "192.0.2.10/tcp/443".into(),
    ];

    let mut print_args = base.clone();
    print_args.push("--print-tls-name".into());
    let name = run_cmd(&binary, &print_args, true)?.trim().to_string();

    init_ca(&root.join("ca"), 365)?;
    request(&root.join("request"))?;
    issue(
        &root.join("ca"),
        &root.join("request/node.csr.der"),
        &name,
        &root.join("issued"),
        30,
    )?;
    bundle(
        &root.join("request"),
        &root.join("issued"),
        &root.join("issued/revoked.txt"),
        &root.join("tls"),
    )?;
    passed.push("node CSR -> offline issue -> node bundle".to_string());

    let mut check_args = base.clone();
    check_args.extend([
        "--check-tls".into(),
        "--tls-dir".into(),
        root.join("tls").display().to_string(),
    ]);
    let preflight = run_cmd(&binary, &check_args, true)?;
    ensure!(
        preflight.starts_with("OK node=a "),
        "unexpected preflight stdout: {preflight}"
    );
    passed.push("read-only daemon TLS preflight".to_string());

    let before = sha256_hex(&fs::read(root.join("tls/node.key.der"))?);
    ensure!(
        bundle(
            &root.join("request"),
            &root.join("issued"),
            &root.join("issued/revoked.txt"),
            &root.join("tls"),
        )
        .is_err(),
        "existing bundle must not be overwritten"
    );
    ensure!(
        sha256_hex(&fs::read(root.join("tls/node.key.der"))?) == before,
        "existing bundle key changed"
    );
    passed.push("existing bundle not overwritten".to_string());

    request(&root.join("other-request"))?;
    ensure!(
        bundle(
            &root.join("other-request"),
            &root.join("issued"),
            &root.join("issued/revoked.txt"),
            &root.join("mismatch"),
        )
        .is_err(),
        "wrong node private key must be rejected"
    );
    passed.push("wrong node private key rejected".to_string());

    ensure!(
        issue(
            &root.join("ca"),
            &root.join("request/node.csr.der"),
            "*.veil.invalid",
            &root.join("wildcard"),
            30,
        )
        .is_err(),
        "wildcard identity must be rejected"
    );
    ensure!(
        issue(
            &root.join("ca"),
            &root.join("request/node.csr.der"),
            &name,
            &root.join("long-lived"),
            91,
        )
        .is_err(),
        "excessive validity must be rejected"
    );
    passed.push("wildcard identity and excessive validity rejected".to_string());

    revoke(
        &root.join("issued/node.cert.der"),
        &root.join("issued/revoked.txt"),
        &root.join("revoked.txt"),
    )?;
    ensure!(
        bundle(
            &root.join("request"),
            &root.join("issued"),
            &root.join("revoked.txt"),
            &root.join("revoked-bundle"),
        )
        .is_err(),
        "revoked leaf must not be bundled"
    );
    passed.push("revoked leaf cannot be bundled".to_string());

    for scenario in [
        "missing-tls",
        "missing-key",
        "wrong-context",
        "revoked",
        "bad-mode",
        "ca-private-present",
    ] {
        let trial = root.join(scenario);
        create_dir_exclusive(&trial)?;
        let tls = trial.join("tls");
        create_dir_exclusive(&tls)?;
        for entry in fs::read_dir(root.join("tls"))? {
            let entry = entry?;
            let fname = entry.file_name();
            if scenario == "missing-key" && fname == "node.key.der" {
                continue;
            }
            let target = tls.join(&fname);
            let bytes = fs::read(entry.path())?;
            write_exclusive(&target, &bytes, 0o600)?;
        }
        let mut command = base.clone();
        command.extend([
            "--key-file".into(),
            key_file.display().to_string(),
            "--wal-file".into(),
            trial.join("state/node.wal").display().to_string(),
            "--control-socket".into(),
            trial.join("control.sock").display().to_string(),
        ]);
        if scenario != "missing-tls" {
            command.extend(["--tls-dir".into(), tls.display().to_string()]);
        }
        match scenario {
            "wrong-context" => {
                if let Some(slot) = command.iter_mut().find(|v| *v == "pki-check") {
                    *slot = "other-cluster".to_string();
                }
            }
            "revoked" => {
                fs::write(tls.join("revoked.txt"), fs::read(root.join("revoked.txt"))?)?;
            }
            "bad-mode" => {
                #[cfg(unix)]
                fs::set_permissions(tls.join("node.key.der"), fs::Permissions::from_mode(0o644))?;
            }
            "ca-private-present" => {
                fs::write(
                    tls.join("ca.key.der"),
                    b"forbidden fixture; not a real CA key",
                )?;
            }
            _ => {}
        }
        run_cmd(&binary, &command, false)?;
        ensure!(
            !trial.join("state").exists() && !trial.join("control.sock").exists(),
            "daemon mutated state before rejecting scenario: {scenario}"
        );
        passed.push(format!(
            "daemon startup rejected before mutation: {scenario}"
        ));
    }

    let result = serde_json::json!({
        "success": true,
        "checks": passed,
        "evidence": root.display().to_string(),
    });
    fs::write(
        root.join("result.json"),
        format!("{}\n", serde_json::to_string_pretty(&result)?),
    )?;
    Ok(result)
}
