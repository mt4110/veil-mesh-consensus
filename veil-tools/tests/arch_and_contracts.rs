use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use veil_tools::{contracts, pki};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("veil-tools must live inside workspace root")
        .to_path_buf()
}

fn fresh_temp_dir(prefix: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn walk_for_python(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "artifacts" | "node_modules"
        ) {
            continue;
        }
        if path.is_dir() {
            walk_for_python(&path, found);
        } else if path.extension().and_then(|e| e.to_str()) == Some("py") {
            found.push(path);
        }
    }
}

#[test]
fn repository_contains_zero_python_files() {
    let root = workspace_root();
    let mut py_files = Vec::new();
    walk_for_python(&root, &mut py_files);
    assert!(
        py_files.is_empty(),
        "repository must contain zero .py files, found: {py_files:?}"
    );
}

#[test]
fn tui_contains_no_python_invocation() {
    let tui_src = fs::read_to_string(workspace_root().join("veil-node/src/tui.rs"))
        .expect("read veil-node/src/tui.rs");
    assert!(
        !tui_src.contains("\"python3\"") && !tui_src.contains("\"python\""),
        "veil-node/src/tui.rs must not spawn Python"
    );
}

#[test]
fn pki_full_lifecycle_and_negative_controls() {
    if pki::check_openssl_v3().is_err() {
        // OpenSSL >= 3 not available in minimal environment; skip gracefully.
        return;
    }
    let root = fresh_temp_dir("veil-tools-pki-test");
    let valid_name = format!(
        "n{}.n{}.c{}.c{}.veil.invalid",
        "a".repeat(32),
        "b".repeat(32),
        "c".repeat(32),
        "d".repeat(32)
    );
    assert!(pki::is_valid_tls_name(&valid_name));
    assert!(!pki::is_valid_tls_name("*.veil.invalid"));

    pki::init_ca(&root.join("ca"), 365).expect("init-ca");
    pki::request(&root.join("req")).expect("request");
    pki::issue(
        &root.join("ca"),
        &root.join("req/node.csr.der"),
        &valid_name,
        &root.join("issued"),
        30,
    )
    .expect("issue");
    pki::bundle(
        &root.join("req"),
        &root.join("issued"),
        &root.join("issued/revoked.txt"),
        &root.join("tls"),
    )
    .expect("bundle");

    let inspected = pki::inspect(&root.join("tls/node.cert.der")).expect("inspect");
    assert!(inspected.contains("sha256="));

    // Overwrite refusal
    assert!(pki::bundle(
        &root.join("req"),
        &root.join("issued"),
        &root.join("issued/revoked.txt"),
        &root.join("tls"),
    )
    .is_err());

    // Wrong private key rejected
    pki::request(&root.join("other-req")).expect("other-req");
    assert!(pki::bundle(
        &root.join("other-req"),
        &root.join("issued"),
        &root.join("issued/revoked.txt"),
        &root.join("mismatch"),
    )
    .is_err());

    // Wildcard and >90-day validity rejected
    assert!(pki::issue(
        &root.join("ca"),
        &root.join("req/node.csr.der"),
        "*.veil.invalid",
        &root.join("wild"),
        30,
    )
    .is_err());
    assert!(pki::issue(
        &root.join("ca"),
        &root.join("req/node.csr.der"),
        &valid_name,
        &root.join("too-long"),
        91,
    )
    .is_err());

    // Revoked leaf cannot be bundled
    pki::revoke(
        &root.join("issued/node.cert.der"),
        &root.join("issued/revoked.txt"),
        &root.join("revoked.txt"),
    )
    .expect("revoke");
    assert!(pki::bundle(
        &root.join("req"),
        &root.join("issued"),
        &root.join("revoked.txt"),
        &root.join("revoked-bundle"),
    )
    .is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ustar_package_build_verify_and_tamper_rejection() {
    let root = fresh_temp_dir("veil-tools-pkg-test");
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).expect("mkdir src");

    let bin_bytes = b"#!/bin/sh\necho veil\n";
    let cfg_bytes = b"{\"scope\":\"10.99.0.1/tcp/18443\"}\n";
    let bin_path = src_dir.join("veil-local-ban");
    let cfg_path = src_dir.join("scope.json");
    fs::write(&bin_path, bin_bytes).expect("write bin");
    fs::write(&cfg_path, cfg_bytes).expect("write cfg");

    let modes: BTreeMap<String, u32> = [
        ("veil-local-ban".to_string(), 0o755),
        ("scope.json".to_string(), 0o644),
        ("manifest.json".to_string(), 0o644),
    ]
    .into_iter()
    .collect();

    let catalog_json = serde_json::json!({
        "version": 2,
        "files": {
            "veil-local-ban": {
                "path": "src/veil-local-ban",
                "sha256": pki::sha256_hex(bin_bytes),
            },
            "scope.json": {
                "path": "src/scope.json",
                "sha256": pki::sha256_hex(cfg_bytes),
            }
        }
    });
    let catalog_bytes = serde_json::to_vec_pretty(&catalog_json).expect("json");
    let catalog_path = root.join("catalog.json");
    fs::write(&catalog_path, &catalog_bytes).expect("write catalog");
    let catalog_sha = pki::sha256_hex(&catalog_bytes);

    let pinned = contracts::load_catalog(&catalog_path, &catalog_sha, &modes).expect("catalog");
    let archive = root.join("trial.tar.gz");
    let report = contracts::build_ustar_package(&archive, &modes, &pinned).expect("build");
    assert_eq!(report.files.len(), 2);

    // Existing package must not be overwritten
    assert!(contracts::build_ustar_package(&archive, &modes, &pinned).is_err());

    // Tampered pinned hash must fail verify
    let mut wrong_pinned = pinned.clone();
    wrong_pinned.get_mut("scope.json").unwrap().1 = "0".repeat(64);
    assert!(contracts::verify_ustar_package(&archive, &modes, &wrong_pinned).is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn namespace_classifier_accepts_valid_and_rejects_partial_or_conflicting() {
    let absent = contracts::NamespaceState {
        namespace: false,
        path_exists: false,
        path_safe: false,
        host: vec![],
        routes: vec![],
        peer: vec![],
        peer_routes: vec![],
        pids: vec![],
    };
    assert_eq!(
        contracts::classify_namespace_state(&absent).expect("absent"),
        contracts::NamespaceClassification::Absent
    );

    let valid = contracts::NamespaceState {
        namespace: true,
        path_exists: true,
        path_safe: true,
        host: vec![contracts::InterfaceRow {
            ifindex: 10,
            ifname: contracts::TEST_HOST_IF.into(),
            flags: vec!["UP".into()],
            mtu: 1500,
            address: Some(contracts::TEST_HOST_MAC.into()),
            master: None,
            ifalias: None,
            link_index: Some(11),
            linkinfo: Some(contracts::LinkInfo {
                info_kind: Some("veth".into()),
            }),
            xdp: None,
            addr_info: vec![contracts::AddrInfo {
                family: "inet".into(),
                local: "10.99.0.1".into(),
                prefixlen: 24,
            }],
        }],
        routes: vec![contracts::RouteRow {
            dst: Some("10.99.0.0/24".into()),
            dev: Some(contracts::TEST_HOST_IF.into()),
            gateway: None,
            table: Some("main".into()),
            route_type: Some("unicast".into()),
            prefsrc: Some("10.99.0.1".into()),
        }],
        peer: vec![
            contracts::InterfaceRow {
                ifindex: 1,
                ifname: "lo".into(),
                flags: vec!["UP".into()],
                mtu: 65536,
                address: None,
                master: None,
                ifalias: None,
                link_index: None,
                linkinfo: None,
                xdp: None,
                addr_info: vec![],
            },
            contracts::InterfaceRow {
                ifindex: 11,
                ifname: contracts::TEST_PEER_IF.into(),
                flags: vec!["UP".into()],
                mtu: 1500,
                address: Some(contracts::TEST_PEER_MAC.into()),
                master: None,
                ifalias: None,
                link_index: Some(10),
                linkinfo: Some(contracts::LinkInfo {
                    info_kind: Some("veth".into()),
                }),
                xdp: None,
                addr_info: vec![contracts::AddrInfo {
                    family: "inet".into(),
                    local: "10.99.0.66".into(),
                    prefixlen: 24,
                }],
            },
        ],
        peer_routes: vec![contracts::RouteRow {
            dst: Some("10.99.0.0/24".into()),
            dev: Some(contracts::TEST_PEER_IF.into()),
            gateway: None,
            table: Some("main".into()),
            route_type: Some("unicast".into()),
            prefsrc: Some("10.99.0.66".into()),
        }],
        pids: vec![],
    };
    assert_eq!(
        contracts::classify_namespace_state(&valid).expect("valid"),
        contracts::NamespaceClassification::VerifiedExisting
    );

    // Active PID must be refused
    let mut with_pid = valid.clone();
    with_pid.pids.push(4242);
    assert!(contracts::classify_namespace_state(&with_pid).is_err());

    // Partial layout (namespace absent, host interface present) must be refused
    let mut partial = valid.clone();
    partial.namespace = false;
    partial.path_exists = false;
    assert!(contracts::classify_namespace_state(&partial).is_err());
}
