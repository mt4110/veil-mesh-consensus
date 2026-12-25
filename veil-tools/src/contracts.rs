//! Consolidated pure-Rust contracts replacing legacy Python verification scripts:
//! - Strict USTAR `.tar.gz` trial package builder & verifier (`package`)
//! - Isolated `ns-veil-rogue` / `veth-victim` namespace classifier (`namespace`)
//! - Offline `experiments/nft-boundary` contract verifier (`nft_boundary`)

use crate::pki::{is_lower_hex, sha256_hex};
use anyhow::{bail, ensure, Context, Result};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tar::{Archive, Builder, EntryType, Header};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

// ---------------------------------------------------------------------------
// 1. Strict USTAR Trial Package Contract (replaces generic-trial/package.py &
//    local-ban-trial-package.py)
// ---------------------------------------------------------------------------

pub const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 8192;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub sha256: String,
    pub bytes: usize,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageManifest {
    pub version: u32,
    pub files: BTreeMap<String, ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageCatalog {
    pub version: u32,
    pub files: BTreeMap<String, CatalogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageVerificationReport {
    pub archive_sha256: String,
    pub manifest_sha256: String,
    pub files: BTreeMap<String, ManifestEntry>,
}

pub fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("unsafe or unreadable source file: {}", path.display()))?;
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() > 0 && before.len() <= MAX_PACKAGE_BYTES,
        "unsafe source file size or type: {}",
        path.display()
    );
    #[cfg(unix)]
    ensure!(
        before.nlink() == 1,
        "source file must have single hardlink: {}",
        path.display()
    );
    let mut data = Vec::with_capacity(before.len() as usize);
    file.take(MAX_PACKAGE_BYTES + 1).read_to_end(&mut data)?;
    let after = fs::symlink_metadata(path)?;
    ensure!(
        data.len() as u64 == before.len() && after.len() == before.len(),
        "source changed while reading: {}",
        path.display()
    );
    #[cfg(unix)]
    ensure!(
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mode() == after.mode()
            && before.mtime_nsec() == after.mtime_nsec(),
        "source metadata changed while reading: {}",
        path.display()
    );
    Ok(data)
}

pub fn load_catalog(
    catalog_path: &Path,
    expected_sha256: &str,
    expected_modes: &BTreeMap<String, u32>,
) -> Result<BTreeMap<String, (PathBuf, String)>> {
    ensure!(
        is_lower_hex(expected_sha256, 64),
        "catalog SHA-256 must be 64 lowercase hex characters"
    );
    let body = read_regular_nofollow(catalog_path)?;
    ensure!(
        sha256_hex(&body) == expected_sha256,
        "unapproved catalog digest"
    );
    let catalog: PackageCatalog = serde_json::from_slice(&body)?;
    ensure!(catalog.version == 2, "unsupported catalog version");
    let expected_keys: BTreeSet<&String> = expected_modes
        .keys()
        .filter(|k| k.as_str() != "manifest.json")
        .collect();
    let got_keys: BTreeSet<&String> = catalog.files.keys().collect();
    ensure!(got_keys == expected_keys, "unexpected catalog asset keys");

    let base_dir = catalog_path.parent().unwrap_or_else(|| Path::new("."));
    let mut out = BTreeMap::new();
    for (name, item) in catalog.files {
        ensure!(
            is_lower_hex(&item.sha256, 64),
            "invalid catalog hash for {name}"
        );
        let resolved = fs::canonicalize(base_dir.join(&item.path))
            .with_context(|| format!("missing catalog asset: {}", item.path))?;
        out.insert(name, (resolved, item.sha256));
    }
    Ok(out)
}

pub fn build_ustar_package(
    output_archive: &Path,
    expected_modes: &BTreeMap<String, u32>,
    pinned_sources: &BTreeMap<String, (PathBuf, String)>,
) -> Result<PackageVerificationReport> {
    ensure!(
        !output_archive.exists(),
        "preserve existing package: {}",
        output_archive.display()
    );
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest_files: BTreeMap<String, ManifestEntry> = BTreeMap::new();

    for (name, (path, expected_hash)) in pinned_sources {
        let mode = *expected_modes
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("unexpected source name: {name}"))?;
        let data = read_regular_nofollow(path)?;
        let digest = sha256_hex(&data);
        ensure!(digest == *expected_hash, "source hash mismatch: {name}");
        manifest_files.insert(
            name.clone(),
            ManifestEntry {
                sha256: digest,
                bytes: data.len(),
                mode,
            },
        );
        files.insert(name.clone(), data);
    }

    let manifest = PackageManifest {
        version: 2,
        files: manifest_files,
    };
    let manifest_bytes = format!("{}\n", serde_json::to_string_pretty(&manifest)?).into_bytes();
    files.insert("manifest.json".to_string(), manifest_bytes);

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_archive)?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);
    for (name, data) in &files {
        let mode = *expected_modes
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("missing expected mode for {name}"))?;
        let mut header = Header::new_ustar();
        header.set_entry_type(EntryType::Regular);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("root")?;
        header.set_groupname("root")?;
        header.set_mode(mode);
        header.set_size(data.len() as u64);
        header.set_mtime(0);
        header.set_cksum();
        builder.append_data(&mut header, name, data.as_slice())?;
    }
    let encoder = builder.into_inner()?;
    encoder.finish()?;

    verify_ustar_package(output_archive, expected_modes, pinned_sources)
}

pub fn verify_ustar_package(
    archive_path: &Path,
    expected_modes: &BTreeMap<String, u32>,
    pinned_sources: &BTreeMap<String, (PathBuf, String)>,
) -> Result<PackageVerificationReport> {
    let raw_archive = read_regular_nofollow(archive_path)?;
    let archive_sha256 = sha256_hex(&raw_archive);
    let decoder = GzDecoder::new(raw_archive.as_slice());
    let mut archive = Archive::new(decoder);

    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        ensure!(
            entry.pax_extensions()?.is_none(),
            "unexpected PAX headers in archive"
        );
        let header = entry.header();
        ensure!(
            header.entry_type() == EntryType::Regular,
            "non-regular archive member"
        );
        let name = entry.path()?.to_string_lossy().into_owned();
        let expected_mode = *expected_modes
            .get(&name)
            .ok_or_else(|| anyhow::anyhow!("unknown archive member: {name}"))?;
        ensure!(
            header.uid()? == 0 && header.gid()? == 0 && header.mode()? == expected_mode,
            "unsafe owner/mode for member: {name}"
        );
        let size = header.size()?;
        ensure!(
            size > 0 && size <= MAX_PACKAGE_BYTES,
            "invalid member size: {name}"
        );
        ensure!(
            !extracted.contains_key(&name),
            "duplicate archive member: {name}"
        );
        total_bytes = total_bytes.saturating_add(size);
        ensure!(total_bytes <= MAX_PACKAGE_BYTES, "package too large");

        let mut buf = Vec::with_capacity(size as usize);
        entry.read_to_end(&mut buf)?;
        ensure!(buf.len() as u64 == size, "truncated archive member: {name}");
        extracted.insert(name, buf);
    }

    let got_names: BTreeSet<&String> = extracted.keys().collect();
    let want_names: BTreeSet<&String> = expected_modes.keys().collect();
    ensure!(got_names == want_names, "incomplete package");

    let manifest_raw = extracted
        .get("manifest.json")
        .ok_or_else(|| anyhow::anyhow!("missing manifest.json"))?;
    ensure!(
        manifest_raw.len() <= MAX_MANIFEST_BYTES,
        "manifest.json too large"
    );
    let manifest: PackageManifest = serde_json::from_slice(manifest_raw)?;
    ensure!(manifest.version == 2, "unexpected manifest version");

    let expected_manifest_keys: BTreeSet<&String> = expected_modes
        .keys()
        .filter(|k| k.as_str() != "manifest.json")
        .collect();
    let got_manifest_keys: BTreeSet<&String> = manifest.files.keys().collect();
    ensure!(
        got_manifest_keys == expected_manifest_keys,
        "unexpected manifest file keys"
    );

    for (name, item) in &manifest.files {
        let data = extracted
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("missing extracted file: {name}"))?;
        let expected_mode = expected_modes[name];
        let actual = ManifestEntry {
            sha256: sha256_hex(data),
            bytes: data.len(),
            mode: expected_mode,
        };
        ensure!(item == &actual, "manifest mismatch: {name}");
        if let Some((_, pinned_hash)) = pinned_sources.get(name) {
            ensure!(item.sha256 == *pinned_hash, "wrong trial asset: {name}");
        }
    }

    Ok(PackageVerificationReport {
        archive_sha256,
        manifest_sha256: sha256_hex(manifest_raw),
        files: manifest.files,
    })
}

// ---------------------------------------------------------------------------
// 2. Fixed Isolated Namespace Classifier (replaces local-ban-namespace.py)
// ---------------------------------------------------------------------------

pub const TEST_NS: &str = "ns-veil-rogue";
pub const TEST_HOST_IF: &str = "veth-victim";
pub const TEST_PEER_IF: &str = "veth-rogue";
pub const TEST_HOST_MAC: &str = "c2:75:ec:69:a9:d6";
pub const TEST_PEER_MAC: &str = "c2:33:d1:70:88:00";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AddrInfo {
    pub family: String,
    pub local: String,
    pub prefixlen: u8,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LinkInfo {
    pub info_kind: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct XdpInfo {
    pub attached: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InterfaceRow {
    pub ifindex: u32,
    pub ifname: String,
    pub flags: Vec<String>,
    pub mtu: u32,
    pub address: Option<String>,
    pub master: Option<String>,
    pub ifalias: Option<String>,
    pub link_index: Option<u32>,
    pub linkinfo: Option<LinkInfo>,
    pub xdp: Option<XdpInfo>,
    #[serde(default)]
    pub addr_info: Vec<AddrInfo>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RouteRow {
    pub dst: Option<String>,
    pub dev: Option<String>,
    pub gateway: Option<String>,
    pub table: Option<String>,
    #[serde(rename = "type")]
    pub route_type: Option<String>,
    pub prefsrc: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NamespaceState {
    pub namespace: bool,
    pub path_exists: bool,
    pub path_safe: bool,
    pub host: Vec<InterfaceRow>,
    pub routes: Vec<RouteRow>,
    pub peer: Vec<InterfaceRow>,
    pub peer_routes: Vec<RouteRow>,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceClassification {
    Absent,
    VerifiedExisting,
}

fn in_test_subnet(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 && o[1] == 99 && o[2] == 0
}

fn dst_overlaps_test_subnet(dst: &str) -> Result<bool> {
    if dst == "default" {
        return Ok(false);
    }
    let (ip_s, prefix_len) = match dst.split_once('/') {
        Some((ip, len)) => (ip, len.parse::<u32>()?),
        None => (dst, 32),
    };
    let ip: Ipv4Addr = ip_s.parse()?;
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    let net_a = u32::from(ip) & mask;
    let test_net = u32::from(Ipv4Addr::new(10, 99, 0, 0));
    let test_mask = !0u32 << 8;
    let common_mask = mask & test_mask;
    Ok((net_a & common_mask) == (test_net & common_mask))
}

fn ipv4_addrs(row: &InterfaceRow) -> BTreeSet<(String, u8)> {
    row.addr_info
        .iter()
        .filter(|a| a.family == "inet")
        .map(|a| (a.local.clone(), a.prefixlen))
        .collect()
}

pub fn classify_namespace_state(state: &NamespaceState) -> Result<NamespaceClassification> {
    let host_map: BTreeMap<&str, &InterfaceRow> =
        state.host.iter().map(|r| (r.ifname.as_str(), r)).collect();
    ensure!(
        !host_map.contains_key(TEST_PEER_IF),
        "unexpected peer name in host namespace; preserve partial/foreign layout"
    );
    ensure!(
        state.namespace == state.path_exists,
        "unknown namespace path; preserve it"
    );
    if state.namespace {
        ensure!(state.path_safe, "unknown namespace mount; preserve it");
        ensure!(
            state.pids.is_empty(),
            "namespace has running processes; preserve it"
        );
        ensure!(
            host_map.contains_key(TEST_HOST_IF),
            "partial layout; no automatic repair"
        );
    } else {
        ensure!(
            !host_map.contains_key(TEST_HOST_IF),
            "existing host interface; no automatic adoption"
        );
    }

    for (name, row) in &host_map {
        for (addr, _) in ipv4_addrs(row) {
            let ip: Ipv4Addr = addr.parse()?;
            ensure!(
                !in_test_subnet(ip) || (state.namespace && *name == TEST_HOST_IF),
                "test subnet already used by another interface: {name}"
            );
        }
    }

    for route in &state.routes {
        let dst = route.dst.as_deref().unwrap_or("default");
        if dst == "default" {
            continue;
        }
        if dst_overlaps_test_subnet(dst)? {
            let table = route.table.as_deref().unwrap_or("main");
            let rtype = route.route_type.as_deref().unwrap_or("unicast");
            let ok_main = table == "main" && dst == "10.99.0.0/24" && rtype == "unicast";
            let ok_local = table == "local"
                && ((rtype == "local" && dst == "10.99.0.1")
                    || (rtype == "broadcast" && (dst == "10.99.0.0" || dst == "10.99.0.255")));
            ensure!(
                state.namespace
                    && route.dev.as_deref() == Some(TEST_HOST_IF)
                    && route.gateway.is_none()
                    && (ok_main || ok_local),
                "conflicting test subnet route; preserve it"
            );
        }
    }

    if !state.namespace {
        ensure!(
            state.peer.is_empty() && state.peer_routes.is_empty(),
            "inconsistent absent namespace"
        );
        return Ok(NamespaceClassification::Absent);
    }

    let peer_map: BTreeMap<&str, &InterfaceRow> =
        state.peer.iter().map(|r| (r.ifname.as_str(), r)).collect();
    let peer_keys: BTreeSet<&str> = peer_map.keys().copied().collect();
    let expected_peer_keys: BTreeSet<&str> = ["lo", TEST_PEER_IF].into_iter().collect();
    ensure!(
        peer_keys == expected_peer_keys,
        "unknown interfaces in test namespace"
    );

    let h = host_map[TEST_HOST_IF];
    let p = peer_map[TEST_PEER_IF];
    for (row, expected_mac) in [(h, TEST_HOST_MAC), (p, TEST_PEER_MAC)] {
        let kind = row.linkinfo.as_ref().and_then(|l| l.info_kind.as_deref());
        let xdp_attached = row.xdp.as_ref().and_then(|x| x.attached).unwrap_or(0);
        ensure!(
            kind == Some("veth")
                && row.master.is_none()
                && row.address.as_deref() == Some(expected_mac)
                && row.mtu == 1500
                && row.flags.iter().any(|f| f == "UP")
                && row.ifalias.is_none()
                && xdp_attached == 0,
            "unexpected veth identity/state/XDP on {}",
            row.ifname
        );
        for a in &row.addr_info {
            if a.family == "inet6" {
                let ip: IpAddr = a.local.parse()?;
                let is_link_local = match ip {
                    IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
                    IpAddr::V4(_) => false,
                };
                ensure!(
                    is_link_local,
                    "unexpected global IPv6 address on {}",
                    row.ifname
                );
            }
        }
    }

    ensure!(
        h.link_index == Some(p.ifindex) && p.link_index == Some(h.ifindex),
        "peer identities do not match"
    );

    let want_h: BTreeSet<(String, u8)> = [("10.99.0.1".to_string(), 24)].into_iter().collect();
    let want_p: BTreeSet<(String, u8)> = [("10.99.0.66".to_string(), 24)].into_iter().collect();
    ensure!(
        ipv4_addrs(h) == want_h && ipv4_addrs(p) == want_p && ipv4_addrs(peer_map["lo"]).is_empty(),
        "unexpected IPv4 addresses"
    );

    ensure!(
        state.peer_routes.len() == 1
            && state.peer_routes[0].dst.as_deref() == Some("10.99.0.0/24")
            && state.peer_routes[0].dev.as_deref() == Some(TEST_PEER_IF)
            && state.peer_routes[0].gateway.is_none()
            && state.peer_routes[0].prefsrc.as_deref() == Some("10.99.0.66"),
        "unexpected namespace route"
    );
    ensure!(
        state.routes.iter().any(|r| {
            r.dst.as_deref() == Some("10.99.0.0/24")
                && r.dev.as_deref() == Some(TEST_HOST_IF)
                && r.prefsrc.as_deref() == Some("10.99.0.1")
                && r.table.as_deref().unwrap_or("main") == "main"
        }),
        "missing host test route"
    );

    Ok(NamespaceClassification::VerifiedExisting)
}

// ---------------------------------------------------------------------------
// 3. Offline nft-boundary Experiment Verifier (replaces nft-boundary-offline-check.py)
// ---------------------------------------------------------------------------

const PRESERVED_PATHS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "veil-node/Cargo.toml",
    "veil-node/src/local_ban/mod.rs",
    "veil-node/src/local_ban/kernel.rs",
    "veil-node/src/local_ban/runtime.rs",
    "assets/veil_xdp_kern.o",
];

pub fn run_nft_boundary_offline_check(
    repo_root: &Path,
    evidence_dir: &Path,
) -> Result<serde_json::Value> {
    let manifest = repo_root.join("experiments/nft-boundary/Cargo.toml");
    ensure!(
        manifest.is_file(),
        "missing nft-boundary manifest: {}",
        manifest.display()
    );
    crate::pki::create_dir_exclusive(evidence_dir)?;
    let target_dir = evidence_dir.join("target");

    let snapshot_hashes = || -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for rel in PRESERVED_PATHS {
            let p = repo_root.join(rel);
            if p.is_file() {
                map.insert((*rel).to_string(), sha256_hex(&fs::read(&p)?));
            }
        }
        Ok(map)
    };

    let before = snapshot_hashes()?;
    let mut cases = Vec::new();
    let manifest_s = manifest.display().to_string();
    let target_s = target_dir.display().to_string();

    let mut exec_case =
        |name: &str, program: &str, args: &[&str], expected_exit: i32| -> Result<String> {
            let out = Command::new(program)
                .args(args)
                .current_dir(repo_root)
                .env("CARGO_NET_OFFLINE", "true")
                .stdin(Stdio::null())
                .output()
                .with_context(|| format!("failed to run {program}"))?;
            let code = out.status.code().unwrap_or(-1);
            fs::write(evidence_dir.join(format!("{name}.stdout")), &out.stdout)?;
            fs::write(evidence_dir.join(format!("{name}.stderr")), &out.stderr)?;
            cases.push(serde_json::json!({
                "name": name,
                "program": program,
                "args": args,
                "exit": code,
                "expected_exit": expected_exit,
            }));
            ensure!(
                code == expected_exit,
                "{name}: exit={code}, expected={expected_exit}"
            );
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        };

    let _ = exec_case(
        "format",
        "cargo",
        &["fmt", "--manifest-path", &manifest_s, "--", "--check"],
        0,
    )?;
    let _ = exec_case(
        "tests",
        "cargo",
        &[
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            &manifest_s,
            "--target-dir",
            &target_s,
        ],
        0,
    )?;
    let _ = exec_case(
        "clippy",
        "cargo",
        &[
            "clippy",
            "--offline",
            "--locked",
            "--manifest-path",
            &manifest_s,
            "--target-dir",
            &target_s,
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        0,
    )?;
    let demo_out = exec_case(
        "demo",
        "cargo",
        &[
            "run",
            "--offline",
            "--locked",
            "--manifest-path",
            &manifest_s,
            "--target-dir",
            &target_s,
            "--",
            "offline-demo",
        ],
        0,
    )?;

    for needle in [
        "mode=offline-model-only",
        "kernel_contacted=false",
        "apply_supported=false",
        "after_ack_loss=Quarantined",
        "cleanup_before_absence_verified=Closing",
        "model_cleanup_after_absence_verified=Stopped",
        "deployment_gate=BLOCKED",
        "absolute-CLOCK_BOOTTIME-deadline",
        "intended_boot_deadline_ns=30000000000",
        "naive_relative_deadline_ns=31000000000",
    ] {
        if !demo_out.contains(needle) {
            bail!("demo output missing contract token: {needle}");
        }
    }

    let bin = target_dir.join("debug/nft-boundary-offline");
    let bin_s = bin.display().to_string();
    let _ = exec_case("apply_refused", &bin_s, &["--apply"], 2)?;
    let _ = exec_case("no_implicit_demo", &bin_s, &[], 2)?;

    let after = snapshot_hashes()?;
    ensure!(before == after, "existing product hashes changed");

    let report = serde_json::json!({
        "mode": "offline-model-only",
        "kernel_contacted": false,
        "apply_supported": false,
        "cases": cases,
        "production_preserved": true,
        "complete": true,
    });
    fs::write(
        evidence_dir.join("result.json"),
        format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;
    Ok(report)
}
