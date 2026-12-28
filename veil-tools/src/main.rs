use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{collections::BTreeMap, fs, net::SocketAddr, path::PathBuf};
use veil_tools::{
    active_mesh, contracts, daemon_flow, hw_attest, m2_paradox, nix_rebuild, pki, quic_audit,
    tier4_tee, wal_check,
};

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("VEIL_BUILD_GIT_SHA"),
    ")"
);

#[derive(Parser)]
#[command(
    name = "veil-tools",
    version = VERSION,
    about = "Pure-Rust PKI, WAL, daemon acceptance, and verification tools for veil-mesh-consensus"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Offline TLS PKI provisioning (init-ca, request, issue, bundle, revoke, inspect)
    Pki {
        #[command(subcommand)]
        op: PkiOp,
    },
    /// Offline TLS issuance + daemon startup rejection checks
    PkiCheck {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Black-box WAL initial state / lock / recovery checks
    WalStartupCheck {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// 4-node mTLS QUIC + BFT black-box acceptance harness
    DaemonFlowCheck {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        xdp: Option<PathBuf>,
        #[arg(long)]
        checkpoints: bool,
    },
    /// Linux AF_PACKET raw Ethernet frame injector (internal helper for --xdp)
    SendRawFrame {
        #[arg(long)]
        iface: String,
        #[arg(long)]
        hex: String,
    },
    /// Isolated unprivileged vendored rebuild on pi-node
    NixRebuild {
        #[arg(long)]
        apply: bool,
    },
    /// Internal worker invoked inside transient systemd-run unit
    NixRebuildWorker { base: PathBuf, host_mnt_ns: u64 },
    /// Classify a serialized `NamespaceState` JSON snapshot
    NamespaceCheck {
        #[arg(long)]
        state_json: PathBuf,
    },
    /// Run offline experiments/nft-boundary contract check
    NftBoundaryCheck {
        #[arg(long)]
        repo_root: PathBuf,
        #[arg(long)]
        evidence_dir: PathBuf,
    },
    /// Active BSISA mTLS QUIC audit probe (0-RTT rejection, rogue CA, unauth, valid RTT)
    QuicAudit {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        server_name: String,
        #[arg(long)]
        valid_tls_dir: PathBuf,
        #[arg(long, default_value_t = 5)]
        rounds: u32,
    },
    /// M2 signature paradox harness (Mazu split-view, dstack-capsule dynamic layer, TLSLatch ESR)
    M2Paradox {
        #[command(subcommand)]
        op: M2ParadoxOp,
    },
    /// Hardware TPM 2.0 measurement (/dev/tpmrm0) and CORDE compound attestation ledger (K-09)
    HwAttest {
        #[command(subcommand)]
        op: HwAttestOp,
    },
    /// Build or verify a strict USTAR trial archive against a pinned catalog
    Package {
        #[command(subcommand)]
        op: PackageOp,
    },
    /// Generate Ed25519 keypair for a 3-host active defense BFT mesh node
    MeshKeygen {
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        out_secret: PathBuf,
        #[arg(long)]
        out_public: PathBuf,
    },
    /// Run a 3-host active defense BFT mesh peer daemon over TCP + TLS 1.3 with pinned Ed25519
    MeshPeer {
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        revoke_hook: Option<PathBuf>,
    },
    /// Active defense BFT mesh client (trigger, equivocate, forged-revoke, replay, sync, status)
    MeshClient {
        #[command(subcommand)]
        op: MeshClientOp,
    },
}

#[derive(Subcommand)]
enum MeshClientOp {
    /// Trigger an authenticated alert and quorum revocation across the mesh
    Trigger {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        session: String,
        #[arg(long)]
        reason: String,
        /// Optional local signed offline spool file used on quorum failure (preserves fail-closed exit)
        #[arg(long)]
        spool_file: Option<PathBuf>,
    },
    /// Send two conflicting signed votes for the same (epoch, seq) to test slashing
    Equivocate {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        session_a: String,
        #[arg(long)]
        session_b: String,
    },
    /// Send a 1-of-N under-quorum RevokeCommand to verify fail-closed rejection
    ForgedRevoke {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        session: String,
    },
    /// Send an alert with an explicit nonce and epoch/seq to test replay rejection
    Replay {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        nonce_hex: String,
        #[arg(long)]
        session: String,
    },
    /// Instruct a recovering peer to pull and verify missed QCs & WAL entries from another peer
    Sync {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        from_peer: SocketAddr,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
    },
    /// Query status, WAL tip, revoked sessions, slash events, and receipts of a mesh peer
    Status {
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        peers: PathBuf,
    },
    /// Append a hash-chained, Ed25519-signed entry to a local offline audit spool
    SpoolAppend {
        #[arg(long)]
        spool_file: PathBuf,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        session: String,
        #[arg(long)]
        reason: String,
    },
    /// Verify the hash chain and Ed25519 signatures of an offline audit spool (fail-closed)
    VerifySpool {
        #[arg(long)]
        spool_file: PathBuf,
        #[arg(long)]
        peers: PathBuf,
    },
    /// Verify and flush an offline audit spool to the live mesh for delayed 2-of-3 quorum anchoring
    FlushSpool {
        #[arg(long)]
        spool_file: PathBuf,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        secret_key: PathBuf,
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        start_epoch: Option<u64>,
        #[arg(long, default_value_t = false)]
        keep_spool: bool,
    },
}

#[derive(Subcommand)]
enum HwAttestOp {
    /// Measure this host honestly (real /dev/tpmrm0 TPM 2.0 when available, else SoftwareMeasuredHost)
    Measure {
        #[arg(long)]
        host_label: String,
    },
    /// Verify CORDE "Confine or Declare" compound attestation ledger over 4-host measurements
    VerifyCorde {
        #[arg(long = "host-json", required = true)]
        host_jsons: Vec<PathBuf>,
        #[arg(long)]
        proxy_mcp_digest: String,
        #[arg(long)]
        db_rls_digest: String,
    },
    /// Verify 3-tier attestation hierarchy (Software < TPM 2.0 < Hardware CVM Quote, F-07)
    VerifyCvm {
        #[arg(long = "host-json")]
        host_jsons: Vec<PathBuf>,
    },
    /// Verify 3-tier X.509 CVM certificate chain (Root -> Intermediate -> Leaf PCK/VCEK + CRL, Q-06a)
    VerifyCvmX509,
    /// Verify Lv 11 Tier-4 ARM CCA (Fasco) & CPU/GPU Composite TEE (EnclaveX) attestation suite
    VerifyTier4 {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PkiOp {
    InitCa {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 365)]
        days: u32,
    },
    Request {
        #[arg(long)]
        out: PathBuf,
    },
    Issue {
        #[arg(long)]
        ca_dir: PathBuf,
        #[arg(long)]
        csr: PathBuf,
        #[arg(long)]
        tls_name: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
    Bundle {
        #[arg(long)]
        request_dir: PathBuf,
        #[arg(long)]
        issued_dir: PathBuf,
        #[arg(long)]
        revoked: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Revoke {
        #[arg(long)]
        certificate: PathBuf,
        #[arg(long)]
        previous: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Inspect {
        #[arg(long)]
        certificate: PathBuf,
    },
}

#[derive(Subcommand)]
enum M2ParadoxOp {
    Init {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "veil-m2-cluster")]
        cluster_id: String,
        #[arg(long, default_value = "service-b.m2.veil.invalid")]
        server_name: String,
        #[arg(long, default_value = "pod-b")]
        workload_id: String,
        #[arg(long)]
        pod_uid: Option<String>,
    },
    Server {
        #[arg(long)]
        bundle_dir: PathBuf,
        #[arg(long)]
        bind: SocketAddr,
        #[arg(long, default_value = "honest")]
        variant: String,
        #[arg(long, default_value_t = 0)]
        max_connections: u32,
        #[arg(long)]
        pod_uid: Option<String>,
    },
    EsrProxy {
        #[arg(long)]
        bundle_dir: PathBuf,
        #[arg(long)]
        bind: SocketAddr,
        #[arg(long)]
        upstream: SocketAddr,
        #[arg(long, default_value_t = 0)]
        max_connections: u32,
        #[arg(long)]
        use_server_tls_cert: bool,
    },
    Client {
        #[arg(long)]
        bundle_dir: PathBuf,
        #[arg(long)]
        target: SocketAddr,
        #[arg(long, default_value = "bft-tlslatch")]
        mode: String,
        #[arg(long, default_value = "m2-probe")]
        scenario: String,
        #[arg(long, default_value_t = 5)]
        rounds: u32,
        #[arg(long)]
        expected_workload_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum PackageOp {
    Build {
        archive: PathBuf,
        catalog: PathBuf,
        catalog_sha256: String,
    },
    Verify {
        archive: PathBuf,
        catalog: PathBuf,
        catalog_sha256: String,
    },
}

fn default_trial_modes() -> BTreeMap<String, u32> {
    [
        ("veil-local-ban", 0o755),
        ("native-regression", 0o755),
        ("veil_xdp_kern.o", 0o644),
        ("profile.service", 0o644),
        ("scope.json", 0o644),
        ("manifest.json", 0o644),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

fn main() -> Result<()> {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }

    let cli = Cli::parse();
    match cli.command {
        Commands::Pki { op } => match op {
            PkiOp::InitCa { out, days } => {
                pki::init_ca(&out, days)?;
                println!(
                    "init-ca: wrote {}; no existing files changed",
                    out.display()
                );
            }
            PkiOp::Request { out } => {
                pki::request(&out)?;
                println!(
                    "request: wrote {}; no existing files changed",
                    out.display()
                );
            }
            PkiOp::Issue {
                ca_dir,
                csr,
                tls_name,
                out,
                days,
            } => {
                pki::issue(&ca_dir, &csr, &tls_name, &out, days)?;
                println!("issue: wrote {}; no existing files changed", out.display());
            }
            PkiOp::Bundle {
                request_dir,
                issued_dir,
                revoked,
                out,
            } => {
                pki::bundle(&request_dir, &issued_dir, &revoked, &out)?;
                println!("bundle: wrote {}; no existing files changed", out.display());
            }
            PkiOp::Revoke {
                certificate,
                previous,
                out,
            } => {
                pki::revoke(&certificate, &previous, &out)?;
                println!("revoke: wrote {}; no existing files changed", out.display());
            }
            PkiOp::Inspect { certificate } => {
                print!("{}", pki::inspect(&certificate)?);
            }
        },
        Commands::PkiCheck { binary, output_dir } => {
            let res = pki::run_pki_check(&binary, &output_dir)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::WalStartupCheck { binary, output_dir } => {
            let res = wal_check::run_wal_startup_check(&binary, &output_dir)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::DaemonFlowCheck {
            binary,
            output_dir,
            xdp,
            checkpoints,
        } => {
            let res = daemon_flow::run_daemon_flow_check(
                &binary,
                &output_dir,
                xdp.as_deref(),
                checkpoints,
            )?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::SendRawFrame { iface, hex } => {
            daemon_flow::send_raw_frame_on_iface(&iface, &hex)?;
        }
        Commands::NixRebuild { apply } => {
            let res = nix_rebuild::run_nix_rebuild(apply)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::NixRebuildWorker { base, host_mnt_ns } => {
            nix_rebuild::run_nix_rebuild_worker(&base, host_mnt_ns)?;
        }
        Commands::NamespaceCheck { state_json } => {
            let state: contracts::NamespaceState = serde_json::from_slice(&fs::read(&state_json)?)?;
            let class = contracts::classify_namespace_state(&state)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({ "result": class, "changed": false }))?
            );
        }
        Commands::NftBoundaryCheck {
            repo_root,
            evidence_dir,
        } => {
            let res = contracts::run_nft_boundary_offline_check(&repo_root, &evidence_dir)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::QuicAudit {
            target,
            server_name,
            valid_tls_dir,
            rounds,
        } => {
            let report = quic_audit::run_quic_audit(target, &server_name, &valid_tls_dir, rounds)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            anyhow::ensure!(
                report.all_passed,
                "one or more BSISA QUIC audit probes failed"
            );
        }
        Commands::M2Paradox { op } => match op {
            M2ParadoxOp::Init {
                out,
                cluster_id,
                server_name,
                workload_id,
                pod_uid,
            } => {
                let pub_b = m2_paradox::init_bundle(
                    &out,
                    &cluster_id,
                    &server_name,
                    &workload_id,
                    pod_uid.as_deref(),
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "initialized",
                        "out": out.display().to_string(),
                        "cluster_id": pub_b.cluster_id,
                        "server_name": pub_b.server_name,
                        "quorum": pub_b.quorum,
                        "validators": pub_b.validators.len(),
                    }))?
                );
            }
            M2ParadoxOp::Server {
                bundle_dir,
                bind,
                variant,
                max_connections,
                pod_uid,
            } => {
                let v = match variant.as_str() {
                    "honest" => m2_paradox::ServerVariant::Honest,
                    "split-view" => m2_paradox::ServerVariant::SplitView,
                    "colocated" => m2_paradox::ServerVariant::ColocatedImpersonator,
                    _ => anyhow::bail!("variant must be honest | split-view | colocated"),
                };
                m2_paradox::run_server(&bundle_dir, bind, v, max_connections, pod_uid.as_deref())?;
            }
            M2ParadoxOp::EsrProxy {
                bundle_dir,
                bind,
                upstream,
                max_connections,
                use_server_tls_cert,
            } => {
                m2_paradox::run_esr_proxy(
                    &bundle_dir,
                    bind,
                    upstream,
                    max_connections,
                    use_server_tls_cert,
                )?;
            }
            M2ParadoxOp::Client {
                bundle_dir,
                target,
                mode,
                scenario,
                rounds,
                expected_workload_id,
            } => {
                let m = match mode.as_str() {
                    "naive-tls" => m2_paradox::ClientMode::NaiveTls,
                    "bft-tlslatch" => m2_paradox::ClientMode::BftTlslatchGated,
                    _ => anyhow::bail!("mode must be naive-tls | bft-tlslatch"),
                };
                let res = m2_paradox::run_client(
                    &bundle_dir,
                    target,
                    m,
                    &scenario,
                    rounds,
                    expected_workload_id.as_deref(),
                )?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
        },
        Commands::HwAttest { op } => match op {
            HwAttestOp::Measure { host_label } => {
                let report = hw_attest::measure_current_host(&host_label);
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            HwAttestOp::VerifyCorde {
                host_jsons,
                proxy_mcp_digest,
                db_rls_digest,
            } => {
                let mut hosts = Vec::with_capacity(host_jsons.len());
                for p in host_jsons {
                    let raw = fs::read_to_string(&p)?;
                    hosts.push(serde_json::from_str::<hw_attest::HostMeasurementReport>(
                        &raw,
                    )?);
                }
                let summary = hw_attest::verify_corde_compound_ledger(
                    &hosts,
                    &proxy_mcp_digest,
                    &db_rls_digest,
                )?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
            }
            HwAttestOp::VerifyCvm { host_jsons } => {
                let mut hosts = Vec::with_capacity(host_jsons.len());
                for p in host_jsons {
                    let raw = fs::read_to_string(&p)?;
                    hosts.push(serde_json::from_str::<hw_attest::HostMeasurementReport>(
                        &raw,
                    )?);
                }
                let summary = hw_attest::verify_cvm_tier_suite(&hosts)?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
                if !summary.all_passed {
                    anyhow::bail!("CVM 3-tier verification failed");
                }
            }
            HwAttestOp::VerifyCvmX509 => {
                let summary = hw_attest::verify_cvm_x509_chain_suite()?;
                println!("{}", serde_json::to_string_pretty(&summary)?);
                if !summary.all_passed {
                    anyhow::bail!("CVM 3-tier X.509 certificate chain verification failed");
                }
            }
            HwAttestOp::VerifyTier4 { out } => {
                let summary = tier4_tee::verify_lv11_tier4_suite()?;
                let text = serde_json::to_string_pretty(&summary)?;
                if let Some(p) = out {
                    if let Some(parent) = p.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::write(&p, format!("{text}\n"))?;
                }
                println!("{text}");
                if !summary.all_passed {
                    anyhow::bail!("Lv 11 Tier-4 ARM CCA / EnclaveX verification failed");
                }
            }
        },
        Commands::Package { op } => {
            let modes = default_trial_modes();
            match op {
                PackageOp::Build {
                    archive,
                    catalog,
                    catalog_sha256,
                } => {
                    let pinned = contracts::load_catalog(&catalog, &catalog_sha256, &modes)?;
                    let report = contracts::build_ustar_package(&archive, &modes, &pinned)?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                PackageOp::Verify {
                    archive,
                    catalog,
                    catalog_sha256,
                } => {
                    let pinned = contracts::load_catalog(&catalog, &catalog_sha256, &modes)?;
                    let report = contracts::verify_ustar_package(&archive, &modes, &pinned)?;
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
            }
        }
        Commands::MeshKeygen {
            node_id,
            out_secret,
            out_public,
        } => {
            let out = active_mesh::run_mesh_keygen(&node_id, &out_secret, &out_public)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::MeshPeer {
            node_id,
            listen,
            secret_key,
            peers,
            state_dir,
            revoke_hook,
        } => {
            active_mesh::run_mesh_peer_blocking(
                &node_id,
                listen,
                &secret_key,
                &peers,
                &state_dir,
                revoke_hook,
            )?;
        }
        Commands::MeshClient { op } => match op {
            MeshClientOp::Trigger {
                target,
                node_id,
                secret_key,
                peers,
                epoch,
                seq,
                session,
                reason,
                spool_file,
            } => {
                let trig_res = active_mesh::client_trigger(
                    &target.to_string(),
                    &node_id,
                    &secret_key,
                    &peers,
                    epoch,
                    seq,
                    &session,
                    &reason,
                );
                match (trig_res, spool_file) {
                    (Ok(resp @ active_mesh::MeshWireResponse::TriggerResult { .. }), _) => {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    }
                    (Ok(resp), None) => {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    }
                    (Err(err), None) => return Err(err),
                    (Ok(resp), Some(spool_path)) => {
                        let entry = active_mesh::client_spool_append(
                            &spool_path,
                            &node_id,
                            &secret_key,
                            &peers,
                            epoch,
                            seq,
                            &session,
                            &reason,
                        )?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "quorum_reached": false,
                                "realtime_status": "UNKNOWN",
                                "spooled": true,
                                "mesh_response": resp,
                                "spool_entry": entry,
                            }))?
                        );
                        anyhow::bail!("quorum not reached; signed entry spooled locally (UNKNOWN)");
                    }
                    (Err(err), Some(spool_path)) => {
                        let entry = active_mesh::client_spool_append(
                            &spool_path,
                            &node_id,
                            &secret_key,
                            &peers,
                            epoch,
                            seq,
                            &session,
                            &reason,
                        )?;
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "quorum_reached": false,
                                "realtime_status": "UNKNOWN",
                                "spooled": true,
                                "rpc_error": err.to_string(),
                                "spool_entry": entry,
                            }))?
                        );
                        anyhow::bail!("mesh unreachable; signed entry spooled locally (UNKNOWN)");
                    }
                }
            }
            MeshClientOp::Equivocate {
                target,
                node_id,
                secret_key,
                peers,
                epoch,
                seq,
                session_a,
                session_b,
            } => {
                let (first, second) = active_mesh::client_equivocate(
                    &target.to_string(),
                    &node_id,
                    &secret_key,
                    &peers,
                    epoch,
                    seq,
                    &session_a,
                    &session_b,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "first": first,
                        "second": second,
                    }))?
                );
            }
            MeshClientOp::ForgedRevoke {
                target,
                node_id,
                secret_key,
                peers,
                epoch,
                seq,
                session,
            } => {
                let resp = active_mesh::client_forged_revoke(
                    &target.to_string(),
                    &node_id,
                    &secret_key,
                    &peers,
                    epoch,
                    seq,
                    &session,
                )?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MeshClientOp::Replay {
                target,
                node_id,
                secret_key,
                peers,
                epoch,
                seq,
                nonce_hex,
                session,
            } => {
                let resp = active_mesh::client_replay(
                    &target.to_string(),
                    &node_id,
                    &secret_key,
                    &peers,
                    epoch,
                    seq,
                    &nonce_hex,
                    &session,
                )?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MeshClientOp::Sync {
                target,
                from_peer,
                node_id,
                secret_key,
                peers,
            } => {
                let resp = active_mesh::client_sync(
                    &target.to_string(),
                    &from_peer.to_string(),
                    &node_id,
                    &secret_key,
                    &peers,
                )?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MeshClientOp::Status { target, peers } => {
                let resp = active_mesh::client_status(&target.to_string(), &peers)?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MeshClientOp::SpoolAppend {
                spool_file,
                node_id,
                secret_key,
                peers,
                epoch,
                seq,
                session,
                reason,
            } => {
                let entry = active_mesh::client_spool_append(
                    &spool_file,
                    &node_id,
                    &secret_key,
                    &peers,
                    epoch,
                    seq,
                    &session,
                    &reason,
                )?;
                println!("{}", serde_json::to_string_pretty(&entry)?);
            }
            MeshClientOp::VerifySpool { spool_file, peers } => {
                let entries = active_mesh::verify_spool_file(&spool_file, &peers)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": true,
                        "entry_count": entries.len(),
                        "tip_hash_hex": entries.last().map(|e| e.entry_hash_hex.clone()),
                    }))?
                );
            }
            MeshClientOp::FlushSpool {
                spool_file,
                target,
                node_id,
                secret_key,
                peers,
                start_epoch,
                keep_spool,
            } => {
                let report = active_mesh::client_flush_spool(
                    &spool_file,
                    &target.to_string(),
                    &node_id,
                    &secret_key,
                    &peers,
                    start_epoch,
                    keep_spool,
                )?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
    }
    Ok(())
}
