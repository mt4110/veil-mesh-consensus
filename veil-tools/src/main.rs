use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{collections::BTreeMap, fs, net::SocketAddr, path::PathBuf};
use veil_tools::{contracts, daemon_flow, nix_rebuild, pki, quic_audit, wal_check};

#[derive(Parser)]
#[command(
    name = "veil-tools",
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
    /// Build or verify a strict USTAR trial archive against a pinned catalog
    Package {
        #[command(subcommand)]
        op: PackageOp,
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
    }
    Ok(())
}
