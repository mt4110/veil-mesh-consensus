//! Active BSISA (Binary & System Integrated Security Analysis) mTLS QUIC audit probe.
//!
//! Actively tests a live `veil-node` QUIC endpoint against:
//! 1. Unauthenticated TLS client (no client certificate)
//! 2. Untrusted CA client certificate (rogue self-signed root)
//! 3. 0-RTT early data replay attempt (after caching a TLS 1.3 session ticket)
//! 4. Valid pinned mTLS client handshake (+ Retry validation RTT measurement)

use crate::pki::{read_bounded, LIMIT};
use anyhow::{ensure, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use std::{
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Debug, Serialize)]
pub struct ProbeOutcome {
    pub name: String,
    pub attempts: u32,
    pub accepted: u32,
    pub rejected: u32,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct QuicAuditReport {
    pub target: String,
    pub server_name: String,
    pub rounds: u32,
    pub probes: Vec<ProbeOutcome>,
    pub valid_handshake_rtt_ms_p50: f64,
    pub valid_handshake_rtt_ms_p95: f64,
    pub valid_handshake_rtt_ms_p99: f64,
    pub all_passed: bool,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn load_ca_store(tls_dir: &Path) -> Result<rustls::RootCertStore> {
    let ca_der = CertificateDer::from(read_bounded(&tls_dir.join("ca.cert.der"), false, LIMIT)?);
    let mut store = rustls::RootCertStore::empty();
    store.add(ca_der)?;
    Ok(store)
}

fn load_client_identity(
    tls_dir: &Path,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let cert = CertificateDer::from(read_bounded(&tls_dir.join("node.cert.der"), false, LIMIT)?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read_bounded(
        &tls_dir.join("node.key.der"),
        true,
        LIMIT,
    )?));
    Ok((cert, key))
}

fn make_rogue_client_identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let mut ca_params = rcgen::CertificateParams::new(vec!["rogue.invalid".to_string()])?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut leaf_params = rcgen::CertificateParams::new(vec!["rogue-node.invalid".to_string()])?;
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;
    Ok((
        leaf_cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    ))
}

async fn attempt_connect(
    quic_crypto: Arc<quinn::crypto::rustls::QuicClientConfig>,
    target: SocketAddr,
    server_name: &str,
) -> Result<Duration> {
    let bind_addr: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    // Fresh ClientConfig per attempt so Quinn's default TokenStore never caches
    // NEW_TOKEN across cold-start audit probes.
    let client_cfg = quinn::ClientConfig::new(quic_crypto);
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(client_cfg);
    let started = Instant::now();
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        endpoint.connect(target, server_name)?,
    )
    .await??;
    let rtt = started.elapsed();

    // RFC 9001 §4.1.1: In QUIC + TLS 1.3 with client authentication, client
    // `connect().await` resolves right after transmitting ClientCertificate +
    // ClientFinished, before the server validates the client cert and sends
    // `CONNECTION_CLOSE(CRYPTO_ERROR)` half an RTT later. Wait for server-side
    // handshake confirmation / TLS alert before classifying the probe as accepted.
    let confirm_window = rtt
        .saturating_mul(8)
        .clamp(Duration::from_millis(150), Duration::from_millis(500));
    if let Ok(close_err) = tokio::time::timeout(confirm_window, conn.closed()).await {
        anyhow::bail!("server rejected mTLS handshake: {close_err}");
    }

    conn.close(0u32.into(), b"audit-done");
    let _ = tokio::time::timeout(Duration::from_millis(200), endpoint.wait_idle()).await;
    Ok(rtt)
}

pub fn run_quic_audit(
    target: SocketAddr,
    server_name: &str,
    valid_tls_dir: &Path,
    rounds: u32,
) -> Result<QuicAuditReport> {
    ensure!(rounds >= 1, "rounds must be >= 1");
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_quic_audit_async(
        target,
        server_name,
        valid_tls_dir,
        rounds,
    ))
}

async fn run_quic_audit_async(
    target: SocketAddr,
    server_name: &str,
    valid_tls_dir: &Path,
    rounds: u32,
) -> Result<QuicAuditReport> {
    let roots = load_ca_store(valid_tls_dir)?;
    let (valid_cert, valid_key) = load_client_identity(valid_tls_dir)?;
    let mut probes = Vec::new();

    // Probe 1: Unauthenticated client (no client cert)
    {
        let crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let quic_crypto = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?);
        let mut accepted = 0u32;
        let mut rejected = 0u32;
        for _ in 0..rounds {
            match attempt_connect(quic_crypto.clone(), target, server_name).await {
                Ok(_) => accepted += 1,
                Err(_) => rejected += 1,
            }
        }
        probes.push(ProbeOutcome {
            name: "unauthenticated_no_client_cert".into(),
            attempts: rounds,
            accepted,
            rejected,
            passed: accepted == 0 && rejected == rounds,
            detail: "Client without certificate must fail mTLS handshake".into(),
        });
    }

    // Probe 2: Rogue untrusted CA client certificate
    {
        let (rogue_cert, rogue_key) = make_rogue_client_identity()?;
        let crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(vec![rogue_cert], rogue_key)?;
        let quic_crypto = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?);
        let mut accepted = 0u32;
        let mut rejected = 0u32;
        for _ in 0..rounds {
            match attempt_connect(quic_crypto.clone(), target, server_name).await {
                Ok(_) => accepted += 1,
                Err(_) => rejected += 1,
            }
        }
        probes.push(ProbeOutcome {
            name: "untrusted_ca_client_cert".into(),
            attempts: rounds,
            accepted,
            rejected,
            passed: accepted == 0 && rejected == rounds,
            detail: "Client signed by untrusted CA must fail mTLS handshake".into(),
        });
    }

    // Probe 3: Active 0-RTT early data attempt with session ticket caching enabled
    {
        let mut crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(vec![valid_cert.clone()], valid_key.clone_key())?;
        crypto.enable_early_data = true;
        crypto.resumption = rustls::client::Resumption::in_memory_sessions(32);
        let cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
        ));
        let bind_addr: SocketAddr = if target.is_ipv4() {
            "0.0.0.0:0".parse()?
        } else {
            "[::]:0".parse()?
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(cfg);

        // Warmup connection to receive any TLS 1.3 NewSessionTicket if offered
        if let Ok(Ok(warmup)) = tokio::time::timeout(
            Duration::from_secs(3),
            endpoint.connect(target, server_name)?,
        )
        .await
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
            warmup.close(0u32.into(), b"warmup");
        }

        let mut zero_rtt_accepted = 0u32;
        let mut zero_rtt_rejected = 0u32;
        for _ in 0..rounds {
            let connecting = endpoint.connect(target, server_name)?;
            match connecting.into_0rtt() {
                Ok((conn, zero_rtt_future)) => {
                    let accepted = tokio::time::timeout(Duration::from_secs(3), zero_rtt_future)
                        .await
                        .unwrap_or(false);
                    if accepted {
                        zero_rtt_accepted += 1;
                    } else {
                        zero_rtt_rejected += 1;
                    }
                    conn.close(0u32.into(), b"0rtt-probe");
                }
                Err(connecting) => {
                    zero_rtt_rejected += 1;
                    if let Ok(Ok(conn)) =
                        tokio::time::timeout(Duration::from_secs(3), connecting).await
                    {
                        conn.close(0u32.into(), b"1rtt-fallback");
                    }
                }
            }
        }
        let _ = tokio::time::timeout(Duration::from_millis(200), endpoint.wait_idle()).await;
        probes.push(ProbeOutcome {
            name: "zero_rtt_early_data_replay".into(),
            attempts: rounds,
            accepted: zero_rtt_accepted,
            rejected: zero_rtt_rejected,
            passed: zero_rtt_accepted == 0 && zero_rtt_rejected == rounds,
            detail: "Server must enforce max_early_data_size=0 and reject all 0-RTT early data"
                .into(),
        });
    }

    // Probe 4: Valid pinned mTLS client handshakes + RTT measurement
    let mut rtts_ms = Vec::with_capacity(rounds as usize);
    {
        let mut crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![valid_cert], valid_key)?;
        crypto.enable_early_data = false;
        let quic_crypto = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?);
        let mut accepted = 0u32;
        let mut rejected = 0u32;
        for _ in 0..rounds {
            match attempt_connect(quic_crypto.clone(), target, server_name).await {
                Ok(rtt) => {
                    accepted += 1;
                    rtts_ms.push(rtt.as_secs_f64() * 1000.0);
                }
                Err(_) => rejected += 1,
            }
        }
        probes.push(ProbeOutcome {
            name: "valid_pinned_mtls_handshake".into(),
            attempts: rounds,
            accepted,
            rejected,
            passed: accepted == rounds && rejected == 0,
            detail: "Legitimate member mTLS bundle must succeed 100% (including QUIC Retry round-trip if enabled)"
                .into(),
        });
    }

    rtts_ms.sort_by(|a, b| a.total_cmp(b));
    let all_passed = probes.iter().all(|p| p.passed);
    Ok(QuicAuditReport {
        target: target.to_string(),
        server_name: server_name.to_string(),
        rounds,
        probes,
        valid_handshake_rtt_ms_p50: (percentile(&rtts_ms, 0.50) * 100.0).round() / 100.0,
        valid_handshake_rtt_ms_p95: (percentile(&rtts_ms, 0.95) * 100.0).round() / 100.0,
        valid_handshake_rtt_ms_p99: (percentile(&rtts_ms, 0.99) * 100.0).round() / 100.0,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_mode(path: &Path, data: &[u8], mode: u32) {
        std::fs::write(path, data).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn quic_audit_detects_async_tls13_client_auth_rejection_and_matches_server_counters() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "veil-quic-audit-test-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let _guard = TempDirGuard(root.clone());

        let tls_name = "node-test.bsisa.veil.invalid";

        // Generate a pure-Rust test CA, server cert, and client cert via rcgen.
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ca.bsisa.veil.invalid".into()]).expect("ca params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

        let mut srv_params = rcgen::CertificateParams::new(vec![tls_name.into()]).expect("srv");
        srv_params.is_ca = rcgen::IsCa::NoCa;
        srv_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let srv_key = rcgen::KeyPair::generate().expect("srv key");
        let srv_cert = srv_params
            .signed_by(&srv_key, &ca_cert, &ca_key)
            .expect("srv cert");

        let mut cli_params =
            rcgen::CertificateParams::new(vec!["client-test.bsisa.veil.invalid".into()])
                .expect("cli");
        cli_params.is_ca = rcgen::IsCa::NoCa;
        cli_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cli_key = rcgen::KeyPair::generate().expect("cli key");
        let cli_cert = cli_params
            .signed_by(&cli_key, &ca_cert, &ca_key)
            .expect("cli cert");

        let cli_bundle = root.join("cli-bundle");
        std::fs::create_dir_all(&cli_bundle).expect("mkdir cli");
        std::fs::set_permissions(&cli_bundle, std::fs::Permissions::from_mode(0o700))
            .expect("chmod cli");
        write_mode(&cli_bundle.join("ca.cert.der"), ca_cert.der(), 0o600);
        write_mode(&cli_bundle.join("node.cert.der"), cli_cert.der(), 0o600);
        write_mode(
            &cli_bundle.join("node.key.der"),
            &cli_key.serialize_der(),
            0o600,
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).expect("add ca");
        let client_verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .expect("verifier");
        let mut srv_crypto = rustls::ServerConfig::builder()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![srv_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
            )
            .expect("srv crypto");
        srv_crypto.max_early_data_size = 0;
        srv_crypto.send_half_rtt_data = false;

        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_crypto).expect("quic srv");
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

        let accepted = Arc::new(AtomicU64::new(0));
        let rejected = Arc::new(AtomicU64::new(0));
        let retries = Arc::new(AtomicU64::new(0));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");

        let (addr, shutdown_tx) = rt.block_on(async {
            let endpoint =
                quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();
            let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
            let accepted_c = accepted.clone();
            let rejected_c = rejected.clone();
            let retries_c = retries.clone();
            tokio::spawn(async move {
                loop {
                    let incoming = tokio::select! {
                        _ = &mut rx => break,
                        inc = endpoint.accept() => match inc {
                            Some(inc) => inc,
                            None => break,
                        }
                    };
                    if !incoming.remote_address_validated() && incoming.may_retry() {
                        retries_c.fetch_add(1, Ordering::Relaxed);
                        let _ = incoming.retry();
                        continue;
                    }
                    let accepted_n = accepted_c.clone();
                    let rejected_n = rejected_c.clone();
                    tokio::spawn(async move {
                        match tokio::time::timeout(Duration::from_secs(2), incoming).await {
                            Ok(Ok(conn)) => {
                                accepted_n.fetch_add(1, Ordering::Relaxed);
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(2), conn.accept_bi())
                                        .await;
                            }
                            _ => {
                                rejected_n.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
                }
                endpoint.close(0u32.into(), b"test-done");
            });
            (addr, tx)
        });

        let rounds = 3u32;
        let report = run_quic_audit(addr, tls_name, &cli_bundle, rounds).expect("audit");
        let _ = shutdown_tx.send(());
        drop(rt);

        assert!(
            report.all_passed,
            "expected all BSISA probes to pass, got: {report:#?}"
        );
        assert_eq!(report.probes[0].accepted, 0);
        assert_eq!(report.probes[0].rejected, rounds);
        assert_eq!(report.probes[1].accepted, 0);
        assert_eq!(report.probes[1].rejected, rounds);
        assert_eq!(report.probes[2].accepted, 0);
        assert_eq!(report.probes[2].rejected, rounds);
        assert_eq!(report.probes[3].accepted, rounds);
        assert_eq!(report.probes[3].rejected, 0);

        // Server-side 1:1 counter verification:
        // Probe 1 (rounds) + Probe 2 (rounds) => 2 * rounds rejected
        assert_eq!(rejected.load(Ordering::Relaxed), u64::from(rounds * 2));
        // Every fresh client endpoint (Probes 1, 2, 4 + Probe 3 warmup) triggered Retry
        assert!(retries.load(Ordering::Relaxed) >= u64::from(rounds * 3));
        assert!(accepted.load(Ordering::Relaxed) >= u64::from(rounds));
    }
}
