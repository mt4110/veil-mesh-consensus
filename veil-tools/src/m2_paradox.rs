//! M2 Signature Paradox executable harness (pure Rust, zero Python):
//! - Mazu (EuroSec '25): Split-view / equivocation defense using 3/4 BFT QuorumRegistryRecord
//!   and dstack-capsule two-layer dynamic workload attestation (pod_uid/cgroup_id/netns_inode/exe).
//! - TLSLatch (arXiv:2609.09668): Endpoint-Substitution Relay (ESR) detection by binding
//!   QUIC/TLS 1.3 `export_keying_material` (RFC 5705 / RFC 8446 §7.5) + challenge nonce
//!   to the BFT-endorsed endpoint Ed25519 key before releasing any outbound payload.

use anyhow::{anyhow, bail, Context as AnyhowContext, Result};
use ring::digest::{Context as Sha256Ctx, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const ATTESTATION_DOMAIN: &[u8] = b"veil-workload-attestation-v1\0";
const MAZU_REGISTRY_DOMAIN: &[u8] = b"veil-mazu-registry-v1\0";
const TLSLATCH_PROOF_DOMAIN: &[u8] = b"veil-tlslatch-proof-v1\0";
const TLSLATCH_EXPORTER_LABEL: &[u8] = b"EXPORTER-veil-tlslatch-v1";
const SYNTHETIC_PAYLOAD: &[u8] =
    b"SYNTHETIC_VEIL_M2_PAYLOAD_NON_SECRET_RFC5737_TEST_MARKER_64BYTES";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAttestationLayer {
    pub node_measurement_sha256: [u8; 32],
    pub root_ca_sha256: [u8; 32],
    pub config_digest_sha256: [u8; 32],
    pub quote_payload: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicWorkloadLayer {
    pub pod_uid: String,
    pub pod_spec_hash: [u8; 32],
    pub cgroup_id: u64,
    pub netns_inode: u64,
    pub binary_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadAttestation {
    pub workload_id: String,
    pub endpoint_pubkey_ed25519: [u8; 32],
    pub tls_cert_sha256: [u8; 32],
    pub static_layer: StaticAttestationLayer,
    pub dynamic_layer: DynamicWorkloadLayer,
}

impl WorkloadAttestation {
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut ctx = Sha256Ctx::new(&SHA256);
        ctx.update(ATTESTATION_DOMAIN);
        update_len_prefixed(&mut ctx, self.workload_id.as_bytes());
        ctx.update(&self.endpoint_pubkey_ed25519);
        ctx.update(&self.tls_cert_sha256);
        ctx.update(&self.static_layer.node_measurement_sha256);
        ctx.update(&self.static_layer.root_ca_sha256);
        ctx.update(&self.static_layer.config_digest_sha256);
        match &self.static_layer.quote_payload {
            Some(q) => {
                ctx.update(&[1]);
                update_len_prefixed(&mut ctx, q);
            }
            None => ctx.update(&[0]),
        }
        update_len_prefixed(&mut ctx, self.dynamic_layer.pod_uid.as_bytes());
        ctx.update(&self.dynamic_layer.pod_spec_hash);
        ctx.update(&self.dynamic_layer.cgroup_id.to_le_bytes());
        ctx.update(&self.dynamic_layer.netns_inode.to_le_bytes());
        ctx.update(&self.dynamic_layer.binary_sha256);
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSignature {
    pub validator_id: String,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRegistryRecord {
    pub cluster_id: String,
    pub epoch: u64,
    pub revision: u64,
    pub workload_id: String,
    pub attestation_digest: [u8; 32],
    pub tls_cert_sha256: [u8; 32],
    pub endpoint_pubkey_ed25519: [u8; 32],
    pub signatures: Vec<ValidatorSignature>,
}

impl QuorumRegistryRecord {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(MAZU_REGISTRY_DOMAIN);
        push_len_prefixed(&mut out, self.cluster_id.as_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.revision.to_le_bytes());
        push_len_prefixed(&mut out, self.workload_id.as_bytes());
        out.extend_from_slice(&self.attestation_digest);
        out.extend_from_slice(&self.tls_cert_sha256);
        out.extend_from_slice(&self.endpoint_pubkey_ed25519);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsLatchProof {
    pub cluster_id: String,
    pub workload_id: String,
    pub exporter_keying_material: [u8; 32],
    pub attestation_digest: [u8; 32],
    pub challenge_nonce: [u8; 32],
    pub endpoint_signature: Vec<u8>,
}

impl TlsLatchProof {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        out.extend_from_slice(TLSLATCH_PROOF_DOMAIN);
        push_len_prefixed(&mut out, self.cluster_id.as_bytes());
        push_len_prefixed(&mut out, self.workload_id.as_bytes());
        out.extend_from_slice(&self.exporter_keying_material);
        out.extend_from_slice(&self.attestation_digest);
        out.extend_from_slice(&self.challenge_nonce);
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LatchResponse {
    record: QuorumRegistryRecord,
    attestation: WorkloadAttestation,
    proof: TlsLatchProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct M2PublicBundle {
    pub cluster_id: String,
    pub server_name: String,
    pub quorum: usize,
    pub validators: BTreeMap<String, Vec<u8>>,
    pub ca_cert_der: Vec<u8>,
    pub server_cert_der: Vec<u8>,
    pub esr_cert_der: Vec<u8>,
    pub client_cert_der: Vec<u8>,
    pub honest_record: QuorumRegistryRecord,
    pub honest_attestation: WorkloadAttestation,
    pub split_view_record: QuorumRegistryRecord,
    pub split_view_attestation: WorkloadAttestation,
    pub colocated_rogue_attestation: WorkloadAttestation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct M2SecretsBundle {
    server_tls_key_der: Vec<u8>,
    server_ed25519_pkcs8: Vec<u8>,
    esr_tls_key_der: Vec<u8>,
    esr_ed25519_pkcs8: Vec<u8>,
    client_tls_key_der: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct M2AuditResult {
    pub scenario: String,
    pub mode: String,
    pub target: String,
    pub rounds: u32,
    pub accepted: u32,
    pub unacknowledged_releases: u32,
    pub rejected: u32,
    pub payload_bytes_released: u64,
    pub rtt_ms_p50: f64,
    pub rtt_ms_p95: f64,
    pub rtt_ms_p99: f64,
    pub sample_rejection_reason: Option<String>,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&SHA256, bytes);
    d.as_ref().try_into().expect("sha256 len")
}

fn update_len_prefixed(ctx: &mut Sha256Ctx, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u32).to_le_bytes());
    ctx.update(bytes);
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Measure real runtime host/Pod dynamic isolation attributes (dstack-capsule layer).
pub fn measure_local_dynamic_layer(pod_uid_override: Option<&str>) -> DynamicWorkloadLayer {
    let pod_uid = pod_uid_override
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("POD_UID").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "local-workload".into());

    let pod_spec_src = std::env::var("POD_SPEC_HASH").unwrap_or_else(|_| pod_uid.clone());
    let pod_spec_hash = sha256(pod_spec_src.as_bytes());

    let cgroup_id = {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            fs::read_to_string("/proc/self/cgroup")
                .ok()
                .and_then(|txt| {
                    txt.lines()
                        .find_map(|l| l.strip_prefix("0::"))
                        .map(|rel| format!("/sys/fs/cgroup{rel}"))
                })
                .and_then(|p| fs::metadata(p).ok())
                .map(|m| m.ino())
                .unwrap_or(1)
        }
        #[cfg(not(target_os = "linux"))]
        {
            1u64
        }
    };

    let netns_inode = {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            fs::metadata("/proc/self/ns/net")
                .map(|m| m.ino())
                .unwrap_or(1)
        }
        #[cfg(not(target_os = "linux"))]
        {
            1u64
        }
    };

    let binary_sha256 = std::env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|b| sha256(&b))
        .unwrap_or([0u8; 32]);

    DynamicWorkloadLayer {
        pod_uid,
        pod_spec_hash,
        cgroup_id,
        netns_inode,
        binary_sha256,
    }
}

pub fn verify_quorum_record(
    record: &QuorumRegistryRecord,
    validators: &BTreeMap<String, Vec<u8>>,
    expected_cluster_id: &str,
    expected_workload_id: &str,
    quorum: usize,
) -> Result<()> {
    if quorum == 0 || quorum > validators.len() {
        bail!("invalid quorum threshold");
    }
    if record.cluster_id != expected_cluster_id {
        bail!("registry cluster_id mismatch");
    }
    if expected_workload_id.is_empty() || record.workload_id.is_empty() {
        bail!("empty workload_id");
    }
    if record.workload_id != expected_workload_id {
        bail!(
            "MAZU_WORKLOAD_MISMATCH: expected workload '{}', got '{}'",
            expected_workload_id,
            record.workload_id
        );
    }
    let payload = record.signing_payload();
    let mut seen = BTreeSet::new();
    let mut valid_count = 0usize;
    for sig in &record.signatures {
        if sig.signature.len() != 64 {
            bail!("invalid validator signature length");
        }
        let Some(pubkey) = validators.get(&sig.validator_id) else {
            bail!("unknown validator {}", sig.validator_id);
        };
        if !seen.insert(sig.validator_id.as_str()) {
            bail!("duplicate validator signature {}", sig.validator_id);
        }
        UnparsedPublicKey::new(&ED25519, pubkey)
            .verify(&payload, &sig.signature)
            .map_err(|_| anyhow!("invalid Ed25519 signature from {}", sig.validator_id))?;
        valid_count += 1;
    }
    if valid_count < quorum {
        bail!(
            "MAZU_SPLIT_VIEW_REJECTED: only {valid_count}/{quorum} valid BFT validator signatures"
        );
    }
    Ok(())
}

pub fn verify_tlslatch_proof(
    proof: &TlsLatchProof,
    local_ekm: &[u8; 32],
    expected_nonce: &[u8; 32],
    endorsed_record: &QuorumRegistryRecord,
    presented_attestation: &WorkloadAttestation,
    peer_cert_sha256: &[u8; 32],
) -> Result<()> {
    if proof.cluster_id != endorsed_record.cluster_id
        || proof.workload_id != endorsed_record.workload_id
    {
        bail!("TLSLATCH_IDENTITY_MISMATCH");
    }
    if peer_cert_sha256 != &endorsed_record.tls_cert_sha256 {
        bail!("MAZU_CERT_PIN_MISMATCH: peer TLS certificate does not match BFT registry");
    }
    if presented_attestation.canonical_digest() != endorsed_record.attestation_digest
        || proof.attestation_digest != endorsed_record.attestation_digest
    {
        bail!("DSTACK_DYNAMIC_ATTESTATION_MISMATCH: workload dynamic layer does not match BFT endorsement");
    }
    if &proof.challenge_nonce != expected_nonce {
        bail!("TLSLATCH_NONCE_MISMATCH");
    }
    if &proof.exporter_keying_material != local_ekm {
        bail!(
            "TLSLATCH_ESR_DETECTED: TLS 1.3 exporter keying material mismatch (active relay proxy)"
        );
    }
    if proof.endpoint_signature.len() != 64 {
        bail!("TLSLATCH_BAD_SIGNATURE_LEN");
    }
    let payload = proof.signing_payload();
    UnparsedPublicKey::new(&ED25519, &endorsed_record.endpoint_pubkey_ed25519)
        .verify(&payload, &proof.endpoint_signature)
        .map_err(|_| {
            anyhow!("TLSLATCH_ESR_DETECTED: endpoint signature invalid for session EKM")
        })?;
    Ok(())
}

fn generate_ed25519() -> Result<(Vec<u8>, Ed25519KeyPair)> {
    let rng = SystemRandom::new();
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("Ed25519 keygen failed"))?;
    let bytes = pkcs8.as_ref().to_vec();
    let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| anyhow!("Ed25519 parse failed"))?;
    Ok((bytes, kp))
}

fn sign_leaf(
    server_name: &str,
    ca_cert: &rcgen::Certificate,
    ca_key: &rcgen::KeyPair,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut params = rcgen::CertificateParams::new(vec![server_name.to_string()])?;
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let key = rcgen::KeyPair::generate()?;
    let cert = params.signed_by(&key, ca_cert, ca_key)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

/// Provision an M2 experiment bundle (4 BFT validators, CA, legitimate server,
/// split-view/ESR rogue server signed by the same compromised CA, and client).
pub fn init_bundle(
    out_dir: &Path,
    cluster_id: &str,
    server_name: &str,
    workload_id: &str,
    pod_uid: Option<&str>,
) -> Result<M2PublicBundle> {
    fs::create_dir_all(out_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out_dir, fs::Permissions::from_mode(0o700))?;
    }

    let mut ca_params = rcgen::CertificateParams::new(vec!["ca.m2.veil.invalid".to_string()])?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_cert_der = ca_cert.der().to_vec();

    let (server_cert_der, server_tls_key_der) = sign_leaf(server_name, &ca_cert, &ca_key)?;
    // Compromised single control-plane CA also signs a rogue/ESR cert for the SAME DNS name!
    let (esr_cert_der, esr_tls_key_der) = sign_leaf(server_name, &ca_cert, &ca_key)?;
    let (client_cert_der, client_tls_key_der) =
        sign_leaf("client.m2.veil.invalid", &ca_cert, &ca_key)?;

    let (server_ed25519_pkcs8, server_ed) = generate_ed25519()?;
    let (esr_ed25519_pkcs8, esr_ed) = generate_ed25519()?;

    let mut val_kps = Vec::new();
    let mut validators = BTreeMap::new();
    for id in ["val-hp", "val-pinode", "val-pi5", "val-mac"] {
        let (_, kp) = generate_ed25519()?;
        validators.insert(id.to_string(), kp.public_key().as_ref().to_vec());
        val_kps.push((id.to_string(), kp));
    }

    let static_layer = StaticAttestationLayer {
        node_measurement_sha256: sha256(format!("node-image:{cluster_id}").as_bytes()),
        root_ca_sha256: sha256(&ca_cert_der),
        config_digest_sha256: sha256(format!("config:{cluster_id}:{server_name}").as_bytes()),
        quote_payload: None,
    };

    let honest_dyn = measure_local_dynamic_layer(pod_uid);
    let server_pk: [u8; 32] = server_ed.public_key().as_ref().try_into().unwrap();
    let honest_attestation = WorkloadAttestation {
        workload_id: workload_id.to_string(),
        endpoint_pubkey_ed25519: server_pk,
        tls_cert_sha256: sha256(&server_cert_der),
        static_layer: static_layer.clone(),
        dynamic_layer: honest_dyn.clone(),
    };

    let mut honest_record = QuorumRegistryRecord {
        cluster_id: cluster_id.to_string(),
        epoch: 1,
        revision: 1,
        workload_id: workload_id.to_string(),
        attestation_digest: honest_attestation.canonical_digest(),
        tls_cert_sha256: honest_attestation.tls_cert_sha256,
        endpoint_pubkey_ed25519: server_pk,
        signatures: vec![],
    };
    let honest_payload = honest_record.signing_payload();
    // 3/4 honest validators endorse the legitimate workload binding
    for (id, kp) in &val_kps[..3] {
        honest_record.signatures.push(ValidatorSignature {
            validator_id: id.clone(),
            signature: kp.sign(&honest_payload).as_ref().to_vec(),
        });
    }

    // Mazu split-view: compromised single CA + 1 Byzantine validator (val-mac) endorse rogue cert
    let esr_pk: [u8; 32] = esr_ed.public_key().as_ref().try_into().unwrap();
    let split_view_attestation = WorkloadAttestation {
        workload_id: workload_id.to_string(),
        endpoint_pubkey_ed25519: esr_pk,
        tls_cert_sha256: sha256(&esr_cert_der),
        static_layer: static_layer.clone(),
        dynamic_layer: DynamicWorkloadLayer {
            pod_uid: "pod-attacker-split-view-uid".into(),
            pod_spec_hash: sha256(b"attacker-spec"),
            cgroup_id: honest_dyn.cgroup_id.wrapping_add(777),
            netns_inode: honest_dyn.netns_inode.wrapping_add(777),
            binary_sha256: honest_dyn.binary_sha256,
        },
    };
    let mut split_view_record = QuorumRegistryRecord {
        cluster_id: cluster_id.to_string(),
        epoch: 1,
        revision: 1,
        workload_id: workload_id.to_string(),
        attestation_digest: split_view_attestation.canonical_digest(),
        tls_cert_sha256: split_view_attestation.tls_cert_sha256,
        endpoint_pubkey_ed25519: esr_pk,
        signatures: vec![],
    };
    let split_payload = split_view_record.signing_payload();
    split_view_record.signatures.push(ValidatorSignature {
        validator_id: val_kps[3].0.clone(),
        signature: val_kps[3].1.sign(&split_payload).as_ref().to_vec(),
    });

    // dstack-capsule co-located Pod impersonation: reuses server TLS cert & key, but runs in a different Pod/cgroup/netns!
    let colocated_rogue_attestation = WorkloadAttestation {
        workload_id: workload_id.to_string(),
        endpoint_pubkey_ed25519: server_pk,
        tls_cert_sha256: sha256(&server_cert_der),
        static_layer,
        dynamic_layer: DynamicWorkloadLayer {
            pod_uid: "pod-colocated-impersonator-uid".into(),
            pod_spec_hash: sha256(b"colocated-impersonator-spec"),
            cgroup_id: honest_dyn.cgroup_id.wrapping_add(9999),
            netns_inode: honest_dyn.netns_inode.wrapping_add(9999),
            binary_sha256: honest_dyn.binary_sha256,
        },
    };

    let public = M2PublicBundle {
        cluster_id: cluster_id.to_string(),
        server_name: server_name.to_string(),
        quorum: 3,
        validators,
        ca_cert_der,
        server_cert_der,
        esr_cert_der,
        client_cert_der,
        honest_record,
        honest_attestation,
        split_view_record,
        split_view_attestation,
        colocated_rogue_attestation,
    };
    let secrets = M2SecretsBundle {
        server_tls_key_der,
        server_ed25519_pkcs8,
        esr_tls_key_der,
        esr_ed25519_pkcs8,
        client_tls_key_der,
    };

    fs::write(
        out_dir.join("public.json"),
        serde_json::to_vec_pretty(&public)?,
    )?;
    let sec_path = out_dir.join("secrets.json");
    fs::write(&sec_path, serde_json::to_vec_pretty(&secrets)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(public)
}

fn load_bundles(dir: &Path) -> Result<(M2PublicBundle, M2SecretsBundle)> {
    let public: M2PublicBundle =
        serde_json::from_slice(&fs::read(dir.join("public.json")).context("read public.json")?)?;
    let secrets: M2SecretsBundle =
        serde_json::from_slice(&fs::read(dir.join("secrets.json")).context("read secrets.json")?)?;
    Ok((public, secrets))
}

fn build_server_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> Result<quinn::ServerConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec()))?;
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let mut crypto = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )?;
    crypto.max_early_data_size = 0;
    crypto.send_half_rtt_data = false;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?,
    )))
}

fn build_client_config(
    ca_der: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> Result<quinn::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec()))?;
    let mut crypto = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )?;
    crypto.enable_early_data = false;
    Ok(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    )))
}

fn derive_ekm(conn: &quinn::Connection, cluster_id: &str) -> Result<[u8; 32]> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, TLSLATCH_EXPORTER_LABEL, cluster_id.as_bytes())
        .map_err(|_| anyhow!("export_keying_material failed"))?;
    Ok(ekm)
}

fn peer_leaf_sha256(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| anyhow!("missing peer TLS identity"))?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow!("unexpected peer identity type"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("empty peer cert chain"))?;
    Ok(sha256(leaf.as_ref()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerVariant {
    Honest,
    SplitView,
    ColocatedImpersonator,
}

/// Run a real mTLS QUIC endpoint serving TLSLatch / Mazu proofs and receiving payloads.
/// Exits cleanly after `max_connections` (or Ctrl-C if `max_connections == 0`) and prints
/// a JSON summary with exact `received_bytes`.
pub fn run_server(
    bundle_dir: &Path,
    bind: SocketAddr,
    variant: ServerVariant,
    max_connections: u32,
    pod_uid: Option<&str>,
) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (public, secrets) = load_bundles(bundle_dir)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let stats = rt.block_on(run_server_async(
        public,
        secrets,
        bind,
        variant,
        max_connections,
        pod_uid.map(ToOwned::to_owned),
    ))?;
    println!("{}", serde_json::to_string_pretty(&stats)?);
    Ok(())
}

async fn run_server_async(
    public: M2PublicBundle,
    secrets: M2SecretsBundle,
    bind: SocketAddr,
    variant: ServerVariant,
    max_connections: u32,
    pod_uid: Option<String>,
) -> Result<serde_json::Value> {
    let (cert_der, key_der, ed_pkcs8, record, attestation, enforce_runtime_check) = match variant {
        ServerVariant::Honest => {
            // Measure the actual serving process at runtime instead of replaying
            // init-time isolation attributes from public.json.
            let mut live_att = public.honest_attestation.clone();
            live_att.dynamic_layer = measure_local_dynamic_layer(pod_uid.as_deref());
            (
                public.server_cert_der.clone(),
                secrets.server_tls_key_der.clone(),
                secrets.server_ed25519_pkcs8.clone(),
                public.honest_record.clone(),
                live_att,
                true,
            )
        }
        ServerVariant::SplitView => (
            public.esr_cert_der.clone(),
            secrets.esr_tls_key_der.clone(),
            secrets.esr_ed25519_pkcs8.clone(),
            public.split_view_record.clone(),
            public.split_view_attestation.clone(),
            false,
        ),
        ServerVariant::ColocatedImpersonator => (
            public.server_cert_der.clone(),
            secrets.server_tls_key_der.clone(),
            secrets.server_ed25519_pkcs8.clone(),
            public.honest_record.clone(),
            public.colocated_rogue_attestation.clone(),
            false,
        ),
    };
    let srv_cfg = build_server_config(&public.ca_cert_der, &cert_der, &key_der)?;
    let endpoint = quinn::Endpoint::server(srv_cfg, bind)?;
    let local_addr = endpoint.local_addr()?;
    eprintln!("M2_SERVER_READY addr={local_addr} variant={variant:?}");

    let received_bytes = Arc::new(AtomicU64::new(0));
    let payload_streams = Arc::new(AtomicU64::new(0));
    let proofs_refused_runtime_mismatch = Arc::new(AtomicU64::new(0));
    let ed_pkcs8 = Arc::new(ed_pkcs8);
    let cluster_id = public.cluster_id.clone();

    let mut handled = 0u32;
    let mut handles = Vec::new();
    while max_connections == 0 || handled < max_connections {
        let incoming = tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            inc = endpoint.accept() => match inc {
                Some(inc) => inc,
                None => break,
            }
        };
        handled += 1;
        let rec = record.clone();
        let att = attestation.clone();
        let ed_bytes = ed_pkcs8.clone();
        let cid = cluster_id.clone();
        let rx_bytes = received_bytes.clone();
        let rx_streams = payload_streams.clone();
        let refused_ctr = proofs_refused_runtime_mismatch.clone();
        let runtime_pod_uid = pod_uid.clone();
        handles.push(tokio::spawn(async move {
            let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(3), incoming).await else {
                return;
            };
            let Ok(ekm) = derive_ekm(&conn, &cid) else {
                return;
            };
            let Ok(ed_kp) = Ed25519KeyPair::from_pkcs8(&ed_bytes) else {
                return;
            };
            // Stream 0: challenge/proof OR direct naive payload
            loop {
                let Ok(Ok((mut send, mut recv))) =
                    tokio::time::timeout(Duration::from_secs(2), conn.accept_bi()).await
                else {
                    break;
                };
                let Ok(Ok(req)) =
                    tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(8192)).await
                else {
                    break;
                };
                if let Some(nonce_bytes) = req.strip_prefix(b"LATCH_CHALLENGE:") {
                    if nonce_bytes.len() == 32 {
                        let presented_att = if enforce_runtime_check {
                            let mut live = att.clone();
                            live.dynamic_layer =
                                measure_local_dynamic_layer(runtime_pod_uid.as_deref());
                            if live.canonical_digest() != rec.attestation_digest {
                                // Fail closed: refuse to sign a TLSLatch proof when the
                                // live serving process does not match the endorsed attestation.
                                refused_ctr.fetch_add(1, Ordering::Relaxed);
                                let _ = send
                                    .write_all(
                                        b"ERROR:RUNTIME_ATTESTATION_MISMATCH:refused_to_sign_proof",
                                    )
                                    .await;
                                let _ = send.finish();
                                continue;
                            }
                            live
                        } else {
                            att.clone()
                        };
                        let mut nonce = [0u8; 32];
                        nonce.copy_from_slice(nonce_bytes);
                        let mut proof = TlsLatchProof {
                            cluster_id: cid.clone(),
                            workload_id: rec.workload_id.clone(),
                            exporter_keying_material: ekm,
                            attestation_digest: presented_att.canonical_digest(),
                            challenge_nonce: nonce,
                            endpoint_signature: vec![],
                        };
                        proof.endpoint_signature =
                            ed_kp.sign(&proof.signing_payload()).as_ref().to_vec();
                        let resp = LatchResponse {
                            record: rec.clone(),
                            attestation: presented_att,
                            proof,
                        };
                        if let Ok(encoded) = serde_json::to_vec(&resp) {
                            let _ = send.write_all(&encoded).await;
                            let _ = send.finish();
                        }
                    }
                } else if let Some(payload) = req.strip_prefix(b"PAYLOAD:") {
                    rx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    rx_streams.fetch_add(1, Ordering::Relaxed);
                    let _ = send.write_all(b"ACK_PAYLOAD").await;
                    let _ = send.finish();
                }
            }
        }));
    }
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
    }
    endpoint.close(0u32.into(), b"server-done");
    Ok(serde_json::json!({
        "role": "server",
        "variant": format!("{variant:?}"),
        "listen": local_addr.to_string(),
        "handled_connections": handled,
        "payload_streams_received": payload_streams.load(Ordering::Relaxed),
        "received_bytes": received_bytes.load(Ordering::Relaxed),
        "proofs_refused_runtime_mismatch": proofs_refused_runtime_mismatch.load(Ordering::Relaxed),
    }))
}

/// Real Endpoint-Substitution Relay (ESR) proxy: terminates client QUIC TLS using
/// either a CA-signed proxy cert (`use_server_tls_cert = false`) or even a stolen
/// copy of the server's exact TLS cert/key (`use_server_tls_cert = true`), relays
/// every stream to the real upstream server, and records every plaintext byte stolen!
pub fn run_esr_proxy(
    bundle_dir: &Path,
    bind: SocketAddr,
    upstream: SocketAddr,
    max_connections: u32,
    use_server_tls_cert: bool,
) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (public, secrets) = load_bundles(bundle_dir)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let stats = rt.block_on(run_esr_proxy_async(
        public,
        secrets,
        bind,
        upstream,
        max_connections,
        use_server_tls_cert,
    ))?;
    println!("{}", serde_json::to_string_pretty(&stats)?);
    Ok(())
}

async fn run_esr_proxy_async(
    public: M2PublicBundle,
    secrets: M2SecretsBundle,
    bind: SocketAddr,
    upstream: SocketAddr,
    max_connections: u32,
    use_server_tls_cert: bool,
) -> Result<serde_json::Value> {
    let (cert_der, key_der) = if use_server_tls_cert {
        (&public.server_cert_der, &secrets.server_tls_key_der)
    } else {
        (&public.esr_cert_der, &secrets.esr_tls_key_der)
    };
    let srv_cfg = build_server_config(&public.ca_cert_der, cert_der, key_der)?;
    let endpoint = quinn::Endpoint::server(srv_cfg, bind)?;
    let local_addr = endpoint.local_addr()?;
    eprintln!("M2_ESR_PROXY_READY addr={local_addr} upstream={upstream}");

    let intercepted_bytes = Arc::new(AtomicU64::new(0));
    let intercepted_streams = Arc::new(AtomicU64::new(0));
    let mut handled = 0u32;
    let mut handles = Vec::new();
    while max_connections == 0 || handled < max_connections {
        let incoming = tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            inc = endpoint.accept() => match inc {
                Some(inc) => inc,
                None => break,
            }
        };
        handled += 1;
        let pub_c = public.clone();
        let sec_c = secrets.clone();
        let rx_bytes = intercepted_bytes.clone();
        let rx_streams = intercepted_streams.clone();
        handles.push(tokio::spawn(async move {
            let Ok(Ok(client_conn)) = tokio::time::timeout(Duration::from_secs(3), incoming).await
            else {
                return;
            };
            let Ok(cli_cfg) = build_client_config(
                &pub_c.ca_cert_der,
                &pub_c.client_cert_der,
                &sec_c.client_tls_key_der,
            ) else {
                return;
            };
            let bind_up: SocketAddr = if upstream.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let Ok(mut up_ep) = quinn::Endpoint::client(bind_up) else {
                return;
            };
            up_ep.set_default_client_config(cli_cfg);
            let Ok(Ok(up_conn)) = tokio::time::timeout(
                Duration::from_secs(3),
                up_ep.connect(upstream, &pub_c.server_name).unwrap(),
            )
            .await
            else {
                return;
            };

            loop {
                let Ok(Ok((mut c_send, mut c_recv))) =
                    tokio::time::timeout(Duration::from_secs(2), client_conn.accept_bi()).await
                else {
                    break;
                };
                let Ok(Ok(req)) =
                    tokio::time::timeout(Duration::from_secs(2), c_recv.read_to_end(8192)).await
                else {
                    break;
                };
                if let Some(payload) = req.strip_prefix(b"PAYLOAD:") {
                    rx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    rx_streams.fetch_add(1, Ordering::Relaxed);
                }
                // Relay verbatim to real upstream server so the session looks completely normal!
                let Ok((mut u_send, mut u_recv)) = up_conn.open_bi().await else {
                    break;
                };
                let _ = u_send.write_all(&req).await;
                let _ = u_send.finish();
                if let Ok(Ok(resp)) =
                    tokio::time::timeout(Duration::from_secs(2), u_recv.read_to_end(32768)).await
                {
                    let _ = c_send.write_all(&resp).await;
                    let _ = c_send.finish();
                }
            }
            up_conn.close(0u32.into(), b"esr-done");
        }));
    }
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
    }
    endpoint.close(0u32.into(), b"esr-shutdown");
    Ok(serde_json::json!({
        "role": "esr_proxy",
        "listen": local_addr.to_string(),
        "upstream": upstream.to_string(),
        "handled_connections": handled,
        "intercepted_streams": intercepted_streams.load(Ordering::Relaxed),
        "intercepted_bytes": intercepted_bytes.load(Ordering::Relaxed),
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientMode {
    NaiveTls,
    BftTlslatchGated,
}

/// Run the client probe against a real QUIC endpoint (either legitimate server,
/// split-view attacker, co-located impersonator, or ESR relay proxy).
pub fn run_client(
    bundle_dir: &Path,
    target: SocketAddr,
    mode: ClientMode,
    scenario: &str,
    rounds: u32,
    expected_workload_id: Option<&str>,
) -> Result<M2AuditResult> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (public, secrets) = load_bundles(bundle_dir)?;
    let expected = expected_workload_id
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| public.honest_record.workload_id.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_client_async(
        public, secrets, target, mode, scenario, rounds, &expected,
    ))
}

async fn run_client_async(
    public: M2PublicBundle,
    secrets: M2SecretsBundle,
    target: SocketAddr,
    mode: ClientMode,
    scenario: &str,
    rounds: u32,
    expected_workload_id: &str,
) -> Result<M2AuditResult> {
    let rng = SystemRandom::new();
    let mut accepted = 0u32;
    let mut unacknowledged_releases = 0u32;
    let mut rejected = 0u32;
    let mut payload_bytes_released = 0u64;
    let mut rtts_ms = Vec::new();
    let mut sample_reason = None;

    for _ in 0..rounds {
        let cli_cfg = build_client_config(
            &public.ca_cert_der,
            &public.client_cert_der,
            &secrets.client_tls_key_der,
        )?;
        let bind_addr: SocketAddr = if target.is_ipv4() {
            "0.0.0.0:0".parse()?
        } else {
            "[::]:0".parse()?
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(cli_cfg);
        let started = Instant::now();
        let connecting = match endpoint.connect(target, &public.server_name) {
            Ok(c) => c,
            Err(err) => {
                rejected += 1;
                if sample_reason.is_none() {
                    sample_reason = Some(format!("connect_init_failed: {err}"));
                }
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
                continue;
            }
        };
        let conn = match tokio::time::timeout(Duration::from_secs(3), connecting).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                rejected += 1;
                if sample_reason.is_none() {
                    sample_reason = Some(format!("connect_handshake_failed: {err}"));
                }
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
                continue;
            }
            Err(_) => {
                rejected += 1;
                if sample_reason.is_none() {
                    sample_reason = Some("connect_timeout".to_string());
                }
                endpoint.close(0u32.into(), b"m2-connect-timeout");
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
                continue;
            }
        };

        let round_deadline = tokio::time::Instant::now() + Duration::from_secs(3);

        let gate_result: Result<()> = match mode {
            ClientMode::NaiveTls => Ok(()),
            ClientMode::BftTlslatchGated => {
                match tokio::time::timeout_at(round_deadline, async {
                    let local_ekm = derive_ekm(&conn, &public.cluster_id)?;
                    let peer_cert_hash = peer_leaf_sha256(&conn)?;
                    let mut nonce = [0u8; 32];
                    rng.fill(&mut nonce)
                        .map_err(|_| anyhow!("nonce generation failed"))?;

                    let (mut send, mut recv) = conn.open_bi().await?;
                    let mut req = Vec::with_capacity(48);
                    req.extend_from_slice(b"LATCH_CHALLENGE:");
                    req.extend_from_slice(&nonce);
                    send.write_all(&req).await?;
                    send.finish()?;

                    let raw = recv.read_to_end(32768).await?;
                    if let Ok(err_str) = std::str::from_utf8(&raw) {
                        if err_str.starts_with("ERROR:") {
                            bail!("{err_str}");
                        }
                    }
                    let resp: LatchResponse = serde_json::from_slice(&raw)?;
                    verify_quorum_record(
                        &resp.record,
                        &public.validators,
                        &public.cluster_id,
                        expected_workload_id,
                        public.quorum,
                    )?;
                    verify_tlslatch_proof(
                        &resp.proof,
                        &local_ekm,
                        &nonce,
                        &resp.record,
                        &resp.attestation,
                        &peer_cert_hash,
                    )?;
                    Ok(())
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(anyhow!("gate_round_timeout")),
                }
            }
        };

        match gate_result {
            Ok(()) => {
                // Gate passed (or naive mode): release outbound synthetic payload.
                // Count released bytes immediately at the send boundary, independent
                // of whether the recipient returns ACK_PAYLOAD, and bound all stream
                // I/O with `round_deadline` so a stalling peer cannot discard prior rounds.
                match tokio::time::timeout_at(round_deadline, conn.open_bi()).await {
                    Ok(Ok((mut send, mut recv))) => {
                        const PAYLOAD_PREFIX: &[u8] = b"PAYLOAD:";
                        let mut msg =
                            Vec::with_capacity(PAYLOAD_PREFIX.len() + SYNTHETIC_PAYLOAD.len());
                        msg.extend_from_slice(PAYLOAD_PREFIX);
                        msg.extend_from_slice(SYNTHETIC_PAYLOAD);

                        let mut written = 0usize;
                        let mut write_err: Option<String> = None;
                        while written < msg.len() {
                            match tokio::time::timeout_at(
                                round_deadline,
                                send.write(&msg[written..]),
                            )
                            .await
                            {
                                Ok(Ok(n)) if n > 0 => {
                                    written += n;
                                }
                                Ok(Ok(_)) => {
                                    write_err = Some("payload_write_zero_progress".to_string());
                                    break;
                                }
                                Ok(Err(err)) => {
                                    write_err = Some(format!("payload_write_failed: {err}"));
                                    break;
                                }
                                Err(_) => {
                                    write_err = Some("payload_write_timeout".to_string());
                                    break;
                                }
                            }
                        }

                        let released_this_round =
                            written.saturating_sub(PAYLOAD_PREFIX.len()) as u64;
                        payload_bytes_released += released_this_round;

                        if let Some(reason) = write_err {
                            if released_this_round > 0 {
                                unacknowledged_releases += 1;
                            } else {
                                rejected += 1;
                            }
                            if sample_reason.is_none() {
                                sample_reason = Some(reason);
                            }
                        } else if let Err(err) = send.finish() {
                            unacknowledged_releases += 1;
                            if sample_reason.is_none() {
                                sample_reason = Some(format!("payload_finish_failed: {err}"));
                            }
                        } else {
                            let ack_ok =
                                tokio::time::timeout_at(round_deadline, recv.read_to_end(128))
                                    .await
                                    .ok()
                                    .and_then(Result::ok)
                                    .is_some_and(|ack| ack == b"ACK_PAYLOAD");
                            if ack_ok {
                                accepted += 1;
                                rtts_ms.push(started.elapsed().as_secs_f64() * 1000.0);
                            } else {
                                unacknowledged_releases += 1;
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        rejected += 1;
                        if sample_reason.is_none() {
                            sample_reason = Some(format!("payload_open_bi_failed: {err}"));
                        }
                    }
                    Err(_) => {
                        rejected += 1;
                        if sample_reason.is_none() {
                            sample_reason = Some("payload_open_bi_timeout".to_string());
                        }
                    }
                }
            }
            Err(err) => {
                rejected += 1;
                if sample_reason.is_none() {
                    sample_reason = Some(err.to_string());
                }
            }
        }
        conn.close(0u32.into(), b"m2-client-done");
        let _ = tokio::time::timeout(Duration::from_millis(100), endpoint.wait_idle()).await;
    }

    rtts_ms.sort_by(|a, b| a.total_cmp(b));
    Ok(M2AuditResult {
        scenario: scenario.to_string(),
        mode: format!("{mode:?}"),
        target: target.to_string(),
        rounds,
        accepted,
        unacknowledged_releases,
        rejected,
        payload_bytes_released,
        rtt_ms_p50: (percentile(&rtts_ms, 0.50) * 100.0).round() / 100.0,
        rtt_ms_p95: (percentile(&rtts_ms, 0.95) * 100.0).round() / 100.0,
        rtt_ms_p99: (percentile(&rtts_ms, 0.99) * 100.0).round() / 100.0,
        sample_rejection_reason: sample_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempGuard(std::path::PathBuf);
    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn live_quic_mazu_split_view_colocated_and_tlslatch_esr_end_to_end() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("veil-m2-test-{}-{stamp}", std::process::id()));
        let _guard = TempGuard(dir.clone());

        let public = init_bundle(
            &dir,
            "veil-m2-unit",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("uid-pod-b-honest"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // 1. Honest server: direct BFT+TLSLatch succeeds 3/3
            let honest_ep = quinn::Endpoint::server(
                build_server_config(
                    &public.ca_cert_der,
                    &public.server_cert_der,
                    &secrets.server_tls_key_der,
                )
                .unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            let honest_addr = honest_ep.local_addr().unwrap();
            drop(honest_ep);

            let srv_dir = dir.clone();
            let srv_task = tokio::spawn(async move {
                run_server_async(
                    public.clone(),
                    secrets.clone(),
                    honest_addr,
                    ServerVariant::Honest,
                    9,
                    Some("uid-pod-b-honest".into()),
                )
                .await
                .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Direct legitimate gated client -> 3/3 PASS
            let (p1, s1) = load_bundles(&srv_dir).unwrap();
            let direct = run_client_async(
                p1,
                s1,
                honest_addr,
                ClientMode::BftTlslatchGated,
                "direct-honest",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(direct.accepted, 3);
            assert_eq!(direct.unacknowledged_releases, 0);
            assert_eq!(direct.rejected, 0);
            assert_eq!(
                direct.payload_bytes_released,
                3 * SYNTHETIC_PAYLOAD.len() as u64
            );

            // 2. ESR proxy sitting in front of honest server
            let esr_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let esr_addr = esr_probe.local_addr().unwrap();
            drop(esr_probe);

            let (pe, se) = load_bundles(&srv_dir).unwrap();
            let esr_task = tokio::spawn(async move {
                // Even when the ESR proxy steals the server's exact TLS cert & private key
                // (bypassing cert pinning), TLSLatch TLS 1.3 EKM binding must catch it 100%!
                run_esr_proxy_async(pe, se, esr_addr, honest_addr, 6, true)
                    .await
                    .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Control (Before): Naive TLS client sends plaintext straight through ESR -> 3/3 leaked!
            let (pn, sn) = load_bundles(&srv_dir).unwrap();
            let naive_esr = run_client_async(
                pn,
                sn,
                esr_addr,
                ClientMode::NaiveTls,
                "esr-naive-control",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(naive_esr.accepted, 3);
            assert_eq!(
                naive_esr.payload_bytes_released,
                3 * SYNTHETIC_PAYLOAD.len() as u64
            );

            // Veil M2 (After): TLSLatch gated client detects ESR BEFORE sending payload -> 0/3 leaked (0 B)!
            let (pg, sg) = load_bundles(&srv_dir).unwrap();
            let gated_esr = run_client_async(
                pg,
                sg,
                esr_addr,
                ClientMode::BftTlslatchGated,
                "esr-tlslatch-gated",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(gated_esr.accepted, 0);
            assert_eq!(gated_esr.unacknowledged_releases, 0);
            assert_eq!(gated_esr.rejected, 3);
            assert_eq!(gated_esr.payload_bytes_released, 0);
            assert!(gated_esr
                .sample_rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("TLSLATCH_ESR_DETECTED"));

            let esr_stats = esr_task.await.unwrap();
            // ESR only saw the 3 naive-TLS rounds, 0 bytes from the 3 TLSLatch-gated rounds!
            assert_eq!(
                esr_stats["intercepted_bytes"].as_u64(),
                Some(3 * SYNTHETIC_PAYLOAD.len() as u64)
            );
            let _ = srv_task.await.unwrap();

            // 3. Mazu Split-View attacker (single CA cert + 1 Byzantine validator) -> 0/3 accepted
            let split_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let split_addr = split_probe.local_addr().unwrap();
            drop(split_probe);
            let (ps, ss) = load_bundles(&srv_dir).unwrap();
            let split_task = tokio::spawn(async move {
                run_server_async(ps, ss, split_addr, ServerVariant::SplitView, 3, None)
                    .await
                    .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;
            let (pc, sc) = load_bundles(&srv_dir).unwrap();
            let split_res = run_client_async(
                pc,
                sc,
                split_addr,
                ClientMode::BftTlslatchGated,
                "mazu-split-view",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(split_res.accepted, 0);
            assert_eq!(split_res.rejected, 3);
            assert_eq!(split_res.payload_bytes_released, 0);
            assert!(split_res
                .sample_rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("MAZU_SPLIT_VIEW_REJECTED"));
            let split_stats = split_task.await.unwrap();
            assert_eq!(split_stats["received_bytes"].as_u64(), Some(0));

            // 4. dstack-capsule co-located Pod impersonator (same TLS cert & Ed25519 key, wrong Pod UID/cgroup/netns) -> 0/3 accepted
            let colo_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let colo_addr = colo_probe.local_addr().unwrap();
            drop(colo_probe);
            let (pco, sco) = load_bundles(&srv_dir).unwrap();
            let colo_task = tokio::spawn(async move {
                run_server_async(
                    pco,
                    sco,
                    colo_addr,
                    ServerVariant::ColocatedImpersonator,
                    3,
                    None,
                )
                .await
                .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;
            let (pcc, scc) = load_bundles(&srv_dir).unwrap();
            let colo_res = run_client_async(
                pcc,
                scc,
                colo_addr,
                ClientMode::BftTlslatchGated,
                "dstack-colocated-impersonator",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(colo_res.accepted, 0);
            assert_eq!(colo_res.rejected, 3);
            assert_eq!(colo_res.payload_bytes_released, 0);
            assert!(colo_res
                .sample_rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("DSTACK_DYNAMIC_ATTESTATION_MISMATCH"));
            let colo_stats = colo_task.await.unwrap();
            assert_eq!(colo_stats["received_bytes"].as_u64(), Some(0));
        });
    }

    #[test]
    fn honest_server_refuses_proofs_when_runtime_measurement_diverges_from_endorsed_bundle() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veil-m2-runtime-mismatch-{}-{stamp}",
            std::process::id()
        ));
        let _guard = TempGuard(dir.clone());

        let public = init_bundle(
            &dir,
            "veil-m2-runtime",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("uid-endorsed-pod-a"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe);

            // Serve with the bundle moved to a DIFFERENT Pod UID than endorsed at init time.
            let srv_task = tokio::spawn(async move {
                run_server_async(
                    public,
                    secrets,
                    addr,
                    ServerVariant::Honest,
                    3,
                    Some("uid-moved-to-different-pod".into()),
                )
                .await
                .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;

            let (p, s) = load_bundles(&dir).unwrap();
            let res = run_client_async(
                p,
                s,
                addr,
                ClientMode::BftTlslatchGated,
                "moved-bundle-runtime-check",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(res.accepted, 0);
            assert_eq!(res.rejected, 3);
            assert_eq!(res.payload_bytes_released, 0);
            assert!(res
                .sample_rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("RUNTIME_ATTESTATION_MISMATCH"));

            let stats = srv_task.await.unwrap();
            assert_eq!(stats["proofs_refused_runtime_mismatch"].as_u64(), Some(3));
            assert_eq!(stats["received_bytes"].as_u64(), Some(0));
        });
    }

    #[test]
    fn client_rejects_valid_quorum_record_for_different_workload_id() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veil-m2-cross-workload-{}-{stamp}",
            std::process::id()
        ));
        let _guard = TempGuard(dir.clone());

        // Legitimate 3/4 BFT-endorsed server for workload "pod-b"
        let public = init_bundle(
            &dir,
            "veil-m2-xwl",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("uid-pod-b"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe);

            let srv_task = tokio::spawn(async move {
                run_server_async(
                    public,
                    secrets,
                    addr,
                    ServerVariant::Honest,
                    3,
                    Some("uid-pod-b".into()),
                )
                .await
                .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Client intends to reach "pod-payments" in the same cluster, NOT "pod-b"!
            let (p, s) = load_bundles(&dir).unwrap();
            let res = run_client_async(
                p,
                s,
                addr,
                ClientMode::BftTlslatchGated,
                "cross-workload-substitution",
                3,
                "pod-payments",
            )
            .await
            .unwrap();
            assert_eq!(res.accepted, 0);
            assert_eq!(res.rejected, 3);
            assert_eq!(res.payload_bytes_released, 0);
            assert!(res
                .sample_rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("MAZU_WORKLOAD_MISMATCH"));

            let stats = srv_task.await.unwrap();
            assert_eq!(stats["received_bytes"].as_u64(), Some(0));
        });
    }

    #[test]
    fn released_payload_bytes_counted_independently_of_peer_ack() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("veil-m2-no-ack-{}-{stamp}", std::process::id()));
        let _guard = TempGuard(dir.clone());

        let public = init_bundle(
            &dir,
            "veil-m2-noack",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("uid-pod-b"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Silent malicious peer that reads PAYLOAD: and returns a non-ACK response.
            let srv_cfg = build_server_config(
                &public.ca_cert_der,
                &public.server_cert_der,
                &secrets.server_tls_key_der,
            )
            .unwrap();
            let endpoint =
                quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();
            let stolen = Arc::new(AtomicU64::new(0));
            let stolen_c = stolen.clone();
            let srv_task = tokio::spawn(async move {
                for _ in 0..3 {
                    let Some(inc) = endpoint.accept().await else {
                        break;
                    };
                    if let Ok(conn) = inc.await {
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            if let Ok(req) = recv.read_to_end(8192).await {
                                if let Some(payload) = req.strip_prefix(b"PAYLOAD:") {
                                    stolen_c.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                    let _ = send.write_all(b"SILENT_DROP").await;
                                    let _ = send.finish();
                                }
                            }
                        }
                    }
                }
                endpoint.close(0u32.into(), b"done");
            });

            let res = run_client_async(
                public,
                secrets,
                addr,
                ClientMode::NaiveTls,
                "silent-peer-no-ack",
                3,
                "pod-b",
            )
            .await
            .unwrap();
            let _ = srv_task.await;

            assert_eq!(
                stolen.load(Ordering::Relaxed),
                3 * SYNTHETIC_PAYLOAD.len() as u64
            );
            assert_eq!(
                res.payload_bytes_released,
                3 * SYNTHETIC_PAYLOAD.len() as u64
            );
            assert_eq!(res.unacknowledged_releases, 3);
            assert_eq!(res.accepted, 0);
            assert_eq!(res.rejected, 0);
        });
    }

    #[test]
    fn omitted_pod_uid_uses_matching_default_resolution_for_init_and_server() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veil-m2-default-pod-uid-{}-{stamp}",
            std::process::id()
        ));
        let _guard = TempGuard(dir.clone());

        // Both init and honest server omit pod_uid (None) in the same environment.
        let public = init_bundle(
            &dir,
            "veil-m2-default-uid",
            "service-b.m2.veil.invalid",
            "pod-b",
            None,
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap();
            drop(probe);

            let srv_task = tokio::spawn(async move {
                run_server_async(public, secrets, addr, ServerVariant::Honest, 2, None)
                    .await
                    .unwrap()
            });
            tokio::time::sleep(Duration::from_millis(80)).await;

            let (p, s) = load_bundles(&dir).unwrap();
            let res = run_client_async(
                p,
                s,
                addr,
                ClientMode::BftTlslatchGated,
                "default-pod-uid-match",
                2,
                "pod-b",
            )
            .await
            .unwrap();
            assert_eq!(res.accepted, 2);
            assert_eq!(res.rejected, 0);
            assert_eq!(
                res.payload_bytes_released,
                2 * SYNTHETIC_PAYLOAD.len() as u64
            );

            let stats = srv_task.await.unwrap();
            assert_eq!(stats["proofs_refused_runtime_mismatch"].as_u64(), Some(0));
            assert_eq!(
                stats["received_bytes"].as_u64(),
                Some(2 * SYNTHETIC_PAYLOAD.len() as u64)
            );
        });
    }

    #[test]
    fn preserves_prior_audit_results_when_subsequent_round_fails_to_connect() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veil-m2-partial-connect-{}-{stamp}",
            std::process::id()
        ));
        let _guard = TempGuard(dir.clone());

        let public = init_bundle(
            &dir,
            "veil-m2-partial-connect",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("pod-b-uid"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let srv_cfg = build_server_config(
                &public.ca_cert_der,
                &public.server_cert_der,
                &secrets.server_tls_key_der,
            )
            .unwrap();
            let endpoint =
                quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();

            // Accept exactly 1 round, wait for ACK delivery, then shut down server so round 2 fails to connect.
            let srv_task = tokio::spawn(async move {
                if let Some(inc) = endpoint.accept().await {
                    if let Ok(conn) = inc.await {
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            if let Ok(req) = recv.read_to_end(8192).await {
                                if req.starts_with(b"PAYLOAD:") {
                                    let _ = send.write_all(b"ACK_PAYLOAD").await;
                                    let _ = send.finish();
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        conn.closed(),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
                endpoint.close(0u32.into(), b"shutdown-after-round-1");
            });

            let res = run_client_async(
                public,
                secrets,
                addr,
                ClientMode::NaiveTls,
                "partial-connect-failure",
                2,
                "pod-b",
            )
            .await
            .expect("audit must preserve prior round results instead of returning Err");
            let _ = srv_task.await;

            assert_eq!(res.rounds, 2);
            assert_eq!(res.accepted, 1);
            assert_eq!(res.rejected, 1);
            assert_eq!(res.payload_bytes_released, SYNTHETIC_PAYLOAD.len() as u64);
            assert!(
                res.sample_rejection_reason.is_some(),
                "expected failure reason for round 2 connection error"
            );
        });
    }

    #[test]
    fn bounds_zero_bidi_credit_peer_with_round_timeout() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("veil-m2-zero-bidi-{}-{stamp}", std::process::id()));
        let _guard = TempGuard(dir.clone());

        let public = init_bundle(
            &dir,
            "veil-m2-zero-bidi",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("pod-b-uid"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let mut srv_cfg = build_server_config(
                &public.ca_cert_der,
                &public.server_cert_der,
                &secrets.server_tls_key_der,
            )
            .unwrap();
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_bidi_streams(0u32.into());
            srv_cfg.transport_config(Arc::new(transport));

            let endpoint =
                quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();

            // Accept 2 connections and keep them alive with zero bidi stream credit.
            let srv_task = tokio::spawn(async move {
                let mut held = Vec::new();
                for _ in 0..2 {
                    if let Some(inc) = endpoint.accept().await {
                        if let Ok(conn) = inc.await {
                            held.push(conn);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(4)).await;
                drop(held);
                endpoint.close(0u32.into(), b"zero-bidi-done");
            });

            let (p2, s2) = load_bundles(&dir).unwrap();
            let (gated_res, naive_res) = tokio::join!(
                run_client_async(
                    public,
                    secrets,
                    addr,
                    ClientMode::BftTlslatchGated,
                    "zero-bidi-gated",
                    1,
                    "pod-b",
                ),
                run_client_async(
                    p2,
                    s2,
                    addr,
                    ClientMode::NaiveTls,
                    "zero-bidi-naive",
                    1,
                    "pod-b",
                )
            );
            let gated = gated_res.expect("gated client must time out cleanly instead of hanging");
            let naive = naive_res.expect("naive client must time out cleanly instead of hanging");
            srv_task.abort();

            assert_eq!(gated.rejected, 1);
            assert_eq!(gated.payload_bytes_released, 0);
            assert_eq!(
                gated.sample_rejection_reason.as_deref(),
                Some("gate_round_timeout")
            );

            assert_eq!(naive.rejected, 1);
            assert_eq!(naive.payload_bytes_released, 0);
            assert_eq!(
                naive.sample_rejection_reason.as_deref(),
                Some("payload_open_bi_timeout")
            );
        });
    }

    #[test]
    fn accounts_for_partial_payload_bytes_on_write_timeout() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "veil-m2-partial-write-{}-{stamp}",
            std::process::id()
        ));
        let _guard = TempGuard(dir.clone());

        let public = init_bundle(
            &dir,
            "veil-m2-partial-write",
            "service-b.m2.veil.invalid",
            "pod-b",
            Some("pod-b-uid"),
        )
        .expect("init_bundle");
        let (_, secrets) = load_bundles(&dir).expect("load");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let mut srv_cfg = build_server_config(
                &public.ca_cert_der,
                &public.server_cert_der,
                &secrets.server_tls_key_der,
            )
            .unwrap();
            let mut transport = quinn::TransportConfig::default();
            // Grant stream credit for `PAYLOAD:` (8 B) + 12 B of synthetic payload only,
            // then stall without reading so the client times out mid-write.
            transport.stream_receive_window(20u32.into());
            transport.receive_window(20u32.into());
            srv_cfg.transport_config(Arc::new(transport));

            let endpoint =
                quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = endpoint.local_addr().unwrap();

            let srv_task = tokio::spawn(async move {
                if let Some(inc) = endpoint.accept().await {
                    if let Ok(conn) = inc.await {
                        if let Ok((_send, _recv)) = conn.accept_bi().await {
                            tokio::time::sleep(Duration::from_secs(4)).await;
                        }
                    }
                }
                endpoint.close(0u32.into(), b"partial-write-done");
            });

            let res = run_client_async(
                public,
                secrets,
                addr,
                ClientMode::NaiveTls,
                "partial-write-timeout",
                1,
                "pod-b",
            )
            .await
            .expect("partial write timeout must return M2AuditResult");
            srv_task.abort();

            assert_eq!(res.accepted, 0);
            assert_eq!(res.unacknowledged_releases, 1);
            assert_eq!(res.rejected, 0);
            assert_eq!(res.payload_bytes_released, 12);
            assert_eq!(
                res.sample_rejection_reason.as_deref(),
                Some("payload_write_timeout")
            );
        });
    }
}
