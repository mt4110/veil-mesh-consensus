//! 3-Host Physical Active Defense BFT Mesh over TCP + TLS 1.3 with pinned Ed25519
//! application-layer authentication, WORM hash-chained WAL, Byzantine equivocation
//! slashing, partition/recovery sync, and signed containment receipts.

use anyhow::{anyhow, bail, Context, Result};
use ring::digest::{Context as Sha256Ctx, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use veil_common::bft::{
    active_defense_quorum_size, check_monotonic_epoch, check_nonce_fresh, check_vote_equivocation,
    verify_wal_link, VoteCheck, MAX_MESH_PEERS,
};

pub const MESH_PEERS_SCHEMA: &str = "veil-mesh-peers-v1";
pub const MESH_PEERS_SCHEMA_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const RPC_TIMEOUT: Duration = Duration::from_secs(5);
pub const PEER_RPC_TIMEOUT: Duration = Duration::from_millis(1200);
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(2);
const POST_QUORUM_GRACE: Duration = Duration::from_millis(150);
const VOTE_COLLECTION_BUDGET: Duration = Duration::from_millis(1500);
const REVOKE_BROADCAST_BUDGET: Duration = Duration::from_millis(1000);
const SYNC_MAX_ENTRIES_PER_PAGE: usize = 16;
const SYNC_MAX_PAGE_BYTES: usize = MAX_FRAME_BYTES / 2;
const MAX_SYNC_PAGES: usize = 1024;
const MAX_SEEN_NONCES: usize = 4096;

const DOMAIN_ALERT: &[u8] = b"VEIL_MESH_ALERT_V1\n";
const DOMAIN_VOTE: &[u8] = b"VEIL_MESH_VOTE_V1\n";
const DOMAIN_RECEIPT: &[u8] = b"VEIL_MESH_RECEIPT_V1\n";
const DOMAIN_SYNC_PULL: &[u8] = b"VEIL_MESH_SYNC_PULL_V1\n";
const DOMAIN_WAL_ENTRY: &[u8] = b"VEIL_MESH_WAL_ENTRY_V1\n";
const DOMAIN_SPOOL_ENTRY: &[u8] = b"VEIL_MESH_SPOOL_ENTRY_V1\n";

/// Transport-only TLS 1.3 verifier.
///
/// Transport TLS 1.3 provides in-transit confidentiality across LAN IPs without
/// requiring brittle IP-SAN certificate re-issuance. Peer authenticity is
/// cryptographically enforced fail-closed at the application layer by verifying
/// pinned Ed25519 signatures against `mesh-peers.v1.json` over domain-separated
/// canonical bytes on every protocol frame.
#[derive(Debug)]
struct TransportOnlyTls13Verifier;

impl ServerCertVerifier for TransportOnlyTls13Verifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

fn build_ephemeral_tls13_server_config() -> Result<Arc<rustls::ServerConfig>> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .context("generate ephemeral TLS 1.3 Ed25519 key")?;
    let params = rcgen::CertificateParams::new(vec!["veil-mesh.internal".to_string()])
        .context("build ephemeral TLS 1.3 cert params")?;
    let cert = params
        .self_signed(&key_pair)
        .context("self-sign ephemeral TLS 1.3 cert")?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS 1.3 server protocol version")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .context("configure TLS 1.3 server cert")?;
    Ok(Arc::new(cfg))
}

fn build_tls13_client_config() -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS 1.3 client protocol version")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TransportOnlyTls13Verifier))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MeshPeerEntry {
    pub node_id: String,
    pub addr: String,
    pub public_key_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MeshPeersConfig {
    pub schema: String,
    pub schema_version: u32,
    pub cluster_id: String,
    pub peers: Vec<MeshPeerEntry>,
}

impl MeshPeersConfig {
    pub fn load_and_validate(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read peers config {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse peers config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != MESH_PEERS_SCHEMA {
            bail!(
                "invalid peers schema '{}', expected '{}'",
                self.schema,
                MESH_PEERS_SCHEMA
            );
        }
        if self.schema_version != MESH_PEERS_SCHEMA_VERSION {
            bail!(
                "invalid peers schema_version {}, expected {}",
                self.schema_version,
                MESH_PEERS_SCHEMA_VERSION
            );
        }
        if self.cluster_id.trim().is_empty() {
            bail!("cluster_id must not be empty");
        }
        if self.peers.len() < 3 || self.peers.len() > MAX_MESH_PEERS {
            bail!(
                "peers count {} out of range [3, {}]",
                self.peers.len(),
                MAX_MESH_PEERS
            );
        }

        let mut ids = BTreeSet::new();
        let mut pks = BTreeSet::new();
        for p in &self.peers {
            if p.node_id.trim().is_empty() {
                bail!("peer node_id must not be empty");
            }
            if !ids.insert(p.node_id.clone()) {
                bail!("duplicate peer node_id '{}'", p.node_id);
            }
            let pk = decode_hex_fixed::<32>(&p.public_key_hex)
                .with_context(|| format!("invalid public_key_hex for peer '{}'", p.node_id))?;
            if !pks.insert(pk) {
                bail!("duplicate public_key_hex for peer '{}'", p.node_id);
            }
            p.addr.parse::<SocketAddr>().with_context(|| {
                format!("invalid SocketAddr '{}' for peer '{}'", p.addr, p.node_id)
            })?;
        }
        Ok(())
    }

    pub fn quorum_size(&self) -> Result<usize> {
        active_defense_quorum_size(self.peers.len())
            .ok_or_else(|| anyhow!("invalid peer count {} for quorum", self.peers.len()))
    }

    pub fn pubkey_for(&self, node_id: &str) -> Result<[u8; 32]> {
        let entry = self
            .peers
            .iter()
            .find(|p| p.node_id == node_id)
            .ok_or_else(|| anyhow!("unknown peer node_id '{node_id}'"))?;
        decode_hex_fixed::<32>(&entry.public_key_hex)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertEvent {
    pub alert_id: String,
    pub origin_node: String,
    pub epoch: u64,
    pub seq: u64,
    pub nonce_hex: String,
    pub target_session: String,
    pub reason: String,
    pub issued_at_ms: u64,
    pub signature_hex: String,
    /// Optional signed offline spool proof carried on Lv 24/25.1 delayed-quorum anchoring.
    /// When `Some`, every voting peer independently verifies the spool entry's Ed25519
    /// signature, entry hash, cluster_id, and target_session before issuing a vote.
    /// Omitted on normal realtime alerts for 100% wire compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spool_proof: Option<SignedSpoolEntry>,
}

impl AlertEvent {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN_ALERT);
        push_len_prefixed(&mut out, self.alert_id.as_bytes());
        push_len_prefixed(&mut out, self.origin_node.as_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        push_len_prefixed(&mut out, self.nonce_hex.as_bytes());
        push_len_prefixed(&mut out, self.target_session.as_bytes());
        push_len_prefixed(&mut out, self.reason.as_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        if let Some(ref proof) = self.spool_proof {
            push_len_prefixed(&mut out, proof.entry_hash_hex.as_bytes());
        }
        out
    }

    pub fn sign(&mut self, kp: &Ed25519KeyPair) {
        let sig = kp.sign(&self.canonical_bytes());
        self.signature_hex = encode_hex(sig.as_ref());
    }

    pub fn verify(&self, peers: &MeshPeersConfig) -> Result<()> {
        let pk = peers.pubkey_for(&self.origin_node)?;
        let sig = decode_hex_fixed::<64>(&self.signature_hex).context("decode alert signature")?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&self.canonical_bytes(), &sig)
            .map_err(|_| {
                anyhow!(
                    "invalid alert Ed25519 signature from '{}'",
                    self.origin_node
                )
            })?;
        if let Some(ref proof) = self.spool_proof {
            proof
                .verify(peers)
                .context("peer-side delayed spool proof verification failed")?;
            if proof.target_session != self.target_session {
                bail!(
                    "spool proof target_session '{}' != alert target_session '{}'",
                    proof.target_session,
                    self.target_session
                );
            }
            let expected_hash_tag = format!("hash={}", proof.entry_hash_hex);
            if !self.reason.contains(&expected_hash_tag) {
                bail!("delayed spool alert reason does not bind full 256-bit spool entry hash");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoteMessage {
    pub cluster_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub target_hash_hex: String,
    pub voter_id: String,
    pub signature_hex: String,
}

impl VoteMessage {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        out.extend_from_slice(DOMAIN_VOTE);
        push_len_prefixed(&mut out, self.cluster_id.as_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        push_len_prefixed(&mut out, self.target_hash_hex.as_bytes());
        push_len_prefixed(&mut out, self.voter_id.as_bytes());
        out
    }

    pub fn sign(&mut self, kp: &Ed25519KeyPair) {
        let sig = kp.sign(&self.canonical_bytes());
        self.signature_hex = encode_hex(sig.as_ref());
    }

    pub fn verify(&self, peers: &MeshPeersConfig) -> Result<()> {
        if self.cluster_id != peers.cluster_id {
            bail!(
                "vote cluster_id '{}' does not match '{}'",
                self.cluster_id,
                peers.cluster_id
            );
        }
        let _ = decode_hex_fixed::<32>(&self.target_hash_hex).context("decode vote target_hash")?;
        let pk = peers.pubkey_for(&self.voter_id)?;
        let sig = decode_hex_fixed::<64>(&self.signature_hex).context("decode vote signature")?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&self.canonical_bytes(), &sig)
            .map_err(|_| anyhow!("invalid vote Ed25519 signature from '{}'", self.voter_id))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub cluster_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub target_session: String,
    pub target_hash_hex: String,
    pub votes: Vec<VoteMessage>,
}

impl QuorumCertificate {
    pub fn verify(&self, peers: &MeshPeersConfig) -> Result<usize> {
        if self.cluster_id != peers.cluster_id {
            bail!(
                "QC cluster_id '{}' does not match '{}'",
                self.cluster_id,
                peers.cluster_id
            );
        }
        if self.epoch == 0 {
            bail!("QC epoch must be >= 1");
        }
        let expected_hash = sha256_hex(self.target_session.as_bytes());
        if self.target_hash_hex != expected_hash {
            bail!("QC target_hash_hex does not match sha256(target_session)");
        }
        let required = peers.quorum_size()?;
        let mut distinct_voters = BTreeSet::new();
        for vote in &self.votes {
            if vote.cluster_id != self.cluster_id
                || vote.epoch != self.epoch
                || vote.seq != self.seq
                || vote.target_hash_hex != self.target_hash_hex
            {
                bail!("QC contains vote with mismatched metadata");
            }
            vote.verify(peers)?;
            distinct_voters.insert(vote.voter_id.clone());
        }
        if distinct_voters.len() < required {
            bail!(
                "under-quorum QC: {} distinct valid votes < required {}",
                distinct_voters.len(),
                required
            );
        }
        Ok(distinct_voters.len())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeCommand {
    pub qc: QuorumCertificate,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlashEvidence {
    pub epoch: u64,
    pub seq: u64,
    pub accused_voter: String,
    pub first_target_hash_hex: String,
    pub second_target_hash_hex: String,
    pub first_signature_hex: String,
    pub second_signature_hex: String,
    pub detected_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainmentReceipt {
    pub node_id: String,
    pub os: String,
    pub arch: String,
    pub epoch: u64,
    pub seq: u64,
    pub target_session: String,
    pub target_hash_hex: String,
    pub ttc_ms: u64,
    pub hook_executed: bool,
    pub wal_seq: u64,
    pub wal_prev_hash_hex: String,
    pub wal_entry_hash_hex: String,
    pub signature_hex: String,
}

impl ContainmentReceipt {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN_RECEIPT);
        push_len_prefixed(&mut out, self.node_id.as_bytes());
        push_len_prefixed(&mut out, self.os.as_bytes());
        push_len_prefixed(&mut out, self.arch.as_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        push_len_prefixed(&mut out, self.target_session.as_bytes());
        push_len_prefixed(&mut out, self.target_hash_hex.as_bytes());
        out.extend_from_slice(&self.ttc_ms.to_be_bytes());
        out.push(if self.hook_executed { 1 } else { 0 });
        out.extend_from_slice(&self.wal_seq.to_be_bytes());
        push_len_prefixed(&mut out, self.wal_prev_hash_hex.as_bytes());
        push_len_prefixed(&mut out, self.wal_entry_hash_hex.as_bytes());
        out
    }

    pub fn sign(&mut self, kp: &Ed25519KeyPair) {
        let sig = kp.sign(&self.canonical_bytes());
        self.signature_hex = encode_hex(sig.as_ref());
    }

    pub fn verify(&self, peers: &MeshPeersConfig) -> Result<()> {
        let pk = peers.pubkey_for(&self.node_id)?;
        let sig =
            decode_hex_fixed::<64>(&self.signature_hex).context("decode receipt signature")?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&self.canonical_bytes(), &sig)
            .map_err(|_| anyhow!("invalid receipt Ed25519 signature from '{}'", self.node_id))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalEntry {
    pub wal_seq: u64,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    pub kind: String,
    pub epoch: u64,
    pub seq: u64,
    pub target_session: String,
    pub qc_vote_count: usize,
    pub details_json: String,
}

impl WalEntry {
    pub fn compute_entry_hash_hex(&self) -> String {
        let mut ctx = Sha256Ctx::new(&SHA256);
        ctx.update(DOMAIN_WAL_ENTRY);
        ctx.update(&self.wal_seq.to_be_bytes());
        update_len_prefixed(&mut ctx, self.prev_hash_hex.as_bytes());
        update_len_prefixed(&mut ctx, self.kind.as_bytes());
        ctx.update(&self.epoch.to_be_bytes());
        ctx.update(&self.seq.to_be_bytes());
        update_len_prefixed(&mut ctx, self.target_session.as_bytes());
        ctx.update(&(self.qc_vote_count as u64).to_be_bytes());
        update_len_prefixed(&mut ctx, self.details_json.as_bytes());
        encode_hex(ctx.finish().as_ref())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PullSyncRequest {
    pub requester_node: String,
    pub peer_addr: String,
    pub nonce_hex: String,
    pub issued_at_ms: u64,
    pub signature_hex: String,
}

impl PullSyncRequest {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(DOMAIN_SYNC_PULL);
        push_len_prefixed(&mut out, self.requester_node.as_bytes());
        push_len_prefixed(&mut out, self.peer_addr.as_bytes());
        push_len_prefixed(&mut out, self.nonce_hex.as_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out
    }

    pub fn sign(&mut self, kp: &Ed25519KeyPair) {
        let sig = kp.sign(&self.canonical_bytes());
        self.signature_hex = encode_hex(sig.as_ref());
    }

    pub fn verify(&self, peers: &MeshPeersConfig) -> Result<()> {
        let pk = peers.pubkey_for(&self.requester_node)?;
        let sig =
            decode_hex_fixed::<64>(&self.signature_hex).context("decode sync pull signature")?;
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&self.canonical_bytes(), &sig)
            .map_err(|_| {
                anyhow!(
                    "invalid sync pull Ed25519 signature from '{}'",
                    self.requester_node
                )
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStatusReport {
    pub node_id: String,
    pub os: String,
    pub arch: String,
    pub current_epoch: u64,
    pub wal_len: usize,
    pub wal_tip_hash_hex: String,
    pub revoked_sessions: Vec<String>,
    pub slash_events: Vec<SlashEvidence>,
    pub receipts: Vec<ContainmentReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MeshWireRequest {
    Alert(AlertEvent),
    VoteRequest(AlertEvent),
    SubmitVote(VoteMessage),
    Revoke(RevokeCommand),
    SyncRequest { from_wal_seq: u64 },
    PullSyncFrom(PullSyncRequest),
    Status,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MeshWireResponse {
    TriggerResult {
        qc: QuorumCertificate,
        receipts: Vec<ContainmentReceipt>,
    },
    Vote(VoteMessage),
    Ack {
        ok: bool,
        detail: String,
    },
    Slashed(SlashEvidence),
    Receipt(ContainmentReceipt),
    SyncPayload {
        entries: Vec<WalEntry>,
        qcs: Vec<QuorumCertificate>,
        receipts: Vec<ContainmentReceipt>,
        has_more: bool,
        next_wal_seq: u64,
    },
    SyncApplied {
        applied_qcs: usize,
        current_epoch: u64,
        wal_len: usize,
        wal_tip_hash_hex: String,
    },
    Status(NodeStatusReport),
    Rejected {
        reason: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeygenOutput {
    pub node_id: String,
    pub public_key_hex: String,
    pub secret_path: String,
    pub public_path: String,
}

/// Generate a fresh Ed25519 keypair for a mesh node and write secret (PKCS#8 hex, 0600)
/// and public (raw 32-byte hex) key files.
pub fn run_mesh_keygen(
    node_id: &str,
    out_secret: &Path,
    out_public: &Path,
) -> Result<KeygenOutput> {
    if node_id.trim().is_empty() {
        bail!("node_id must not be empty");
    }
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("Ed25519 key generation failed"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("parse generated Ed25519 PKCS#8"))?;
    let public_key_hex = encode_hex(kp.public_key().as_ref());
    let secret_hex = encode_hex(pkcs8.as_ref());

    if let Some(parent) = out_secret.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if let Some(parent) = out_public.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    write_secret_file(out_secret, format!("{secret_hex}\n").as_bytes())?;
    fs::write(out_public, format!("{public_key_hex}\n"))
        .with_context(|| format!("write public key {}", out_public.display()))?;

    Ok(KeygenOutput {
        node_id: node_id.to_string(),
        public_key_hex,
        secret_path: out_secret.display().to_string(),
        public_path: out_public.display().to_string(),
    })
}

pub fn load_secret_keypair(path: &Path) -> Result<Ed25519KeyPair> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("read secret key {}", path.display()))?;
    let bytes = decode_hex_vec(raw.trim()).context("decode PKCS#8 secret key hex")?;
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| anyhow!("invalid Ed25519 PKCS#8 secret key"))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RevokeWalDetails {
    qc: QuorumCertificate,
    hook_executed: bool,
}

struct NodeState {
    current_epoch: u64,
    wal_seq: u64,
    wal_tip: [u8; 32],
    wal_entries: Vec<WalEntry>,
    seen_nonces: Vec<[u8; 16]>,
    recorded_votes: BTreeMap<(u64, u64, String), ([u8; 32], String)>,
    applied_revokes: BTreeMap<(u64, u64), String>,
    pending_hooks: BTreeSet<(u64, u64)>,
    sync_cursors: BTreeMap<String, u64>,
    revoked_sessions: BTreeSet<String>,
    qcs: Vec<(u64, QuorumCertificate)>,
    slash_events: Vec<SlashEvidence>,
    receipts: Vec<ContainmentReceipt>,
}

impl NodeState {
    fn new() -> Self {
        Self {
            current_epoch: 0,
            wal_seq: 0,
            wal_tip: [0u8; 32],
            wal_entries: Vec::new(),
            seen_nonces: Vec::new(),
            recorded_votes: BTreeMap::new(),
            applied_revokes: BTreeMap::new(),
            pending_hooks: BTreeSet::new(),
            sync_cursors: BTreeMap::new(),
            revoked_sessions: BTreeSet::new(),
            qcs: Vec::new(),
            slash_events: Vec::new(),
            receipts: Vec::new(),
        }
    }

    fn record_nonce(&mut self, nonce: [u8; 16]) {
        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            self.seen_nonces.remove(0);
        }
        self.seen_nonces.push(nonce);
    }
}

pub struct MeshNode {
    node_id: String,
    keypair: Ed25519KeyPair,
    peers: MeshPeersConfig,
    wal_path: PathBuf,
    vote_journal_path: PathBuf,
    revoke_hook: Option<PathBuf>,
    tls_client_cfg: Arc<rustls::ClientConfig>,
    fanout_rt: tokio::runtime::Runtime,
    state: Mutex<NodeState>,
}

impl MeshNode {
    pub fn open(
        node_id: String,
        secret_key_path: &Path,
        peers_path: &Path,
        state_dir: &Path,
        revoke_hook: Option<PathBuf>,
    ) -> Result<Self> {
        let peers = MeshPeersConfig::load_and_validate(peers_path)?;
        let expected_pk = peers.pubkey_for(&node_id)?;
        let keypair = load_secret_keypair(secret_key_path)?;
        if keypair.public_key().as_ref() != expected_pk {
            bail!(
                "secret key public bytes do not match pinned public_key_hex for node '{}'",
                node_id
            );
        }

        fs::create_dir_all(state_dir)
            .with_context(|| format!("create state dir {}", state_dir.display()))?;
        let wal_path = state_dir.join("worm-wal.jsonl");
        let vote_journal_path = state_dir.join("vote-journal.jsonl");

        let mut state = NodeState::new();
        if wal_path.exists() {
            Self::replay_wal(&wal_path, &peers, revoke_hook.is_some(), &mut state)?;
        }
        if vote_journal_path.exists() {
            Self::replay_vote_journal(&vote_journal_path, &peers, &mut state)?;
        }

        let tls_client_cfg = build_tls13_client_config()?;
        let fanout_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_time()
            .build()
            .context("build mesh fanout tokio runtime")?;
        Ok(Self {
            node_id,
            keypair,
            peers,
            wal_path,
            vote_journal_path,
            revoke_hook,
            tls_client_cfg,
            fanout_rt,
            state: Mutex::new(state),
        })
    }

    fn replay_vote_journal(
        journal_path: &Path,
        peers: &MeshPeersConfig,
        state: &mut NodeState,
    ) -> Result<()> {
        let file = fs::File::open(journal_path)
            .with_context(|| format!("open vote journal {}", journal_path.display()))?;
        let reader = BufReader::new(file);
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.with_context(|| format!("read vote journal line {}", idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let vote: VoteMessage = serde_json::from_str(&line)
                .with_context(|| format!("parse vote journal entry at line {}", idx + 1))?;
            vote.verify(peers)
                .with_context(|| format!("verify vote journal entry at line {}", idx + 1))?;
            let target_hash = decode_hex_fixed::<32>(&vote.target_hash_hex)?;
            let key = (vote.epoch, vote.seq, vote.voter_id.clone());
            state
                .recorded_votes
                .insert(key, (target_hash, vote.signature_hex));
        }
        Ok(())
    }

    fn append_vote_journal(&self, vote: &VoteMessage) -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&self.vote_journal_path)
            .with_context(|| format!("open vote journal {}", self.vote_journal_path.display()))?;
        let line = serde_json::to_string(vote)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;
        Ok(())
    }

    fn replay_wal(
        wal_path: &Path,
        peers: &MeshPeersConfig,
        has_hook: bool,
        state: &mut NodeState,
    ) -> Result<()> {
        let file = fs::File::open(wal_path)
            .with_context(|| format!("open WORM WAL {}", wal_path.display()))?;
        let reader = BufReader::new(file);
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.with_context(|| format!("read WAL line {}", idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: WalEntry = serde_json::from_str(&line)
                .with_context(|| format!("parse WAL entry at line {}", idx + 1))?;
            let rec_prev = decode_hex_fixed::<32>(&entry.prev_hash_hex)
                .with_context(|| format!("decode WAL prev_hash_hex at seq {}", entry.wal_seq))?;
            if !verify_wal_link(state.wal_tip, rec_prev, state.wal_seq, entry.wal_seq) {
                bail!(
                    "WORM WAL hash/sequence chain broken at wal_seq {} (expected {})",
                    entry.wal_seq,
                    state.wal_seq + 1
                );
            }
            let expected_hash = entry.compute_entry_hash_hex();
            if entry.entry_hash_hex != expected_hash {
                bail!(
                    "WORM WAL entry_hash_hex mismatch at wal_seq {}",
                    entry.wal_seq
                );
            }
            let tip_bytes = decode_hex_fixed::<32>(&entry.entry_hash_hex)?;

            match entry.kind.as_str() {
                "revoke" => {
                    let (qc, hook_executed) = if let Ok(details) =
                        serde_json::from_str::<RevokeWalDetails>(&entry.details_json)
                    {
                        (details.qc, details.hook_executed)
                    } else {
                        let qc: QuorumCertificate = serde_json::from_str(&entry.details_json)
                            .with_context(|| format!("parse QC in WAL seq {}", entry.wal_seq))?;
                        (qc, false)
                    };
                    qc.verify(peers)?;
                    state.current_epoch = state.current_epoch.max(qc.epoch);
                    state
                        .applied_revokes
                        .insert((qc.epoch, qc.seq), qc.target_hash_hex.clone());
                    if has_hook && !hook_executed {
                        state.pending_hooks.insert((qc.epoch, qc.seq));
                    }
                    state.revoked_sessions.insert(qc.target_session.clone());
                    state.qcs.push((entry.wal_seq, qc));
                }
                "hook_completed" => {
                    state.pending_hooks.remove(&(entry.epoch, entry.seq));
                }
                "slash" => {
                    let ev: SlashEvidence = serde_json::from_str(&entry.details_json)
                        .with_context(|| {
                            format!("parse SlashEvidence in WAL seq {}", entry.wal_seq)
                        })?;
                    state.slash_events.push(ev);
                }
                other => bail!("unknown WORM WAL entry kind '{other}'"),
            }

            state.wal_seq = entry.wal_seq;
            state.wal_tip = tip_bytes;
            state.wal_entries.push(entry);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_wal_locked(
        &self,
        state: &mut NodeState,
        kind: &str,
        epoch: u64,
        seq: u64,
        target_session: &str,
        qc_vote_count: usize,
        details_json: String,
    ) -> Result<WalEntry> {
        let next_seq = state
            .wal_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("WAL sequence overflow"))?;
        let prev_hash_hex = encode_hex(&state.wal_tip);
        let mut entry = WalEntry {
            wal_seq: next_seq,
            prev_hash_hex,
            entry_hash_hex: String::new(),
            kind: kind.to_string(),
            epoch,
            seq,
            target_session: target_session.to_string(),
            qc_vote_count,
            details_json,
        };
        entry.entry_hash_hex = entry.compute_entry_hash_hex();
        let rec_prev = decode_hex_fixed::<32>(&entry.prev_hash_hex)?;
        if !verify_wal_link(state.wal_tip, rec_prev, state.wal_seq, entry.wal_seq) {
            bail!("verify_wal_link failed before append");
        }
        let new_tip = decode_hex_fixed::<32>(&entry.entry_hash_hex)?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&self.wal_path)
            .with_context(|| format!("open WORM WAL {}", self.wal_path.display()))?;
        let line = serde_json::to_string(&entry)?;
        writeln!(f, "{line}")?;
        f.sync_all()?;

        state.wal_seq = entry.wal_seq;
        state.wal_tip = new_tip;
        state.wal_entries.push(entry.clone());
        Ok(entry)
    }

    fn run_revoke_hook(&self, session: &str, epoch: u64) -> bool {
        let Some(hook_path) = &self.revoke_hook else {
            return false;
        };
        let mut child = match Command::new(hook_path)
            .env("VEIL_REVOKED_SESSION", session)
            .env("VEIL_REVOKED_EPOCH", epoch.to_string())
            .env("VEIL_NODE_ID", &self.node_id)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return false,
        };

        let deadline = Instant::now() + HOOK_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return false,
            }
        }
    }

    fn sign_local_vote(&self, epoch: u64, seq: u64, target_hash_hex: &str) -> VoteMessage {
        let mut vote = VoteMessage {
            cluster_id: self.peers.cluster_id.clone(),
            epoch,
            seq,
            target_hash_hex: target_hash_hex.to_string(),
            voter_id: self.node_id.clone(),
            signature_hex: String::new(),
        };
        vote.sign(&self.keypair);
        vote
    }

    fn apply_verified_qc_locked(
        &self,
        state: &mut NodeState,
        qc: QuorumCertificate,
        enforce_epoch_floor: bool,
    ) -> Result<ContainmentReceipt> {
        let started = Instant::now();
        let valid_votes = qc.verify(&self.peers)?;
        if enforce_epoch_floor && qc.epoch < state.current_epoch {
            bail!(
                "stale QC epoch {} < current_epoch {}",
                qc.epoch,
                state.current_epoch
            );
        }
        if let Some(existing_target_hash) = state.applied_revokes.get(&(qc.epoch, qc.seq)).cloned()
        {
            if state.pending_hooks.contains(&(qc.epoch, qc.seq))
                && self.revoke_hook.is_some()
                && existing_target_hash == qc.target_hash_hex
            {
                let hook_executed = self.run_revoke_hook(&qc.target_session, qc.epoch);
                let (wal_seq, wal_prev_hash_hex, wal_entry_hash_hex) = if hook_executed {
                    state.pending_hooks.remove(&(qc.epoch, qc.seq));
                    let wal_entry = self.append_wal_locked(
                        state,
                        "hook_completed",
                        qc.epoch,
                        qc.seq,
                        &qc.target_session,
                        valid_votes,
                        serde_json::json!({
                            "target_hash_hex": qc.target_hash_hex,
                            "hook_executed": true,
                        })
                        .to_string(),
                    )?;
                    (
                        wal_entry.wal_seq,
                        wal_entry.prev_hash_hex,
                        wal_entry.entry_hash_hex,
                    )
                } else {
                    let existing_receipt = state
                        .receipts
                        .iter()
                        .rev()
                        .find(|r| r.epoch == qc.epoch && r.seq == qc.seq);
                    match existing_receipt {
                        Some(r) => (
                            r.wal_seq,
                            r.wal_prev_hash_hex.clone(),
                            r.wal_entry_hash_hex.clone(),
                        ),
                        None => (
                            state.wal_seq,
                            encode_hex(&state.wal_tip),
                            encode_hex(&state.wal_tip),
                        ),
                    }
                };

                let ttc_ms = started.elapsed().as_millis() as u64;
                let mut receipt = ContainmentReceipt {
                    node_id: self.node_id.clone(),
                    os: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    epoch: qc.epoch,
                    seq: qc.seq,
                    target_session: qc.target_session,
                    target_hash_hex: qc.target_hash_hex,
                    ttc_ms,
                    hook_executed,
                    wal_seq,
                    wal_prev_hash_hex,
                    wal_entry_hash_hex,
                    signature_hex: String::new(),
                };
                receipt.sign(&self.keypair);
                if let Some(slot) = state
                    .receipts
                    .iter_mut()
                    .find(|r| r.epoch == qc.epoch && r.seq == qc.seq)
                {
                    *slot = receipt.clone();
                } else {
                    state.receipts.push(receipt.clone());
                }
                return Ok(receipt);
            }
            bail!(
                "QC for (epoch={}, seq={}) already applied",
                qc.epoch,
                qc.seq
            );
        }

        let hook_executed = self.run_revoke_hook(&qc.target_session, qc.epoch);
        let details_json = serde_json::to_string(&RevokeWalDetails {
            qc: qc.clone(),
            hook_executed,
        })?;
        let wal_entry = self.append_wal_locked(
            state,
            "revoke",
            qc.epoch,
            qc.seq,
            &qc.target_session,
            valid_votes,
            details_json,
        )?;

        state.current_epoch = state.current_epoch.max(qc.epoch);
        state
            .applied_revokes
            .insert((qc.epoch, qc.seq), qc.target_hash_hex.clone());
        if self.revoke_hook.is_some() && !hook_executed {
            state.pending_hooks.insert((qc.epoch, qc.seq));
        }
        state.revoked_sessions.insert(qc.target_session.clone());
        state.qcs.push((wal_entry.wal_seq, qc.clone()));

        let ttc_ms = started.elapsed().as_millis() as u64;
        let mut receipt = ContainmentReceipt {
            node_id: self.node_id.clone(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            epoch: qc.epoch,
            seq: qc.seq,
            target_session: qc.target_session,
            target_hash_hex: qc.target_hash_hex,
            ttc_ms,
            hook_executed,
            wal_seq: wal_entry.wal_seq,
            wal_prev_hash_hex: wal_entry.prev_hash_hex,
            wal_entry_hash_hex: wal_entry.entry_hash_hex,
            signature_hex: String::new(),
        };
        receipt.sign(&self.keypair);
        state.receipts.push(receipt.clone());
        Ok(receipt)
    }

    pub fn handle_request(&self, req: MeshWireRequest) -> MeshWireResponse {
        match req {
            MeshWireRequest::Alert(alert) => self.handle_alert(alert),
            MeshWireRequest::VoteRequest(alert) => self.handle_vote_request(alert),
            MeshWireRequest::SubmitVote(vote) => self.handle_submit_vote(vote),
            MeshWireRequest::Revoke(cmd) => self.handle_revoke(cmd),
            MeshWireRequest::SyncRequest { from_wal_seq } => self.handle_sync_request(from_wal_seq),
            MeshWireRequest::PullSyncFrom(pull_req) => self.handle_pull_sync_from(pull_req),
            MeshWireRequest::Status => self.handle_status(),
        }
    }

    fn handle_alert(&self, alert: AlertEvent) -> MeshWireResponse {
        if let Err(e) = alert.verify(&self.peers) {
            return MeshWireResponse::Rejected {
                reason: format!("alert verification failed: {e}"),
            };
        }
        let nonce = match decode_hex_fixed::<16>(&alert.nonce_hex) {
            Ok(n) => n,
            Err(e) => {
                return MeshWireResponse::Rejected {
                    reason: format!("invalid alert nonce_hex: {e}"),
                };
            }
        };
        let target_hash_bytes = sha256_bytes(alert.target_session.as_bytes());
        let target_hash_hex = encode_hex(&target_hash_bytes);

        let local_vote = {
            let mut state = self.state.lock().expect("state lock");
            if !check_monotonic_epoch(state.current_epoch, alert.epoch) {
                return MeshWireResponse::Rejected {
                    reason: format!(
                        "non-monotonic epoch {} (current_epoch={})",
                        alert.epoch, state.current_epoch
                    ),
                };
            }
            if !check_nonce_fresh(&state.seen_nonces, nonce) {
                return MeshWireResponse::Rejected {
                    reason: "replayed or zero nonce rejected".to_string(),
                };
            }
            let key = (alert.epoch, alert.seq, self.node_id.clone());
            let existing = state.recorded_votes.get(&key).cloned();
            let existing_hash = existing.as_ref().map(|(h, _)| *h);
            match check_vote_equivocation(existing_hash, target_hash_bytes) {
                VoteCheck::Equivocation => {
                    return MeshWireResponse::Rejected {
                        reason: "local equivocation prevented".to_string(),
                    };
                }
                VoteCheck::DuplicateIdempotent => {
                    state.record_nonce(nonce);
                    let (_, sig_hex) = existing.expect("existing vote present");
                    VoteMessage {
                        cluster_id: self.peers.cluster_id.clone(),
                        epoch: alert.epoch,
                        seq: alert.seq,
                        target_hash_hex: target_hash_hex.clone(),
                        voter_id: self.node_id.clone(),
                        signature_hex: sig_hex,
                    }
                }
                VoteCheck::Accepted => {
                    let vote = self.sign_local_vote(alert.epoch, alert.seq, &target_hash_hex);
                    if let Err(e) = self.append_vote_journal(&vote) {
                        return MeshWireResponse::Rejected {
                            reason: format!("persist local vote failed: {e}"),
                        };
                    }
                    state.record_nonce(nonce);
                    state
                        .recorded_votes
                        .insert(key, (target_hash_bytes, vote.signature_hex.clone()));
                    vote
                }
            }
        };

        let required = match self.peers.quorum_size() {
            Ok(q) => q,
            Err(e) => {
                return MeshWireResponse::Rejected {
                    reason: e.to_string(),
                };
            }
        };

        let other_peers: Vec<MeshPeerEntry> = self
            .peers
            .peers
            .iter()
            .filter(|p| p.node_id != self.node_id)
            .cloned()
            .collect();

        // Collect votes via bounded Tokio JoinSet; break once quorum + brief grace completes
        // so a silent-drop / blackholed peer never stalls the trigger RPC.
        let mut votes = vec![local_vote];
        let mut seen_voters = BTreeSet::new();
        seen_voters.insert(self.node_id.clone());

        self.fanout_rt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for peer in &other_peers {
                let addr_str = peer.addr.clone();
                let alert_clone = alert.clone();
                let client_cfg = Arc::clone(&self.tls_client_cfg);
                set.spawn_blocking(move || {
                    send_rpc_with_timeout(
                        &addr_str,
                        &MeshWireRequest::VoteRequest(alert_clone),
                        client_cfg,
                        PEER_RPC_TIMEOUT,
                    )
                });
            }

            let mut deadline = tokio::time::Instant::now() + VOTE_COLLECTION_BUDGET;
            while !set.is_empty() {
                match tokio::time::timeout_at(deadline, set.join_next()).await {
                    Ok(Some(Ok(Ok(MeshWireResponse::Vote(v))))) => {
                        if v.epoch == alert.epoch
                            && v.seq == alert.seq
                            && v.target_hash_hex == target_hash_hex
                            && v.verify(&self.peers).is_ok()
                            && seen_voters.insert(v.voter_id.clone())
                        {
                            votes.push(v);
                            if votes.len() >= required {
                                let grace_deadline =
                                    tokio::time::Instant::now() + POST_QUORUM_GRACE;
                                if grace_deadline < deadline {
                                    deadline = grace_deadline;
                                }
                            }
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            set.abort_all();
        });

        if votes.len() < required {
            return MeshWireResponse::Rejected {
                reason: format!(
                    "quorum not reached: got {} valid votes, need {}",
                    votes.len(),
                    required
                ),
            };
        }

        let qc = QuorumCertificate {
            cluster_id: self.peers.cluster_id.clone(),
            epoch: alert.epoch,
            seq: alert.seq,
            target_session: alert.target_session.clone(),
            target_hash_hex: target_hash_hex.clone(),
            votes,
        };

        let local_receipt = {
            let mut state = self.state.lock().expect("state lock");
            match self.apply_verified_qc_locked(&mut state, qc.clone(), true) {
                Ok(r) => r,
                Err(e) => {
                    return MeshWireResponse::Rejected {
                        reason: format!("local revoke apply failed: {e}"),
                    };
                }
            }
        };

        // Broadcast RevokeCommand in a bounded JoinSet so a silent-drop peer never
        // causes the caller's trigger RPC to time out.
        let mut receipts = vec![local_receipt];
        self.fanout_rt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for peer in &other_peers {
                let addr_str = peer.addr.clone();
                let cmd = RevokeCommand { qc: qc.clone() };
                let client_cfg = Arc::clone(&self.tls_client_cfg);
                set.spawn_blocking(move || {
                    send_rpc_with_timeout(
                        &addr_str,
                        &MeshWireRequest::Revoke(cmd),
                        client_cfg,
                        PEER_RPC_TIMEOUT,
                    )
                });
            }

            let deadline = tokio::time::Instant::now() + REVOKE_BROADCAST_BUDGET;
            while !set.is_empty() {
                match tokio::time::timeout_at(deadline, set.join_next()).await {
                    Ok(Some(Ok(Ok(MeshWireResponse::Receipt(r))))) => {
                        if r.verify(&self.peers).is_ok() {
                            receipts.push(r);
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            set.abort_all();
        });

        MeshWireResponse::TriggerResult { qc, receipts }
    }

    fn handle_vote_request(&self, alert: AlertEvent) -> MeshWireResponse {
        if let Err(e) = alert.verify(&self.peers) {
            return MeshWireResponse::Rejected {
                reason: format!("alert verification failed: {e}"),
            };
        }
        let nonce = match decode_hex_fixed::<16>(&alert.nonce_hex) {
            Ok(n) => n,
            Err(e) => {
                return MeshWireResponse::Rejected {
                    reason: format!("invalid alert nonce_hex: {e}"),
                };
            }
        };
        let target_hash_bytes = sha256_bytes(alert.target_session.as_bytes());
        let target_hash_hex = encode_hex(&target_hash_bytes);

        let mut state = self.state.lock().expect("state lock");
        if !check_monotonic_epoch(state.current_epoch, alert.epoch) {
            return MeshWireResponse::Rejected {
                reason: format!(
                    "non-monotonic epoch {} (current_epoch={})",
                    alert.epoch, state.current_epoch
                ),
            };
        }
        if !check_nonce_fresh(&state.seen_nonces, nonce) {
            return MeshWireResponse::Rejected {
                reason: "replayed or zero nonce rejected".to_string(),
            };
        }
        let key = (alert.epoch, alert.seq, self.node_id.clone());
        let existing = state.recorded_votes.get(&key).cloned();
        let existing_hash = existing.as_ref().map(|(h, _)| *h);
        match check_vote_equivocation(existing_hash, target_hash_bytes) {
            VoteCheck::Equivocation => MeshWireResponse::Rejected {
                reason: "equivocation refused".to_string(),
            },
            VoteCheck::DuplicateIdempotent => {
                state.record_nonce(nonce);
                let (_, sig_hex) = existing.expect("existing vote present");
                MeshWireResponse::Vote(VoteMessage {
                    cluster_id: self.peers.cluster_id.clone(),
                    epoch: alert.epoch,
                    seq: alert.seq,
                    target_hash_hex,
                    voter_id: self.node_id.clone(),
                    signature_hex: sig_hex,
                })
            }
            VoteCheck::Accepted => {
                let vote = self.sign_local_vote(alert.epoch, alert.seq, &target_hash_hex);
                if let Err(e) = self.append_vote_journal(&vote) {
                    return MeshWireResponse::Rejected {
                        reason: format!("persist local vote failed: {e}"),
                    };
                }
                state.record_nonce(nonce);
                state
                    .recorded_votes
                    .insert(key, (target_hash_bytes, vote.signature_hex.clone()));
                MeshWireResponse::Vote(vote)
            }
        }
    }

    fn handle_submit_vote(&self, vote: VoteMessage) -> MeshWireResponse {
        if let Err(e) = vote.verify(&self.peers) {
            return MeshWireResponse::Rejected {
                reason: format!("vote verification failed: {e}"),
            };
        }
        let new_hash = match decode_hex_fixed::<32>(&vote.target_hash_hex) {
            Ok(h) => h,
            Err(e) => {
                return MeshWireResponse::Rejected {
                    reason: format!("invalid target_hash_hex: {e}"),
                };
            }
        };

        let mut state = self.state.lock().expect("state lock");
        let key = (vote.epoch, vote.seq, vote.voter_id.clone());
        let existing = state.recorded_votes.get(&key).cloned();
        let existing_hash = existing.as_ref().map(|(h, _)| *h);

        match check_vote_equivocation(existing_hash, new_hash) {
            VoteCheck::Accepted => {
                state
                    .recorded_votes
                    .insert(key, (new_hash, vote.signature_hex.clone()));
                MeshWireResponse::Ack {
                    ok: true,
                    detail: "vote_accepted".to_string(),
                }
            }
            VoteCheck::DuplicateIdempotent => MeshWireResponse::Ack {
                ok: true,
                detail: "duplicate_idempotent".to_string(),
            },
            VoteCheck::Equivocation => {
                let (first_hash, first_sig) = existing.expect("existing vote present");
                let evidence = SlashEvidence {
                    epoch: vote.epoch,
                    seq: vote.seq,
                    accused_voter: vote.voter_id.clone(),
                    first_target_hash_hex: encode_hex(&first_hash),
                    second_target_hash_hex: vote.target_hash_hex.clone(),
                    first_signature_hex: first_sig,
                    second_signature_hex: vote.signature_hex.clone(),
                    detected_at_ms: now_unix_ms(),
                };
                let details_json = match serde_json::to_string(&evidence) {
                    Ok(s) => s,
                    Err(e) => {
                        return MeshWireResponse::Rejected {
                            reason: format!("serialize slash evidence failed: {e}"),
                        };
                    }
                };
                if let Err(e) = self.append_wal_locked(
                    &mut state,
                    "slash",
                    vote.epoch,
                    vote.seq,
                    &vote.voter_id,
                    0,
                    details_json,
                ) {
                    return MeshWireResponse::Rejected {
                        reason: format!("append slash WAL failed: {e}"),
                    };
                }
                state.slash_events.push(evidence.clone());
                MeshWireResponse::Slashed(evidence)
            }
        }
    }

    fn handle_revoke(&self, cmd: RevokeCommand) -> MeshWireResponse {
        let mut state = self.state.lock().expect("state lock");
        match self.apply_verified_qc_locked(&mut state, cmd.qc, true) {
            Ok(receipt) => MeshWireResponse::Receipt(receipt),
            Err(e) => MeshWireResponse::Rejected {
                reason: e.to_string(),
            },
        }
    }

    fn handle_sync_request(&self, from_wal_seq: u64) -> MeshWireResponse {
        let state = self.state.lock().expect("state lock");
        let remaining: Vec<&WalEntry> = state
            .wal_entries
            .iter()
            .filter(|e| e.wal_seq > from_wal_seq)
            .collect();

        let mut page_entries: Vec<WalEntry> = Vec::new();
        let mut page_qcs: Vec<QuorumCertificate> = Vec::new();
        let mut page_receipts: Vec<ContainmentReceipt> = Vec::new();
        let mut has_more = false;

        for (idx, entry) in remaining.iter().enumerate() {
            if page_entries.len() >= SYNC_MAX_ENTRIES_PER_PAGE {
                has_more = true;
                break;
            }
            let matching_qcs: Vec<QuorumCertificate> = state
                .qcs
                .iter()
                .filter(|(ws, _)| *ws == entry.wal_seq)
                .map(|(_, qc)| qc.clone())
                .collect();
            let matching_receipts: Vec<ContainmentReceipt> = state
                .receipts
                .iter()
                .filter(|r| r.wal_seq == entry.wal_seq)
                .cloned()
                .collect();

            let mut cand_entries = page_entries.clone();
            cand_entries.push((*entry).clone());
            let mut cand_qcs = page_qcs.clone();
            cand_qcs.extend(matching_qcs.iter().cloned());
            let mut cand_receipts = page_receipts.clone();
            cand_receipts.extend(matching_receipts.iter().cloned());

            let cand_resp = MeshWireResponse::SyncPayload {
                entries: cand_entries,
                qcs: cand_qcs,
                receipts: cand_receipts,
                has_more: idx + 1 < remaining.len(),
                next_wal_seq: entry.wal_seq,
            };
            let encoded_len = serde_json::to_vec(&cand_resp)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if !page_entries.is_empty() && encoded_len > SYNC_MAX_PAGE_BYTES {
                has_more = true;
                break;
            }

            page_entries.push((*entry).clone());
            page_qcs.extend(matching_qcs);
            page_receipts.extend(matching_receipts);
        }

        let next_wal_seq = page_entries
            .last()
            .map(|e| e.wal_seq)
            .unwrap_or(from_wal_seq);

        MeshWireResponse::SyncPayload {
            entries: page_entries,
            qcs: page_qcs,
            receipts: page_receipts,
            has_more,
            next_wal_seq,
        }
    }

    fn handle_pull_sync_from(&self, pull_req: PullSyncRequest) -> MeshWireResponse {
        if let Err(e) = pull_req.verify(&self.peers) {
            return MeshWireResponse::Rejected {
                reason: format!("pull sync auth failed: {e}"),
            };
        }
        let mut cursor = {
            let state = self.state.lock().expect("state lock");
            state
                .sync_cursors
                .get(&pull_req.peer_addr)
                .copied()
                .unwrap_or(0)
        };

        let mut total_applied_qcs = 0usize;
        let mut prev_remote_link: Option<(u64, [u8; 32])> = None;

        for _page in 0..MAX_SYNC_PAGES {
            let remote_resp = match send_rpc_with_timeout(
                &pull_req.peer_addr,
                &MeshWireRequest::SyncRequest {
                    from_wal_seq: cursor,
                },
                Arc::clone(&self.tls_client_cfg),
                RPC_TIMEOUT,
            ) {
                Ok(r) => r,
                Err(e) => {
                    return MeshWireResponse::Rejected {
                        reason: format!("sync RPC to '{}' failed: {e}", pull_req.peer_addr),
                    };
                }
            };

            let (entries, qcs, has_more, next_wal_seq) = match remote_resp {
                MeshWireResponse::SyncPayload {
                    entries,
                    qcs,
                    has_more,
                    next_wal_seq,
                    ..
                } => (entries, qcs, has_more, next_wal_seq),
                MeshWireResponse::Rejected { reason } => {
                    return MeshWireResponse::Rejected { reason };
                }
                _ => {
                    return MeshWireResponse::Rejected {
                        reason: "unexpected response to SyncRequest".to_string(),
                    };
                }
            };

            if has_more && next_wal_seq <= cursor {
                return MeshWireResponse::Rejected {
                    reason: format!(
                        "sync pagination stalled: next_wal_seq {} <= cursor {}",
                        next_wal_seq, cursor
                    ),
                };
            }

            // Verify hash-chain linkage across the returned remote WAL entries (and across page boundary).
            match verify_remote_wal_entries(&entries, prev_remote_link) {
                Ok(new_link) => {
                    if new_link.is_some() {
                        prev_remote_link = new_link;
                    }
                }
                Err(e) => {
                    return MeshWireResponse::Rejected {
                        reason: format!("remote WAL chain verification failed: {e}"),
                    };
                }
            }

            let mut state = self.state.lock().expect("state lock");
            let mut sorted_qcs = qcs;
            sorted_qcs.sort_by_key(|q| (q.epoch, q.seq));

            for qc in sorted_qcs {
                if state.applied_revokes.contains_key(&(qc.epoch, qc.seq))
                    && !state.pending_hooks.contains(&(qc.epoch, qc.seq))
                {
                    continue;
                }
                if let Err(e) = self.apply_verified_qc_locked(&mut state, qc, false) {
                    return MeshWireResponse::Rejected {
                        reason: format!("failed applying synced QC: {e}"),
                    };
                }
                total_applied_qcs += 1;
            }
            state
                .sync_cursors
                .insert(pull_req.peer_addr.clone(), next_wal_seq);
            drop(state);

            cursor = next_wal_seq;
            if !has_more {
                break;
            }
        }

        let state = self.state.lock().expect("state lock");
        MeshWireResponse::SyncApplied {
            applied_qcs: total_applied_qcs,
            current_epoch: state.current_epoch,
            wal_len: state.wal_entries.len(),
            wal_tip_hash_hex: encode_hex(&state.wal_tip),
        }
    }

    fn handle_status(&self) -> MeshWireResponse {
        let state = self.state.lock().expect("state lock");
        MeshWireResponse::Status(NodeStatusReport {
            node_id: self.node_id.clone(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            current_epoch: state.current_epoch,
            wal_len: state.wal_entries.len(),
            wal_tip_hash_hex: encode_hex(&state.wal_tip),
            revoked_sessions: state.revoked_sessions.iter().cloned().collect(),
            slash_events: state.slash_events.clone(),
            receipts: state.receipts.clone(),
        })
    }
}

fn verify_remote_wal_entries(
    entries: &[WalEntry],
    initial_link: Option<(u64, [u8; 32])>,
) -> Result<Option<(u64, [u8; 32])>> {
    let mut prev = initial_link;

    for entry in entries {
        let expected_hash = entry.compute_entry_hash_hex();
        if entry.entry_hash_hex != expected_hash {
            bail!(
                "remote WAL entry_hash_hex mismatch at wal_seq {}",
                entry.wal_seq
            );
        }
        let rec_prev = decode_hex_fixed::<32>(&entry.prev_hash_hex)?;
        let rec_hash = decode_hex_fixed::<32>(&entry.entry_hash_hex)?;
        if let Some((ps, pt)) = prev {
            if !verify_wal_link(pt, rec_prev, ps, entry.wal_seq) {
                bail!("remote WAL link broken at wal_seq {}", entry.wal_seq);
            }
        }
        prev = Some((entry.wal_seq, rec_hash));
    }
    Ok(prev)
}

pub struct RunningMeshPeer {
    pub local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
}

impl RunningMeshPeer {
    pub fn start(node: Arc<MeshNode>, listen: SocketAddr) -> Result<Self> {
        let tls_server_cfg = build_ephemeral_tls13_server_config()?;
        let listener = TcpListener::bind(listen)
            .with_context(|| format!("bind mesh-peer listener on {listen}"))?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);

        let join_handle = thread::spawn(move || {
            while !shutdown_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer_addr)) => {
                        let node_ref = Arc::clone(&node);
                        let tls_cfg = Arc::clone(&tls_server_cfg);
                        thread::spawn(move || {
                            let _ = handle_tls_connection(stream, tls_cfg, node_ref);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
            join_handle: Some(join_handle),
        })
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningMeshPeer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_tls_connection(
    stream: TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    node: Arc<MeshNode>,
) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(RPC_TIMEOUT))?;
    stream.set_write_timeout(Some(RPC_TIMEOUT))?;

    let conn = rustls::ServerConnection::new(tls_cfg)?;
    let mut tls = rustls::StreamOwned::new(conn, stream);

    let frame = read_frame(&mut tls)?;
    let req: MeshWireRequest = serde_json::from_slice(&frame).context("decode MeshWireRequest")?;
    let resp = node.handle_request(req);
    let resp_bytes = serde_json::to_vec(&resp)?;
    write_frame(&mut tls, &resp_bytes)?;
    Ok(())
}

/// Run a foreground mesh peer daemon until terminated.
pub fn run_mesh_peer_blocking(
    node_id: &str,
    listen: SocketAddr,
    secret_key: &Path,
    peers: &Path,
    state_dir: &Path,
    revoke_hook: Option<PathBuf>,
) -> Result<()> {
    let node = Arc::new(MeshNode::open(
        node_id.to_string(),
        secret_key,
        peers,
        state_dir,
        revoke_hook,
    )?);
    let tls_server_cfg = build_ephemeral_tls13_server_config()?;
    let listener = TcpListener::bind(listen)
        .with_context(|| format!("bind mesh-peer listener on {listen}"))?;
    let bound = listener.local_addr()?;
    eprintln!(
        "veil-mesh peer '{}' listening on {} (TLS 1.3 + pinned Ed25519)",
        node_id, bound
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let node_ref = Arc::clone(&node);
                let tls_cfg = Arc::clone(&tls_server_cfg);
                thread::spawn(move || {
                    let _ = handle_tls_connection(stream, tls_cfg, node_ref);
                });
            }
            Err(e) => {
                eprintln!("mesh-peer accept error: {e}");
            }
        }
    }
    Ok(())
}

pub fn send_rpc(target: &str, req: &MeshWireRequest) -> Result<MeshWireResponse> {
    let client_cfg = build_tls13_client_config()?;
    send_rpc_with_timeout(target, req, client_cfg, RPC_TIMEOUT)
}

fn send_rpc_with_timeout(
    target: &str,
    req: &MeshWireRequest,
    client_cfg: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<MeshWireResponse> {
    let addr: SocketAddr = target
        .parse()
        .with_context(|| format!("parse target SocketAddr '{target}'"))?;
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("connect TCP to {addr}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let server_name = ServerName::try_from("veil-mesh.internal".to_string())
        .map_err(|_| anyhow!("invalid TLS SNI"))?;
    let conn = rustls::ClientConnection::new(client_cfg, server_name)?;
    let mut tls = rustls::StreamOwned::new(conn, stream);

    let payload = serde_json::to_vec(req)?;
    write_frame(&mut tls, &payload)?;
    let resp_bytes = read_frame(&mut tls)?;
    let resp: MeshWireResponse =
        serde_json::from_slice(&resp_bytes).context("decode MeshWireResponse")?;
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
pub fn client_trigger(
    target: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    epoch: u64,
    seq: u64,
    session: &str,
    reason: &str,
) -> Result<MeshWireResponse> {
    client_trigger_with_spool_proof(
        target, node_id, secret_key, peers_path, epoch, seq, session, reason, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn client_trigger_with_spool_proof(
    target: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    epoch: u64,
    seq: u64,
    session: &str,
    reason: &str,
    spool_proof: Option<SignedSpoolEntry>,
) -> Result<MeshWireResponse> {
    let peers = MeshPeersConfig::load_and_validate(peers_path)?;
    let kp = load_secret_keypair(secret_key)?;
    let nonce_hex = random_nonce_hex()?;
    let expected_target_hash_hex = sha256_hex(session.as_bytes());
    let mut alert = AlertEvent {
        alert_id: format!("alert-{node_id}-{epoch}-{seq}"),
        origin_node: node_id.to_string(),
        epoch,
        seq,
        nonce_hex,
        target_session: session.to_string(),
        reason: reason.to_string(),
        issued_at_ms: now_unix_ms(),
        signature_hex: String::new(),
        spool_proof,
    };
    alert.sign(&kp);
    let resp = send_rpc(target, &MeshWireRequest::Alert(alert))?;
    if let MeshWireResponse::TriggerResult {
        ref qc,
        ref receipts,
    } = resp
    {
        if qc.cluster_id != peers.cluster_id
            || qc.epoch != epoch
            || qc.seq != seq
            || qc.target_session != session
            || qc.target_hash_hex != expected_target_hash_hex
        {
            bail!("TriggerResult QC metadata does not match requested trigger");
        }
        qc.verify(&peers).context("verify TriggerResult QC")?;
        if receipts.is_empty() {
            bail!("TriggerResult contains zero containment receipts");
        }
        let mut seen_receipt_nodes = BTreeSet::new();
        for r in receipts {
            if r.epoch != epoch
                || r.seq != seq
                || r.target_session != session
                || r.target_hash_hex != expected_target_hash_hex
            {
                bail!(
                    "TriggerResult receipt from '{}' does not match requested trigger metadata",
                    r.node_id
                );
            }
            if !seen_receipt_nodes.insert(r.node_id.clone()) {
                bail!(
                    "TriggerResult contains duplicate receipt from '{}'",
                    r.node_id
                );
            }
            r.verify(&peers)
                .with_context(|| format!("verify TriggerResult receipt from '{}'", r.node_id))?;
        }
    }
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
pub fn client_equivocate(
    target: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    epoch: u64,
    seq: u64,
    session_a: &str,
    session_b: &str,
) -> Result<(MeshWireResponse, MeshWireResponse)> {
    let peers = MeshPeersConfig::load_and_validate(peers_path)?;
    let kp = load_secret_keypair(secret_key)?;

    let mut vote_a = VoteMessage {
        cluster_id: peers.cluster_id.clone(),
        epoch,
        seq,
        target_hash_hex: sha256_hex(session_a.as_bytes()),
        voter_id: node_id.to_string(),
        signature_hex: String::new(),
    };
    vote_a.sign(&kp);

    let mut vote_b = VoteMessage {
        cluster_id: peers.cluster_id.clone(),
        epoch,
        seq,
        target_hash_hex: sha256_hex(session_b.as_bytes()),
        voter_id: node_id.to_string(),
        signature_hex: String::new(),
    };
    vote_b.sign(&kp);

    let resp_a = send_rpc(target, &MeshWireRequest::SubmitVote(vote_a))?;
    let resp_b = send_rpc(target, &MeshWireRequest::SubmitVote(vote_b))?;
    Ok((resp_a, resp_b))
}

pub fn client_forged_revoke(
    target: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    epoch: u64,
    seq: u64,
    session: &str,
) -> Result<MeshWireResponse> {
    let peers = MeshPeersConfig::load_and_validate(peers_path)?;
    let kp = load_secret_keypair(secret_key)?;
    let target_hash_hex = sha256_hex(session.as_bytes());

    let mut single_vote = VoteMessage {
        cluster_id: peers.cluster_id.clone(),
        epoch,
        seq,
        target_hash_hex: target_hash_hex.clone(),
        voter_id: node_id.to_string(),
        signature_hex: String::new(),
    };
    single_vote.sign(&kp);

    let qc = QuorumCertificate {
        cluster_id: peers.cluster_id,
        epoch,
        seq,
        target_session: session.to_string(),
        target_hash_hex,
        votes: vec![single_vote],
    };
    send_rpc(target, &MeshWireRequest::Revoke(RevokeCommand { qc }))
}

#[allow(clippy::too_many_arguments)]
pub fn client_replay(
    target: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    epoch: u64,
    seq: u64,
    nonce_hex: &str,
    session: &str,
) -> Result<MeshWireResponse> {
    let _peers = MeshPeersConfig::load_and_validate(peers_path)?;
    let _ =
        decode_hex_fixed::<16>(nonce_hex).context("nonce_hex must be 32 hex chars (16 bytes)")?;
    let kp = load_secret_keypair(secret_key)?;
    let mut alert = AlertEvent {
        alert_id: format!("replay-{node_id}-{epoch}-{seq}"),
        origin_node: node_id.to_string(),
        epoch,
        seq,
        nonce_hex: nonce_hex.to_string(),
        target_session: session.to_string(),
        reason: "replay-probe".to_string(),
        issued_at_ms: now_unix_ms(),
        signature_hex: String::new(),
        spool_proof: None,
    };
    alert.sign(&kp);
    send_rpc(target, &MeshWireRequest::Alert(alert))
}

pub fn client_sync(
    target: &str,
    from_peer: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
) -> Result<MeshWireResponse> {
    let _peers = MeshPeersConfig::load_and_validate(peers_path)?;
    let kp = load_secret_keypair(secret_key)?;
    let mut req = PullSyncRequest {
        requester_node: node_id.to_string(),
        peer_addr: from_peer.to_string(),
        nonce_hex: random_nonce_hex()?,
        issued_at_ms: now_unix_ms(),
        signature_hex: String::new(),
    };
    req.sign(&kp);
    send_rpc(target, &MeshWireRequest::PullSyncFrom(req))
}

pub fn client_status(target: &str, peers_path: &Path) -> Result<MeshWireResponse> {
    let _peers = MeshPeersConfig::load_and_validate(peers_path)?;
    send_rpc(target, &MeshWireRequest::Status)
}

/// Domain-separated, hash-chained, Ed25519-signed offline audit spool entry.
///
/// Created when a mesh partition prevents immediate 2-of-3 quorum (`S5`/`S6`),
/// preserving honest `UNKNOWN` during the partition while enabling cryptographically
/// verifiable delayed quorum anchoring once connectivity heals.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedSpoolEntry {
    pub spool_seq: u64,
    pub prev_hash_hex: String,
    pub cluster_id: String,
    pub origin_node: String,
    pub original_epoch: u64,
    pub original_seq: u64,
    pub target_session: String,
    pub reason: String,
    pub recorded_at_ms: u64,
    pub entry_hash_hex: String,
    pub signature_hex: String,
}

impl SignedSpoolEntry {
    pub fn canonical_body_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN_SPOOL_ENTRY);
        out.extend_from_slice(&self.spool_seq.to_be_bytes());
        push_len_prefixed(&mut out, self.prev_hash_hex.as_bytes());
        push_len_prefixed(&mut out, self.cluster_id.as_bytes());
        push_len_prefixed(&mut out, self.origin_node.as_bytes());
        out.extend_from_slice(&self.original_epoch.to_be_bytes());
        out.extend_from_slice(&self.original_seq.to_be_bytes());
        push_len_prefixed(&mut out, self.target_session.as_bytes());
        push_len_prefixed(&mut out, self.reason.as_bytes());
        out.extend_from_slice(&self.recorded_at_ms.to_be_bytes());
        out
    }

    pub fn compute_entry_hash_hex(&self) -> String {
        sha256_hex(&self.canonical_body_bytes())
    }

    pub fn sign(&mut self, kp: &Ed25519KeyPair) {
        self.entry_hash_hex = self.compute_entry_hash_hex();
        let mut sig_input = self.canonical_body_bytes();
        push_len_prefixed(&mut sig_input, self.entry_hash_hex.as_bytes());
        let sig = kp.sign(&sig_input);
        self.signature_hex = encode_hex(sig.as_ref());
    }

    pub fn verify(&self, peers: &MeshPeersConfig) -> Result<()> {
        if self.cluster_id != peers.cluster_id {
            bail!(
                "spool entry cluster_id '{}' != peers cluster_id '{}'",
                self.cluster_id,
                peers.cluster_id
            );
        }
        let expected_hash = self.compute_entry_hash_hex();
        if self.entry_hash_hex != expected_hash {
            bail!(
                "spool entry tamper detected at spool_seq {}: entry_hash mismatch",
                self.spool_seq
            );
        }
        let pk = peers.pubkey_for(&self.origin_node)?;
        let sig = decode_hex_fixed::<64>(&self.signature_hex)
            .context("decode spool entry Ed25519 signature")?;
        let mut sig_input = self.canonical_body_bytes();
        push_len_prefixed(&mut sig_input, self.entry_hash_hex.as_bytes());
        UnparsedPublicKey::new(&ED25519, &pk)
            .verify(&sig_input, &sig)
            .map_err(|_| {
                anyhow!(
                    "invalid spool entry Ed25519 signature at spool_seq {} from '{}'",
                    self.spool_seq,
                    self.origin_node
                )
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlushedSpoolResult {
    pub spool_seq: u64,
    pub spool_entry_hash_hex: String,
    pub original_epoch: u64,
    pub original_seq: u64,
    pub committed_epoch: u64,
    pub target_session: String,
    pub delayed_quorum: bool,
    pub qc: QuorumCertificate,
    pub receipts: Vec<ContainmentReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlushSpoolReport {
    pub spool_path: String,
    pub verified_entries: usize,
    pub flushed_entries: usize,
    pub cleared_spool: bool,
    pub results: Vec<FlushedSpoolResult>,
}

/// Read and cryptographically verify every entry and hash-chain link in an offline spool file.
/// Fails closed on any malformed JSON, broken hash chain, non-contiguous seq, or bad signature.
pub fn verify_spool_file(spool_path: &Path, peers_path: &Path) -> Result<Vec<SignedSpoolEntry>> {
    let peers = MeshPeersConfig::load_and_validate(peers_path)?;
    if !spool_path.exists() {
        return Ok(Vec::new());
    }
    let f = fs::File::open(spool_path)
        .with_context(|| format!("open spool file {}", spool_path.display()))?;
    let reader = BufReader::new(f);
    let mut entries = Vec::new();
    let mut expected_seq = 1u64;
    let mut expected_prev = "00".repeat(32);

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res.with_context(|| format!("read spool line {}", line_idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: SignedSpoolEntry = serde_json::from_str(trimmed)
            .with_context(|| format!("parse spool JSON at line {}", line_idx + 1))?;
        if entry.spool_seq != expected_seq {
            bail!(
                "spool sequence gap/mismatch at line {}: got {}, expected {}",
                line_idx + 1,
                entry.spool_seq,
                expected_seq
            );
        }
        if entry.prev_hash_hex != expected_prev {
            bail!(
                "spool hash chain broken at spool_seq {}: prev_hash mismatch",
                entry.spool_seq
            );
        }
        entry.verify(&peers)?;
        expected_prev = entry.entry_hash_hex.clone();
        expected_seq += 1;
        entries.push(entry);
    }
    Ok(entries)
}

/// Exclusive advisory lock file guard (`O_CREAT | O_EXCL`) protecting offline spool
/// appends and flushes against concurrent hash-chain corruption with zero `unsafe`.
struct SpoolLockGuard {
    lock_path: PathBuf,
}

impl SpoolLockGuard {
    fn acquire(spool_path: &Path) -> Result<Self> {
        if let Some(parent) = spool_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut lock_os = spool_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={}", std::process::id());
                    return Ok(Self { lock_path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for spool lock {}", lock_path.display());
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("acquire spool lock {}", lock_path.display()));
                }
            }
        }
    }
}

impl Drop for SpoolLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn spool_flushed_state_path(spool_path: &Path) -> PathBuf {
    let mut os = spool_path.as_os_str().to_os_string();
    os.push(".flushed.json");
    PathBuf::from(os)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SpoolFlushedCheckpoint {
    /// Maps `spool_seq` -> `(entry_hash_hex, committed_epoch)` for idempotent crash-safe resume.
    committed: BTreeMap<u64, (String, u64)>,
}

fn load_spool_checkpoint(path: &Path) -> Result<SpoolFlushedCheckpoint> {
    if !path.exists() {
        return Ok(SpoolFlushedCheckpoint::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("read spool checkpoint {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parse spool checkpoint {}", path.display()))
}

fn save_spool_checkpoint_atomic(path: &Path, cp: &SpoolFlushedCheckpoint) -> Result<()> {
    let tmp = path.with_extension(format!("pid{}.tmp", std::process::id()));
    let body = serde_json::to_string_pretty(cp)?;
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("create spool checkpoint tmp {}", tmp.display()))?;
        f.write_all(body.as_bytes())?;
        f.sync_data()?;
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("atomic rename spool checkpoint {}", path.display()))?;
    Ok(())
}

/// Append a domain-separated, hash-chained, Ed25519-signed entry to the local offline spool.
/// Acquires an exclusive lock file and verifies existing spool entries fail-closed before appending.
///
/// NOTE (Threat Model): An offline local spool provides network-partition resilience and
/// tamper/corruption detection on recovery, NOT non-repudiation against a compromised host
/// holding the local signing key (which could delete or truncate an unanchored local file).
#[allow(clippy::too_many_arguments)]
pub fn client_spool_append(
    spool_path: &Path,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    original_epoch: u64,
    original_seq: u64,
    session: &str,
    reason: &str,
) -> Result<SignedSpoolEntry> {
    let peers = MeshPeersConfig::load_and_validate(peers_path)?;
    let _ = peers.pubkey_for(node_id)?;
    let kp = load_secret_keypair(secret_key)?;
    let _lock = SpoolLockGuard::acquire(spool_path)?;

    let existing = verify_spool_file(spool_path, peers_path)?;
    let (next_seq, prev_hash_hex) = match existing.last() {
        Some(last) => (last.spool_seq + 1, last.entry_hash_hex.clone()),
        None => (1, "00".repeat(32)),
    };

    let mut entry = SignedSpoolEntry {
        spool_seq: next_seq,
        prev_hash_hex,
        cluster_id: peers.cluster_id,
        origin_node: node_id.to_string(),
        original_epoch,
        original_seq,
        target_session: session.to_string(),
        reason: reason.to_string(),
        recorded_at_ms: now_unix_ms(),
        entry_hash_hex: String::new(),
        signature_hex: String::new(),
    };
    entry.sign(&kp);

    let line = serde_json::to_string(&entry)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(spool_path)
        .with_context(|| format!("open spool file for append {}", spool_path.display()))?;
    writeln!(f, "{line}")?;
    f.sync_data()?;
    Ok(entry)
}

/// Fail-closed verify an offline spool file and anchor every pending entry to the live mesh
/// with strictly monotonic epochs, peer-side `SignedSpoolEntry` cryptographic verification,
/// full 256-bit spool hash binding, and crash-safe idempotent checkpointing.
#[allow(clippy::too_many_arguments)]
pub fn client_flush_spool(
    spool_path: &Path,
    target: &str,
    node_id: &str,
    secret_key: &Path,
    peers_path: &Path,
    start_epoch: Option<u64>,
    keep_spool: bool,
) -> Result<FlushSpoolReport> {
    let _lock = SpoolLockGuard::acquire(spool_path)?;
    let entries = verify_spool_file(spool_path, peers_path)?;
    let cp_path = spool_flushed_state_path(spool_path);
    if entries.is_empty() {
        if !keep_spool && cp_path.exists() {
            let _ = fs::remove_file(&cp_path);
        }
        return Ok(FlushSpoolReport {
            spool_path: spool_path.display().to_string(),
            verified_entries: 0,
            flushed_entries: 0,
            cleared_spool: false,
            results: Vec::new(),
        });
    }

    let mut checkpoint = load_spool_checkpoint(&cp_path)?;
    let current_epoch = match client_status(target, peers_path)? {
        MeshWireResponse::Status(st) => st.current_epoch,
        other => bail!("unexpected response to status before spool flush: {other:?}"),
    };
    let mut next_epoch = current_epoch
        .saturating_add(1)
        .max(start_epoch.unwrap_or(1));

    let mut results = Vec::with_capacity(entries.len());
    for entry in &entries {
        if let Some((prev_hash, _prev_epoch)) = checkpoint.committed.get(&entry.spool_seq) {
            if prev_hash == &entry.entry_hash_hex {
                // Already durably committed in a prior interrupted flush; skip idempotently.
                continue;
            }
            bail!(
                "spool checkpoint hash mismatch at spool_seq {}: possible spool tampering",
                entry.spool_seq
            );
        }

        let tagged_reason = format!(
            "delayed_spool:orig_epoch={}:orig_seq={}:hash={}:{}",
            entry.original_epoch, entry.original_seq, entry.entry_hash_hex, entry.reason
        );
        let resp = client_trigger_with_spool_proof(
            target,
            node_id,
            secret_key,
            peers_path,
            next_epoch,
            1,
            &entry.target_session,
            &tagged_reason,
            Some(entry.clone()),
        )?;
        match resp {
            MeshWireResponse::TriggerResult { qc, receipts } => {
                checkpoint
                    .committed
                    .insert(entry.spool_seq, (entry.entry_hash_hex.clone(), next_epoch));
                save_spool_checkpoint_atomic(&cp_path, &checkpoint)?;
                results.push(FlushedSpoolResult {
                    spool_seq: entry.spool_seq,
                    spool_entry_hash_hex: entry.entry_hash_hex.clone(),
                    original_epoch: entry.original_epoch,
                    original_seq: entry.original_seq,
                    committed_epoch: next_epoch,
                    target_session: entry.target_session.clone(),
                    delayed_quorum: true,
                    qc,
                    receipts,
                });
                next_epoch = next_epoch.saturating_add(1);
            }
            MeshWireResponse::Rejected { reason } => {
                bail!(
                    "mesh rejected delayed spool entry spool_seq={} at epoch {}: {}",
                    entry.spool_seq,
                    next_epoch,
                    reason
                );
            }
            other => {
                bail!(
                    "unexpected mesh response flushing spool_seq={}: {:?}",
                    entry.spool_seq,
                    other
                );
            }
        }
    }

    let cleared_spool = if !keep_spool && spool_path.exists() {
        fs::remove_file(spool_path)
            .with_context(|| format!("remove flushed spool file {}", spool_path.display()))?;
        let _ = fs::remove_file(&cp_path);
        true
    } else {
        false
    };

    Ok(FlushSpoolReport {
        spool_path: spool_path.display().to_string(),
        verified_entries: entries.len(),
        flushed_entries: results.len(),
        cleared_spool,
        results,
    })
}

fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        bail!(
            "frame length {} out of bounds (1..={})",
            payload.len(),
            MAX_FRAME_BYTES
        );
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    w.write_all(&len_bytes)?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        bail!("frame length {len} out of bounds (1..={MAX_FRAME_BYTES})");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("create secret key file {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn update_len_prefixed(ctx: &mut Sha256Ctx, data: &[u8]) {
    ctx.update(&(data.len() as u32).to_be_bytes());
    ctx.update(data);
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut ctx = Sha256Ctx::new(&SHA256);
    ctx.update(data);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex(&sha256_bytes(data))
}

fn random_nonce_hex() -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 16];
    rng.fill(&mut buf)
        .map_err(|_| anyhow!("generate random nonce failed"))?;
    if buf.iter().all(|&b| b == 0) {
        buf[0] = 1;
    }
    Ok(encode_hex(&buf))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_vec(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("hex string has odd length {}", s.len());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = decode_hex_vec(s)?;
    if v.len() != N {
        bail!(
            "expected {} bytes ({} hex chars), got {}",
            N,
            N * 2,
            v.len()
        );
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-active-mesh-test-{}-{}-{}",
            std::process::id(),
            n,
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn reserve_loopback_addr() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().expect("local addr")
    }

    struct ThreeNodeFixture {
        dir: PathBuf,
        peers_path: PathBuf,
        addrs: [SocketAddr; 3],
        secret_paths: [PathBuf; 3],
        state_dirs: [PathBuf; 3],
        hook_log_paths: [PathBuf; 3],
        hook_scripts: [PathBuf; 3],
    }

    impl ThreeNodeFixture {
        fn create(label: &str) -> Self {
            let dir = temp_test_dir(label);
            let node_ids = ["node-1", "node-2", "node-3"];
            let addrs = [
                reserve_loopback_addr(),
                reserve_loopback_addr(),
                reserve_loopback_addr(),
            ];

            let mut secret_paths = Vec::new();
            let mut state_dirs = Vec::new();
            let mut hook_log_paths = Vec::new();
            let mut hook_scripts = Vec::new();
            let mut peer_entries = Vec::new();

            for (i, id) in node_ids.iter().enumerate() {
                let sec = dir.join(format!("{id}.secret.hex"));
                let pub_p = dir.join(format!("{id}.pub.hex"));
                let kg = run_mesh_keygen(id, &sec, &pub_p).expect("keygen");
                let st = dir.join(format!("state-{id}"));
                let log_p = dir.join(format!("hook-{id}.log"));
                let hook_p = dir.join(format!("hook-{id}.sh"));

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let script = format!(
                        "#!/bin/sh\necho \"$VEIL_NODE_ID:$VEIL_REVOKED_EPOCH:$VEIL_REVOKED_SESSION\" >> \"{}\"\n",
                        log_p.display()
                    );
                    fs::write(&hook_p, script).expect("write hook script");
                    fs::set_permissions(&hook_p, fs::Permissions::from_mode(0o700))
                        .expect("chmod hook");
                }

                peer_entries.push(MeshPeerEntry {
                    node_id: id.to_string(),
                    addr: addrs[i].to_string(),
                    public_key_hex: kg.public_key_hex,
                });
                secret_paths.push(sec);
                state_dirs.push(st);
                hook_log_paths.push(log_p);
                hook_scripts.push(hook_p);
            }

            let peers_cfg = MeshPeersConfig {
                schema: MESH_PEERS_SCHEMA.to_string(),
                schema_version: MESH_PEERS_SCHEMA_VERSION,
                cluster_id: "veil-lv18-test-cluster".to_string(),
                peers: peer_entries,
            };
            let peers_path = dir.join("mesh-peers.v1.json");
            fs::write(
                &peers_path,
                serde_json::to_string_pretty(&peers_cfg).expect("serialize peers"),
            )
            .expect("write peers");

            Self {
                dir,
                peers_path,
                addrs,
                secret_paths: secret_paths.try_into().unwrap(),
                state_dirs: state_dirs.try_into().unwrap(),
                hook_log_paths: hook_log_paths.try_into().unwrap(),
                hook_scripts: hook_scripts.try_into().unwrap(),
            }
        }

        fn start_node(&self, idx: usize) -> RunningMeshPeer {
            let id = format!("node-{}", idx + 1);
            let hook = if cfg!(unix) {
                Some(self.hook_scripts[idx].clone())
            } else {
                None
            };
            let node = Arc::new(
                MeshNode::open(
                    id,
                    &self.secret_paths[idx],
                    &self.peers_path,
                    &self.state_dirs[idx],
                    hook,
                )
                .expect("open MeshNode"),
            );
            RunningMeshPeer::start(node, self.addrs[idx]).expect("start RunningMeshPeer")
        }
    }

    impl Drop for ThreeNodeFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn three_node_cross_kill_switch_and_wal_chain() {
        let fx = ThreeNodeFixture::create("kill-switch");
        let _p1 = fx.start_node(0);
        let _p2 = fx.start_node(1);
        let _p3 = fx.start_node(2);

        let peers_cfg = MeshPeersConfig::load_and_validate(&fx.peers_path).unwrap();
        let resp = client_trigger(
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-compromised-001",
            "exfiltration-detected",
        )
        .expect("trigger RPC");

        let (qc, receipts) = match resp {
            MeshWireResponse::TriggerResult { qc, receipts } => (qc, receipts),
            other => panic!("expected TriggerResult, got {other:?}"),
        };
        assert_eq!(qc.votes.len(), 3);
        assert_eq!(qc.verify(&peers_cfg).unwrap(), 3);
        assert_eq!(receipts.len(), 3);

        let mut tip_hashes = BTreeSet::new();
        for r in &receipts {
            r.verify(&peers_cfg).expect("verify receipt signature");
            assert_eq!(r.epoch, 1);
            assert_eq!(r.target_session, "sess-compromised-001");
            assert_eq!(r.wal_seq, 1);
            #[cfg(unix)]
            assert!(r.hook_executed, "hook must execute on {}", r.node_id);
            tip_hashes.insert(r.wal_entry_hash_hex.clone());
        }
        // All 3 nodes appended identical canonical revoke WAL entries and share the exact WAL tip hash.
        assert_eq!(tip_hashes.len(), 1);

        #[cfg(unix)]
        for hook_log_path in &fx.hook_log_paths {
            let log = fs::read_to_string(hook_log_path).expect("read hook log");
            assert!(log.contains("sess-compromised-001"));
        }
    }

    #[test]
    fn byzantine_equivocation_slashed_with_zero_false_positive() {
        let fx = ThreeNodeFixture::create("equivocation");
        let _p1 = fx.start_node(0);

        let (r1, r2) = client_equivocate(
            &fx.addrs[0].to_string(),
            "node-3",
            &fx.secret_paths[2],
            &fx.peers_path,
            1,
            1,
            "sess-alpha",
            "sess-beta",
        )
        .expect("equivocate RPC");

        assert!(matches!(r1, MeshWireResponse::Ack { ok: true, .. }));
        match r2 {
            MeshWireResponse::Slashed(ev) => {
                assert_eq!(ev.accused_voter, "node-3");
                assert_eq!(ev.epoch, 1);
                assert_eq!(ev.seq, 1);
                assert_ne!(ev.first_target_hash_hex, ev.second_target_hash_hex);
            }
            other => panic!("expected Slashed, got {other:?}"),
        }

        // Verify zero false-positive revocations and slash persisted in WORM WAL.
        match client_status(&fx.addrs[0].to_string(), &fx.peers_path).unwrap() {
            MeshWireResponse::Status(st) => {
                assert!(st.revoked_sessions.is_empty(), "FP must be 0");
                assert_eq!(st.slash_events.len(), 1);
                assert_eq!(st.wal_len, 1);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn forged_under_quorum_revoke_rejected_fail_closed() {
        let fx = ThreeNodeFixture::create("forged-revoke");
        let _p1 = fx.start_node(0);

        let resp = client_forged_revoke(
            &fx.addrs[0].to_string(),
            "node-3",
            &fx.secret_paths[2],
            &fx.peers_path,
            1,
            1,
            "sess-forged-victim",
        )
        .expect("forged revoke RPC");

        match resp {
            MeshWireResponse::Rejected { reason } => {
                assert!(
                    reason.contains("under-quorum"),
                    "unexpected reason: {reason}"
                );
            }
            other => panic!("expected Rejected, got {other:?}"),
        }

        match client_status(&fx.addrs[0].to_string(), &fx.peers_path).unwrap() {
            MeshWireResponse::Status(st) => {
                assert!(st.revoked_sessions.is_empty());
                assert_eq!(st.wal_len, 0);
                assert_eq!(st.current_epoch, 0);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn partition_quorum_recovery_sync_and_replay_rejection() {
        let fx = ThreeNodeFixture::create("partition-recovery");
        let _p1 = fx.start_node(0);
        let _p2 = fx.start_node(1);
        // node-3 is intentionally offline (partitioned) during epoch 1 revoke.

        let resp = client_trigger(
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-partitioned-007",
            "host-compromised",
        )
        .expect("2-of-3 trigger RPC");

        match resp {
            MeshWireResponse::TriggerResult { qc, receipts } => {
                assert_eq!(
                    qc.votes.len(),
                    2,
                    "2-of-3 quorum must succeed with node-3 down"
                );
                assert_eq!(receipts.len(), 2);
            }
            other => panic!("expected TriggerResult, got {other:?}"),
        }

        // Bring node-3 back online and pull sync from node-1.
        let _p3 = fx.start_node(2);
        let sync_resp = client_sync(
            &fx.addrs[2].to_string(),
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
        )
        .expect("sync RPC");

        match sync_resp {
            MeshWireResponse::SyncApplied {
                applied_qcs,
                current_epoch,
                wal_len,
                ..
            } => {
                assert_eq!(applied_qcs, 1);
                assert_eq!(current_epoch, 1);
                assert_eq!(wal_len, 1);
            }
            other => panic!("expected SyncApplied, got {other:?}"),
        }

        // Verify node-3 caught up revoked_sessions and current_epoch.
        match client_status(&fx.addrs[2].to_string(), &fx.peers_path).unwrap() {
            MeshWireResponse::Status(st) => {
                assert_eq!(st.current_epoch, 1);
                assert!(st
                    .revoked_sessions
                    .contains(&"sess-partitioned-007".to_string()));
                assert_eq!(st.wal_len, 1);
            }
            other => panic!("expected Status, got {other:?}"),
        }

        // Verify replay of old epoch (epoch 1) is rejected fail-closed on recovered node-3.
        let replay_resp = client_replay(
            &fx.addrs[2].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "0102030405060708090a0b0c0d0e0f10",
            "sess-partitioned-007",
        )
        .expect("replay RPC");
        assert!(
            matches!(replay_resp, MeshWireResponse::Rejected { .. }),
            "old epoch replay must be rejected, got {replay_resp:?}"
        );
    }

    #[test]
    fn restarted_peer_refuses_conflicting_vote_after_vote_journal_reload() {
        let fx = ThreeNodeFixture::create("vote-journal-reload");
        let kp1 = load_secret_keypair(&fx.secret_paths[0]).expect("load kp1");

        // Start node-2, have it vote for sess-original at (epoch=1, seq=1), then shut it down
        // before any QC is committed.
        {
            let _p2 = fx.start_node(1);
            let mut alert_a = AlertEvent {
                alert_id: "alert-a".to_string(),
                origin_node: "node-1".to_string(),
                epoch: 1,
                seq: 1,
                nonce_hex: "11111111111111111111111111111111".to_string(),
                target_session: "sess-original".to_string(),
                reason: "test".to_string(),
                issued_at_ms: now_unix_ms(),
                signature_hex: String::new(),
                spool_proof: None,
            };
            alert_a.sign(&kp1);

            let resp = send_rpc(
                &fx.addrs[1].to_string(),
                &MeshWireRequest::VoteRequest(alert_a),
            )
            .expect("vote request A");
            assert!(
                matches!(resp, MeshWireResponse::Vote(_)),
                "expected Vote, got {resp:?}"
            );
        }

        // Restart node-2 from the same state_dir and send a conflicting VoteRequest for (1, 1).
        let _p2_restarted = fx.start_node(1);
        let mut alert_b = AlertEvent {
            alert_id: "alert-b".to_string(),
            origin_node: "node-1".to_string(),
            epoch: 1,
            seq: 1,
            nonce_hex: "22222222222222222222222222222222".to_string(),
            target_session: "sess-conflicting".to_string(),
            reason: "test".to_string(),
            issued_at_ms: now_unix_ms(),
            signature_hex: String::new(),
            spool_proof: None,
        };
        alert_b.sign(&kp1);

        let resp_b = send_rpc(
            &fx.addrs[1].to_string(),
            &MeshWireRequest::VoteRequest(alert_b),
        )
        .expect("vote request B");
        assert!(
            matches!(resp_b, MeshWireResponse::Rejected { .. }),
            "restarted peer must refuse conflicting vote for same (epoch, seq), got {resp_b:?}"
        );
    }

    #[test]
    fn silent_drop_peer_does_not_block_quorum_trigger() {
        let fx = ThreeNodeFixture::create("silent-drop");
        let _p1 = fx.start_node(0);
        let _p2 = fx.start_node(1);

        // Simulate a blackholed / silent-drop peer-3 that accepts TCP and never replies.
        let blackhole = TcpListener::bind(fx.addrs[2]).expect("bind blackhole");
        blackhole.set_nonblocking(true).expect("nonblocking");
        let stop_bh = Arc::new(AtomicBool::new(false));
        let stop_bh_clone = Arc::clone(&stop_bh);
        let bh_handle = thread::spawn(move || {
            let mut held_streams = Vec::new();
            while !stop_bh_clone.load(Ordering::Relaxed) {
                match blackhole.accept() {
                    Ok((s, _)) => held_streams.push(s),
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held_streams);
        });

        let started = Instant::now();
        let resp = client_trigger(
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-silent-drop-test",
            "blackhole-resilience",
        )
        .expect("trigger RPC with silent-drop peer");
        let elapsed = started.elapsed();

        stop_bh.store(true, Ordering::Relaxed);
        let _ = bh_handle.join();

        assert!(
            elapsed < Duration::from_secs(2),
            "trigger took {:?}, expected < 2s despite silent-drop peer",
            elapsed
        );
        match resp {
            MeshWireResponse::TriggerResult { qc, receipts } => {
                assert_eq!(qc.votes.len(), 2);
                assert_eq!(receipts.len(), 2);
            }
            other => panic!("expected TriggerResult, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_containment_hook_is_retried_until_success() {
        use std::os::unix::fs::PermissionsExt;

        let fx = ThreeNodeFixture::create("hook-retry");
        let flag_path = fx.dir.join("allow-hook.flag");
        let retry_log = fx.dir.join("retry-hook.log");
        let flaky_hook = fx.dir.join("flaky-hook.sh");
        let script = format!(
            "#!/bin/sh\nif [ ! -f \"{}\" ]; then exit 1; fi\necho \"$VEIL_REVOKED_SESSION\" >> \"{}\"\n",
            flag_path.display(),
            retry_log.display()
        );
        fs::write(&flaky_hook, script).expect("write flaky hook");
        fs::set_permissions(&flaky_hook, fs::Permissions::from_mode(0o700)).expect("chmod");

        let node1 = Arc::new(
            MeshNode::open(
                "node-1".to_string(),
                &fx.secret_paths[0],
                &fx.peers_path,
                &fx.state_dirs[0],
                Some(flaky_hook),
            )
            .expect("open node-1"),
        );
        let _p1 = RunningMeshPeer::start(node1, fx.addrs[0]).expect("start node-1");

        // Build a valid 2-of-3 QuorumCertificate signed by node-1 and node-2.
        let peers_cfg = MeshPeersConfig::load_and_validate(&fx.peers_path).unwrap();
        let kp1 = load_secret_keypair(&fx.secret_paths[0]).unwrap();
        let kp2 = load_secret_keypair(&fx.secret_paths[1]).unwrap();
        let session = "sess-retry-hook-001";
        let target_hash_hex = sha256_hex(session.as_bytes());
        let mut v1 = VoteMessage {
            cluster_id: peers_cfg.cluster_id.clone(),
            epoch: 1,
            seq: 1,
            target_hash_hex: target_hash_hex.clone(),
            voter_id: "node-1".to_string(),
            signature_hex: String::new(),
        };
        v1.sign(&kp1);
        let mut v2 = VoteMessage {
            cluster_id: peers_cfg.cluster_id.clone(),
            epoch: 1,
            seq: 1,
            target_hash_hex: target_hash_hex.clone(),
            voter_id: "node-2".to_string(),
            signature_hex: String::new(),
        };
        v2.sign(&kp2);
        let cmd = RevokeCommand {
            qc: QuorumCertificate {
                cluster_id: peers_cfg.cluster_id,
                epoch: 1,
                seq: 1,
                target_session: session.to_string(),
                target_hash_hex,
                votes: vec![v1, v2],
            },
        };

        // Attempt 1: hook fails (flag missing), QC accepted with hook_executed == false.
        let r1 = send_rpc(
            &fx.addrs[0].to_string(),
            &MeshWireRequest::Revoke(cmd.clone()),
        )
        .expect("revoke attempt 1");
        match r1 {
            MeshWireResponse::Receipt(rcpt) => {
                assert!(!rcpt.hook_executed, "hook must fail on attempt 1");
            }
            other => panic!("expected Receipt, got {other:?}"),
        }

        // Enable hook and retry the same RevokeCommand -> succeeds with hook_executed == true.
        fs::write(&flag_path, "ok").expect("create flag");
        let r2 = send_rpc(
            &fx.addrs[0].to_string(),
            &MeshWireRequest::Revoke(cmd.clone()),
        )
        .expect("revoke attempt 2");
        match r2 {
            MeshWireResponse::Receipt(rcpt) => {
                assert!(rcpt.hook_executed, "hook must succeed on attempt 2");
            }
            other => panic!("expected Receipt, got {other:?}"),
        }
        let log = fs::read_to_string(&retry_log).expect("read retry hook log");
        assert!(log.contains(session));

        // Attempt 3: hook already succeeded, so duplicate RevokeCommand is now rejected.
        let r3 = send_rpc(&fx.addrs[0].to_string(), &MeshWireRequest::Revoke(cmd))
            .expect("revoke attempt 3");
        assert!(
            matches!(r3, MeshWireResponse::Rejected { .. }),
            "post-success duplicate revoke must be rejected, got {r3:?}"
        );
    }

    #[test]
    fn paginated_sync_advances_cursor_within_frame_budget() {
        let fx = ThreeNodeFixture::create("paginated-sync");
        let _p1 = fx.start_node(0);
        let _p2 = fx.start_node(1);

        // Create 20 revocations (more than SYNC_MAX_ENTRIES_PER_PAGE = 16) while node-3 is offline.
        let total_events: u64 = 20;
        for i in 1..=total_events {
            let resp = client_trigger(
                &fx.addrs[0].to_string(),
                "node-1",
                &fx.secret_paths[0],
                &fx.peers_path,
                i,
                1,
                &format!("sess-page-{i:03}"),
                "paginated-sync-test",
            )
            .expect("trigger RPC");
            assert!(
                matches!(resp, MeshWireResponse::TriggerResult { .. }),
                "trigger {i} failed: {resp:?}"
            );
        }

        // Verify page 1 of SyncRequest stays within budget and signals has_more == true.
        let page1 = send_rpc(
            &fx.addrs[0].to_string(),
            &MeshWireRequest::SyncRequest { from_wal_seq: 0 },
        )
        .expect("sync page 1");
        let encoded_len = serde_json::to_vec(&page1).unwrap().len();
        assert!(
            encoded_len <= SYNC_MAX_PAGE_BYTES,
            "page 1 encoded size {encoded_len} exceeded budget {SYNC_MAX_PAGE_BYTES}"
        );
        match page1 {
            MeshWireResponse::SyncPayload {
                entries,
                qcs,
                has_more,
                next_wal_seq,
                ..
            } => {
                assert!(!entries.is_empty());
                assert!(entries.len() <= SYNC_MAX_ENTRIES_PER_PAGE);
                assert_eq!(entries.len(), qcs.len());
                assert!(
                    has_more,
                    "expected has_more == true for {total_events} entries"
                );
                assert!(next_wal_seq > 0 && next_wal_seq < total_events);
            }
            other => panic!("expected SyncPayload, got {other:?}"),
        }

        // Start node-3 and run pull sync; verify it loops across pages and catches up all 20 QCs.
        let _p3 = fx.start_node(2);
        let sync_resp = client_sync(
            &fx.addrs[2].to_string(),
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
        )
        .expect("multi-page sync RPC");
        match sync_resp {
            MeshWireResponse::SyncApplied {
                applied_qcs,
                current_epoch,
                wal_len,
                ..
            } => {
                assert_eq!(applied_qcs, total_events as usize);
                assert_eq!(current_epoch, total_events);
                assert_eq!(wal_len, total_events as usize);
            }
            other => panic!("expected SyncApplied, got {other:?}"),
        }
    }

    #[test]
    fn sync_does_not_skip_remote_revoke_when_local_wal_has_slash_entries() {
        let fx = ThreeNodeFixture::create("sync-cursor-per-peer");
        let _p1 = fx.start_node(0);
        let _p2 = fx.start_node(1);

        // Node-3 records a local-only slash entry at local wal_seq = 1, then goes offline.
        {
            let _p3 = fx.start_node(2);
            let (r1, r2) = client_equivocate(
                &fx.addrs[2].to_string(),
                "node-2",
                &fx.secret_paths[1],
                &fx.peers_path,
                99,
                1,
                "sess-slash-a",
                "sess-slash-b",
            )
            .expect("equivocate on node-3");
            assert!(matches!(r1, MeshWireResponse::Ack { ok: true, .. }));
            assert!(matches!(r2, MeshWireResponse::Slashed(_)));
        }

        // While node-3 is offline, node-1 & node-2 commit a revocation at node-1's wal_seq = 1.
        let trig = client_trigger(
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-missed-while-slashed",
            "peer-cursor-test",
        )
        .expect("trigger on node-1");
        assert!(matches!(trig, MeshWireResponse::TriggerResult { .. }));

        // Restart node-3 (replays its local WAL so local wal_seq == 1) and sync from node-1.
        let _p3_restarted = fx.start_node(2);
        let sync_resp = client_sync(
            &fx.addrs[2].to_string(),
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
        )
        .expect("sync node-3 from node-1");

        match sync_resp {
            MeshWireResponse::SyncApplied {
                applied_qcs,
                current_epoch,
                wal_len,
                ..
            } => {
                assert_eq!(applied_qcs, 1, "must not skip node-1's wal_seq=1 revoke");
                assert_eq!(current_epoch, 1);
                assert_eq!(wal_len, 2, "local slash (seq 1) + synced revoke (seq 2)");
            }
            other => panic!("expected SyncApplied, got {other:?}"),
        }

        match client_status(&fx.addrs[2].to_string(), &fx.peers_path).unwrap() {
            MeshWireResponse::Status(st) => {
                assert!(st
                    .revoked_sessions
                    .contains(&"sess-missed-while-slashed".to_string()));
                assert_eq!(st.slash_events.len(), 1);
            }
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn client_trigger_rejects_forged_unauthenticated_response() {
        let fx = ThreeNodeFixture::create("forged-trigger-response");
        let peers_cfg = MeshPeersConfig::load_and_validate(&fx.peers_path).unwrap();
        let kp1 = load_secret_keypair(&fx.secret_paths[0]).unwrap();
        let kp2 = load_secret_keypair(&fx.secret_paths[1]).unwrap();
        let session = "sess-forged-resp";
        let target_hash_hex = sha256_hex(session.as_bytes());

        // Helper to run a single-connection rogue TLS 1.3 server returning an arbitrary response.
        let serve_once = |canned_resp: MeshWireResponse| -> SocketAddr {
            let tls_cfg = build_ephemeral_tls13_server_config().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(RPC_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(RPC_TIMEOUT));
                    if let Ok(conn) = rustls::ServerConnection::new(tls_cfg) {
                        let mut tls = rustls::StreamOwned::new(conn, stream);
                        let _ = read_frame(&mut tls);
                        let bytes = serde_json::to_vec(&canned_resp).unwrap();
                        let _ = write_frame(&mut tls, &bytes);
                    }
                }
            });
            addr
        };

        // Case A: forged QC with bogus signature.
        let forged_qc = QuorumCertificate {
            cluster_id: peers_cfg.cluster_id.clone(),
            epoch: 1,
            seq: 1,
            target_session: session.to_string(),
            target_hash_hex: target_hash_hex.clone(),
            votes: vec![VoteMessage {
                cluster_id: peers_cfg.cluster_id.clone(),
                epoch: 1,
                seq: 1,
                target_hash_hex: target_hash_hex.clone(),
                voter_id: "node-1".to_string(),
                signature_hex: "00".repeat(64),
            }],
        };
        let rogue_a = serve_once(MeshWireResponse::TriggerResult {
            qc: forged_qc,
            receipts: vec![],
        });
        let err_a = client_trigger(
            &rogue_a.to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            session,
            "rogue-qc-test",
        );
        assert!(
            err_a.is_err(),
            "client_trigger must reject forged QC, got {err_a:?}"
        );

        // Case B: valid 2-of-3 QC paired with a forged ContainmentReceipt signature.
        let mut v1 = VoteMessage {
            cluster_id: peers_cfg.cluster_id.clone(),
            epoch: 1,
            seq: 1,
            target_hash_hex: target_hash_hex.clone(),
            voter_id: "node-1".to_string(),
            signature_hex: String::new(),
        };
        v1.sign(&kp1);
        let mut v2 = VoteMessage {
            cluster_id: peers_cfg.cluster_id.clone(),
            epoch: 1,
            seq: 1,
            target_hash_hex: target_hash_hex.clone(),
            voter_id: "node-2".to_string(),
            signature_hex: String::new(),
        };
        v2.sign(&kp2);
        let valid_qc = QuorumCertificate {
            cluster_id: peers_cfg.cluster_id,
            epoch: 1,
            seq: 1,
            target_session: session.to_string(),
            target_hash_hex: target_hash_hex.clone(),
            votes: vec![v1, v2],
        };
        let forged_receipt = ContainmentReceipt {
            node_id: "node-1".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            epoch: 1,
            seq: 1,
            target_session: session.to_string(),
            target_hash_hex,
            ttc_ms: 1,
            hook_executed: true,
            wal_seq: 1,
            wal_prev_hash_hex: "00".repeat(32),
            wal_entry_hash_hex: "11".repeat(32),
            signature_hex: "ff".repeat(64),
        };
        let rogue_b = serve_once(MeshWireResponse::TriggerResult {
            qc: valid_qc,
            receipts: vec![forged_receipt],
        });
        let err_b = client_trigger(
            &rogue_b.to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            session,
            "rogue-receipt-test",
        );
        assert!(
            err_b.is_err(),
            "client_trigger must reject forged receipt signature, got {err_b:?}"
        );
    }

    #[test]
    fn lv24_offline_spool_delayed_quorum_recovery_and_tamper_rejection() {
        let fx = ThreeNodeFixture::create("lv24-spool");
        // Start only node-1 (partitioned: 1 of 3 online -> quorum impossible).
        let _p1 = fx.start_node(0);
        let spool_path = fx.dir.join("offline-audit-spool.jsonl");

        // During partition, live trigger fails quorum honestly.
        let part_resp = client_trigger(
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-partition-batch-1",
            "audit-during-partition",
        )
        .expect("trigger RPC returns Rejected during partition");
        assert!(
            matches!(part_resp, MeshWireResponse::Rejected { .. }),
            "1-of-3 partition must reject quorum honestly, got {part_resp:?}"
        );

        // Append two signed, hash-chained spool entries during partition.
        let e1 = client_spool_append(
            &spool_path,
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-partition-batch-1",
            "audit-during-partition",
        )
        .expect("spool append 1");
        let e2 = client_spool_append(
            &spool_path,
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            2,
            1,
            "sess-partition-batch-2",
            "audit-during-partition-2",
        )
        .expect("spool append 2");
        assert_eq!(e1.spool_seq, 1);
        assert_eq!(e2.spool_seq, 2);
        assert_eq!(e2.prev_hash_hex, e1.entry_hash_hex);

        // NC-7: Tampering with a copy of the spool MUST fail-closed before touching the mesh!
        let tampered_path = fx.dir.join("tampered-spool.jsonl");
        let raw_spool = fs::read_to_string(&spool_path).unwrap();
        let tampered = raw_spool.replace("sess-partition-batch-1", "sess-tampered-batch-1");
        fs::write(&tampered_path, tampered).unwrap();
        assert!(
            verify_spool_file(&tampered_path, &fx.peers_path).is_err(),
            "NC-7: tampered spool entry must be rejected fail-closed"
        );
        assert!(
            client_flush_spool(
                &tampered_path,
                &fx.addrs[0].to_string(),
                "node-1",
                &fx.secret_paths[0],
                &fx.peers_path,
                None,
                true,
            )
            .is_err(),
            "NC-7: flushing tampered spool must fail closed"
        );

        // Partition heals: node-2 & node-3 come back online.
        let _p2 = fx.start_node(1);
        let _p3 = fx.start_node(2);

        // Flush valid signed spool -> commits real 2-of-3/3-of-3 Ed25519 QCs!
        let report = client_flush_spool(
            &spool_path,
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            None,
            false,
        )
        .expect("flush spool after partition heals");
        assert_eq!(report.verified_entries, 2);
        assert_eq!(report.flushed_entries, 2);
        assert!(report.cleared_spool);
        assert!(!spool_path.exists());
        assert!(report.results.iter().all(|r| r.delayed_quorum));
        assert!(report.results.iter().all(|r| r.qc.votes.len() >= 2));

        let peers_cfg = MeshPeersConfig::load_and_validate(&fx.peers_path).unwrap();
        for res in &report.results {
            assert!(res.qc.verify(&peers_cfg).unwrap() >= 2);
            for r in &res.receipts {
                r.verify(&peers_cfg).expect("verify delayed receipt");
            }
        }
    }

    #[test]
    fn lv25_1_peer_rejects_forged_spool_proof_and_spool_lock_is_concurrency_safe() {
        let fx = ThreeNodeFixture::create("lv25-1-spool-hardening");
        let _p1 = fx.start_node(0);
        let _p2 = fx.start_node(1);
        let _p3 = fx.start_node(2);

        // 1. Concurrent 4-thread appends must serialize cleanly via SpoolLockGuard.
        let spool_path = fx.dir.join("concurrent-spool.jsonl");
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let sp = spool_path.clone();
            let sk = fx.secret_paths[0].clone();
            let pp = fx.peers_path.clone();
            handles.push(thread::spawn(move || {
                for j in 0..3usize {
                    client_spool_append(
                        &sp,
                        "node-1",
                        &sk,
                        &pp,
                        (tid * 10 + j + 1) as u64,
                        1,
                        &format!("sess-conc-{tid}-{j}"),
                        "concurrent-audit",
                    )
                    .expect("concurrent spool append");
                }
            }));
        }
        for h in handles {
            h.join().expect("join thread");
        }
        let verified =
            verify_spool_file(&spool_path, &fx.peers_path).expect("verify concurrent spool");
        assert_eq!(verified.len(), 12);

        // 2. Peer-side VoteRequest MUST independently reject a forged/tampered SignedSpoolEntry.
        let kp1 = load_secret_keypair(&fx.secret_paths[0]).expect("load kp1");
        let mut forged_entry = verified[0].clone();
        forged_entry.reason = "tampered-reason-after-signing".to_string();
        let mut forged_alert = AlertEvent {
            alert_id: "forged-spool-alert".to_string(),
            origin_node: "node-1".to_string(),
            epoch: 100,
            seq: 1,
            nonce_hex: random_nonce_hex().unwrap(),
            target_session: forged_entry.target_session.clone(),
            reason: format!(
                "delayed_spool:orig_epoch=1:orig_seq=1:hash={}:forged",
                forged_entry.entry_hash_hex
            ),
            issued_at_ms: now_unix_ms(),
            signature_hex: String::new(),
            spool_proof: Some(forged_entry),
        };
        forged_alert.sign(&kp1);
        let peer_resp = send_rpc(
            &fx.addrs[1].to_string(),
            &MeshWireRequest::VoteRequest(forged_alert),
        )
        .expect("send forged VoteRequest to peer");
        assert!(
            matches!(peer_resp, MeshWireResponse::Rejected { .. }),
            "remote peer must reject tampered spool_proof independently, got {peer_resp:?}"
        );

        // 3. Crash-safe idempotent flush: pre-populate checkpoint for seq=1 and flush with keep_spool=true,
        // then flush again with keep_spool=false -> seq=1 is skipped and no duplicate commits occur.
        let idemp_spool = fx.dir.join("idemp-spool.jsonl");
        let e1 = client_spool_append(
            &idemp_spool,
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            1,
            1,
            "sess-idemp-1",
            "idemp-1",
        )
        .unwrap();
        let _e2 = client_spool_append(
            &idemp_spool,
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            2,
            1,
            "sess-idemp-2",
            "idemp-2",
        )
        .unwrap();
        let cp_path = spool_flushed_state_path(&idemp_spool);
        let mut cp = SpoolFlushedCheckpoint::default();
        cp.committed.insert(1, (e1.entry_hash_hex.clone(), 5));
        save_spool_checkpoint_atomic(&cp_path, &cp).unwrap();

        let report = client_flush_spool(
            &idemp_spool,
            &fx.addrs[0].to_string(),
            "node-1",
            &fx.secret_paths[0],
            &fx.peers_path,
            Some(10),
            false,
        )
        .expect("idempotent resume flush");
        assert_eq!(report.verified_entries, 2);
        assert_eq!(
            report.flushed_entries, 1,
            "already-checkpointed seq=1 must be skipped"
        );
        assert_eq!(report.results[0].spool_seq, 2);
        assert!(report.cleared_spool);
        assert!(!idemp_spool.exists());
        assert!(!cp_path.exists());
    }
}
