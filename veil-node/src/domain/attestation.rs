//! Two-layer workload attestation (`dstack-capsule` model), BFT registry
//! quorum verification (`Mazu` split-view defense), and TLS/QUIC session
//! exporter binding (`TLSLatch` ESR defense).

use ring::digest::{Context, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const ATTESTATION_DOMAIN: &[u8] = b"veil-workload-attestation-v1\0";
pub const MAZU_REGISTRY_DOMAIN: &[u8] = b"veil-mazu-registry-v1\0";
pub const TLSLATCH_PROOF_DOMAIN: &[u8] = b"veil-tlslatch-proof-v1\0";
pub const TLSLATCH_EXPORTER_LABEL: &[u8] = b"EXPORTER-veil-tlslatch-v1";

/// Static measurement layer (host/VM image, offline root CA, fixed cluster config,
/// and optional hardware TEE quote slot for TPM PCR / Intel TDX RTMR / AMD SEV-SNP).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAttestationLayer {
    pub node_measurement_sha256: [u8; 32],
    pub root_ca_sha256: [u8; 32],
    pub config_digest_sha256: [u8; 32],
    pub quote_payload: Option<Vec<u8>>,
}

/// Dynamic workload isolation layer (`dstack-capsule` style) distinguishing
/// co-located Pods/containers sharing a Linux kernel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicWorkloadLayer {
    pub pod_uid: String,
    pub pod_spec_hash: [u8; 32],
    pub cgroup_id: u64,
    pub netns_inode: u64,
    pub binary_sha256: [u8; 32],
}

/// Complete two-layer workload attestation bound to an endpoint identity and TLS cert.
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
        let mut ctx = Context::new(&SHA256);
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

/// Pluggable measurement provider (local Linux cgroup/netns/binary, or future TEE quote).
pub trait AttestationProvider: Send + Sync {
    fn measure(
        &self,
        workload_id: &str,
        endpoint_pubkey_ed25519: [u8; 32],
        tls_cert_sha256: [u8; 32],
    ) -> Result<WorkloadAttestation, String>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSignature {
    pub validator_id: String,
    pub signature: Vec<u8>,
}

/// BFT-endorsed identity registry record (Mazu split-view / equivocation defense).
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

/// Verify that a registry record carries at least `quorum` distinct valid Ed25519
/// signatures from the fixed validator set and matches the caller's expected
/// cluster and workload identity.
pub fn verify_quorum_record(
    record: &QuorumRegistryRecord,
    validators: &BTreeMap<String, [u8; 32]>,
    expected_cluster_id: &str,
    expected_workload_id: &str,
    quorum: usize,
) -> Result<(), &'static str> {
    if quorum == 0 || quorum > validators.len() {
        return Err("Invalid quorum threshold");
    }
    if record.cluster_id != expected_cluster_id {
        return Err("Registry cluster_id mismatch");
    }
    if expected_workload_id.is_empty() || record.workload_id.is_empty() {
        return Err("Empty workload_id");
    }
    if record.workload_id != expected_workload_id {
        return Err("Registry workload_id mismatch: cross-workload substitution rejected");
    }
    let payload = record.signing_payload();
    let mut seen = BTreeSet::new();
    let mut valid_count = 0usize;
    for sig in &record.signatures {
        if sig.signature.len() != 64 {
            return Err("Invalid validator signature length");
        }
        let Some(pubkey) = validators.get(&sig.validator_id) else {
            return Err("Unknown validator in quorum certificate");
        };
        if !seen.insert(sig.validator_id.as_str()) {
            return Err("Duplicate validator signature in quorum certificate");
        }
        UnparsedPublicKey::new(&ED25519, pubkey)
            .verify(&payload, &sig.signature)
            .map_err(|_| "Invalid validator Ed25519 signature")?;
        valid_count += 1;
    }
    if valid_count < quorum {
        return Err("Insufficient BFT quorum signatures (split-view or Byzantine control plane)");
    }
    Ok(())
}

/// Detect conflicting identity bindings for the same `(cluster_id, epoch, revision, workload_id)`.
pub fn detect_split_view(a: &QuorumRegistryRecord, b: &QuorumRegistryRecord) -> bool {
    a.cluster_id == b.cluster_id
        && a.epoch == b.epoch
        && a.revision == b.revision
        && a.workload_id == b.workload_id
        && (a.tls_cert_sha256 != b.tls_cert_sha256
            || a.attestation_digest != b.attestation_digest
            || a.endpoint_pubkey_ed25519 != b.endpoint_pubkey_ed25519)
}

/// TLSLatch session-binding proof tying a live TLS/QUIC exporter value (`ekm`)
/// and client challenge nonce to the BFT-endorsed endpoint identity.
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

/// Verify a `TlsLatchProof` against the locally derived TLS/QUIC session exporter
/// (`local_ekm`), the client's challenge nonce, and the BFT-endorsed `QuorumRegistryRecord`.
/// Fails closed immediately if an Endpoint-Substitution Relay (ESR) terminated TLS in between.
pub fn verify_tlslatch_proof(
    proof: &TlsLatchProof,
    local_ekm: &[u8; 32],
    expected_nonce: &[u8; 32],
    endorsed_record: &QuorumRegistryRecord,
    presented_attestation: &WorkloadAttestation,
) -> Result<(), &'static str> {
    if proof.cluster_id != endorsed_record.cluster_id
        || proof.workload_id != endorsed_record.workload_id
    {
        return Err("TLSLatch cluster or workload identity mismatch");
    }
    if &proof.challenge_nonce != expected_nonce {
        return Err("TLSLatch challenge nonce mismatch (possible replay)");
    }
    if &proof.exporter_keying_material != local_ekm {
        return Err("TLSLatch exporter mismatch: Endpoint-Substitution Relay (ESR) detected");
    }
    if presented_attestation.canonical_digest() != endorsed_record.attestation_digest
        || proof.attestation_digest != endorsed_record.attestation_digest
    {
        return Err("Workload attestation digest does not match BFT registry record");
    }
    if proof.endpoint_signature.len() != 64 {
        return Err("Invalid TLSLatch endpoint signature length");
    }
    let payload = proof.signing_payload();
    UnparsedPublicKey::new(&ED25519, &endorsed_record.endpoint_pubkey_ed25519)
        .verify(&payload, &proof.endpoint_signature)
        .map_err(|_| "TLSLatch endpoint signature verification failed (possible ESR)")?;
    Ok(())
}

fn update_len_prefixed(ctx: &mut Context, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u32).to_le_bytes());
    ctx.update(bytes);
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn new_keypair() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    fn pubkey_bytes(kp: &Ed25519KeyPair) -> [u8; 32] {
        kp.public_key().as_ref().try_into().unwrap()
    }

    fn sample_attestation(
        workload_id: &str,
        endpoint_pk: [u8; 32],
        pod_uid: &str,
        cgroup_id: u64,
    ) -> WorkloadAttestation {
        WorkloadAttestation {
            workload_id: workload_id.into(),
            endpoint_pubkey_ed25519: endpoint_pk,
            tls_cert_sha256: [0x11; 32],
            static_layer: StaticAttestationLayer {
                node_measurement_sha256: [0x22; 32],
                root_ca_sha256: [0x33; 32],
                config_digest_sha256: [0x44; 32],
                quote_payload: None,
            },
            dynamic_layer: DynamicWorkloadLayer {
                pod_uid: pod_uid.into(),
                pod_spec_hash: [0x55; 32],
                cgroup_id,
                netns_inode: 4026532999,
                binary_sha256: [0x66; 32],
            },
        }
    }

    #[test]
    fn mazu_bft_quorum_accepts_3_of_4_and_rejects_split_view_with_1_byzantine_signer() {
        let vals: Vec<(String, Ed25519KeyPair)> = ["v1", "v2", "v3", "v4"]
            .into_iter()
            .map(|id| (id.to_string(), new_keypair()))
            .collect();
        let pubkeys: BTreeMap<String, [u8; 32]> = vals
            .iter()
            .map(|(id, kp)| (id.clone(), pubkey_bytes(kp)))
            .collect();

        let ep = new_keypair();
        let att = sample_attestation("pod-b", pubkey_bytes(&ep), "uid-pod-b", 9001);
        let mut honest = QuorumRegistryRecord {
            cluster_id: "veil-m2".into(),
            epoch: 1,
            revision: 1,
            workload_id: "pod-b".into(),
            attestation_digest: att.canonical_digest(),
            tls_cert_sha256: att.tls_cert_sha256,
            endpoint_pubkey_ed25519: pubkey_bytes(&ep),
            signatures: vec![],
        };
        let payload = honest.signing_payload();
        for (id, kp) in &vals[..3] {
            honest.signatures.push(ValidatorSignature {
                validator_id: id.clone(),
                signature: kp.sign(&payload).as_ref().to_vec(),
            });
        }
        assert!(verify_quorum_record(&honest, &pubkeys, "veil-m2", "pod-b", 3).is_ok());

        // Cross-workload substitution: valid 3/4 quorum record for "pod-b" must be
        // rejected when the client intends to talk to "pod-other".
        assert!(verify_quorum_record(&honest, &pubkeys, "veil-m2", "pod-other", 3).is_err());

        // Byzantine split-view: compromised control plane + 1 Byzantine validator (v4)
        // tries to substitute a rogue TLS cert for the same (epoch, revision, workload_id).
        let rogue_ep = new_keypair();
        let mut split = honest.clone();
        split.tls_cert_sha256 = [0xee; 32];
        split.endpoint_pubkey_ed25519 = pubkey_bytes(&rogue_ep);
        split.signatures.clear();
        let split_payload = split.signing_payload();
        split.signatures.push(ValidatorSignature {
            validator_id: vals[3].0.clone(),
            signature: vals[3].1.sign(&split_payload).as_ref().to_vec(),
        });
        assert!(detect_split_view(&honest, &split));
        assert!(verify_quorum_record(&split, &pubkeys, "veil-m2", "pod-b", 3).is_err());

        // Duplicate signature replay from the same Byzantine validator must also fail.
        split.signatures.push(split.signatures[0].clone());
        split.signatures.push(split.signatures[0].clone());
        assert!(verify_quorum_record(&split, &pubkeys, "veil-m2", "pod-b", 3).is_err());
    }

    #[test]
    fn tlslatch_detects_esr_exporter_mismatch_and_co_located_pod_impersonation() {
        let ep = new_keypair();
        let att = sample_attestation("vm-server", pubkey_bytes(&ep), "uid-vm-1", 10001);
        let record = QuorumRegistryRecord {
            cluster_id: "veil-m2".into(),
            epoch: 1,
            revision: 1,
            workload_id: "vm-server".into(),
            attestation_digest: att.canonical_digest(),
            tls_cert_sha256: att.tls_cert_sha256,
            endpoint_pubkey_ed25519: pubkey_bytes(&ep),
            signatures: vec![],
        };

        let real_ekm = [0xaa; 32];
        let esr_client_ekm = [0xbb; 32];
        let nonce = [0x77; 32];

        let mut proof = TlsLatchProof {
            cluster_id: "veil-m2".into(),
            workload_id: "vm-server".into(),
            exporter_keying_material: real_ekm,
            attestation_digest: att.canonical_digest(),
            challenge_nonce: nonce,
            endpoint_signature: vec![],
        };
        proof.endpoint_signature = ep.sign(&proof.signing_payload()).as_ref().to_vec();

        // Direct legitimate connection passes.
        assert!(verify_tlslatch_proof(&proof, &real_ekm, &nonce, &record, &att).is_ok());

        // ESR relay: client sees esr_client_ekm while real server signed real_ekm -> REJECTED.
        assert!(verify_tlslatch_proof(&proof, &esr_client_ekm, &nonce, &record, &att).is_err());

        // dstack-capsule dynamic layer: co-located rogue Pod with different pod_uid/cgroup_id -> REJECTED.
        let co_located_rogue =
            sample_attestation("vm-server", pubkey_bytes(&ep), "uid-rogue-pod", 99999);
        assert_ne!(co_located_rogue.canonical_digest(), att.canonical_digest());
        assert!(
            verify_tlslatch_proof(&proof, &real_ekm, &nonce, &record, &co_located_rogue).is_err()
        );
    }
}
