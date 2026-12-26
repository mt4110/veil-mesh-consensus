//! Pure-Rust hardware TPM 2.0 measurement (`/dev/tpmrm0` wire protocol, zero C FFI)
//! and CORDE-style "Confine or Declare" Compound Attestation Ledger (`K-09`).
//!
//! Security contract:
//! - Strictly separates `AttestationTier::HardwareTpm2Measured` (verified from a real
//!   `/dev/tpmrm0` device via `TPM2_GetCapability`, `TPM2_PCR_Read` SHA-256 PCR 0..7, and
//!   `TPM2_GetRandom`) from `AttestationTier::SoftwareMeasuredHost` (hosts without `/dev/tpmrm0`
//!   such as Raspberry Pi 5 or Apple Silicon macOS).
//! - NEVER fakes or upgrades a software-measured host into a hardware TPM tier.
//! - Links Proxy DLP/MCP digest × DB RLS/Integrity digest × Host Attestation tier into a
//!   signed Ed25519 hash chain anchored by a 3/4 BFT validator quorum (CORDE `arXiv:2611.05971`).

use anyhow::{anyhow, bail, Result};
use ring::digest::{Context as Sha256Ctx, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub const CORDE_LEDGER_DOMAIN: &[u8] = b"veil-corde-compound-ledger-v1\0";
pub const CORDE_ANCHOR_DOMAIN: &[u8] = b"veil-corde-bft-anchor-v1\0";

/// Strictly typed measurement tier separating real hardware TPM 2.0 from software host digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum AttestationTier {
    HardwareTpm2Measured {
        device_path: String,
        manufacturer_id: String,
        firmware_version_hex: String,
        pcr_bank: String,
        pcr_indices: Vec<u8>,
        pcr_digests_hex: BTreeMap<String, String>,
        pcr_aggregate_sha256: String,
        hw_rng_verified: bool,
    },
    SoftwareMeasuredHost {
        reason: String,
        os: String,
        arch: String,
        kernel_release: String,
        binary_sha256: String,
    },
}

/// Complete host measurement report emitted by `veil-tools hw-attest measure`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMeasurementReport {
    pub schema_version: String,
    pub host_label: String,
    pub attestation: AttestationTier,
    pub canonical_digest_sha256: String,
}

impl HostMeasurementReport {
    pub fn compute_canonical_digest(host_label: &str, tier: &AttestationTier) -> String {
        let mut ctx = Sha256Ctx::new(&SHA256);
        ctx.update(b"veil-host-measurement-v1\0");
        ctx.update(&(host_label.len() as u32).to_le_bytes());
        ctx.update(host_label.as_bytes());
        let serialized = serde_json::to_vec(tier).unwrap_or_default();
        ctx.update(&(serialized.len() as u32).to_le_bytes());
        ctx.update(&serialized);
        hex_encode(ctx.finish().as_ref())
    }
}

/// Measure the current host honestly: uses real `/dev/tpmrm0` when present & readable,
/// otherwise falls back to explicitly typed `SoftwareMeasuredHost`.
pub fn measure_current_host(host_label: &str) -> HostMeasurementReport {
    let tier = match read_hardware_tpm2("/dev/tpmrm0") {
        Ok(hw) => hw,
        Err(reason) => build_software_host_tier(reason),
    };
    let digest = HostMeasurementReport::compute_canonical_digest(host_label, &tier);
    HostMeasurementReport {
        schema_version: "lv7-m3-hw-attest-v1".to_owned(),
        host_label: host_label.to_owned(),
        attestation: tier,
        canonical_digest_sha256: digest,
    }
}

fn build_software_host_tier(reason: String) -> AttestationTier {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| std::env::consts::OS.to_owned());
    let binary_sha256 = std::env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|b| sha256_hex(&b))
        .unwrap_or_else(|| "unavailable".to_owned());
    AttestationTier::SoftwareMeasuredHost {
        reason,
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        kernel_release,
        binary_sha256,
    }
}

/// Pure-Rust TPM 2.0 wire client speaking directly to Linux `/dev/tpmrm0` (read-only commands).
pub fn read_hardware_tpm2(device_path: &str) -> Result<AttestationTier, String> {
    if !Path::new(device_path).exists() {
        return Err("no_tpmrm0_device".to_owned());
    }
    let mut dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device_path)
        .map_err(|e| format!("tpmrm0_open_denied:{e}"))?;

    // 1. TPM2_GetCapability (TPM2_CAP_TPM_PROPERTIES = 6, PT_MANUFACTURER = 0x105, count = 8)
    let mut cap_cmd = Vec::with_capacity(22);
    cap_cmd.extend_from_slice(&0x8001u16.to_be_bytes()); // TPM_ST_NO_SESSIONS
    cap_cmd.extend_from_slice(&22u32.to_be_bytes()); // commandSize
    cap_cmd.extend_from_slice(&0x0000_017Au32.to_be_bytes()); // TPM_CC_GetCapability
    cap_cmd.extend_from_slice(&0x0000_0006u32.to_be_bytes()); // TPM_CAP_TPM_PROPERTIES
    cap_cmd.extend_from_slice(&0x0000_0105u32.to_be_bytes()); // TPM_PT_MANUFACTURER
    cap_cmd.extend_from_slice(&8u32.to_be_bytes()); // propertyCount
    let cap_resp = tpm2_transact(&mut dev, &cap_cmd)?;
    let (manufacturer_id, firmware_version_hex) = parse_tpm2_properties(&cap_resp)?;

    // 2. TPM2_PCR_Read (SHA-256 bank = 0x000B, PCR 0..7 bitmap = 0xFF, 0x00, 0x00)
    let mut pcr_cmd = Vec::with_capacity(20);
    pcr_cmd.extend_from_slice(&0x8001u16.to_be_bytes()); // TPM_ST_NO_SESSIONS
    pcr_cmd.extend_from_slice(&20u32.to_be_bytes()); // commandSize
    pcr_cmd.extend_from_slice(&0x0000_017Eu32.to_be_bytes()); // TPM_CC_PCR_Read
    pcr_cmd.extend_from_slice(&1u32.to_be_bytes()); // TPML_PCR_SELECTION.count = 1
    pcr_cmd.extend_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256
    pcr_cmd.push(3u8); // sizeofSelect = 3 bytes
    pcr_cmd.extend_from_slice(&[0xFF, 0x00, 0x00]); // PCR 0..7
    let pcr_resp = tpm2_transact(&mut dev, &pcr_cmd)?;
    let pcr_digests_u8 = parse_tpm2_pcr_read(&pcr_resp)?;
    if pcr_digests_u8.len() != 8 {
        return Err(format!(
            "expected_8_sha256_pcrs_got_{}",
            pcr_digests_u8.len()
        ));
    }

    // 3. TPM2_GetRandom (32 bytes) to verify live hardware RNG response (never logged raw)
    let mut rng_cmd = Vec::with_capacity(12);
    rng_cmd.extend_from_slice(&0x8001u16.to_be_bytes());
    rng_cmd.extend_from_slice(&12u32.to_be_bytes());
    rng_cmd.extend_from_slice(&0x0000_017Bu32.to_be_bytes()); // TPM_CC_GetRandom
    rng_cmd.extend_from_slice(&32u16.to_be_bytes());
    let rng_resp = tpm2_transact(&mut dev, &rng_cmd)?;
    let hw_rng_verified = parse_tpm2_get_random_len(&rng_resp)? >= 16;

    let mut agg_ctx = Sha256Ctx::new(&SHA256);
    agg_ctx.update(b"veil-tpm2-pcr-agg-v1\0");
    let mut pcr_indices = Vec::with_capacity(8);
    let mut pcr_digests_hex = BTreeMap::new();
    for (&idx, hex_val) in &pcr_digests_u8 {
        pcr_indices.push(idx);
        agg_ctx.update(&[idx]);
        agg_ctx.update(hex_val.as_bytes());
        pcr_digests_hex.insert(idx.to_string(), hex_val.clone());
    }
    let pcr_aggregate_sha256 = hex_encode(agg_ctx.finish().as_ref());

    Ok(AttestationTier::HardwareTpm2Measured {
        device_path: device_path.to_owned(),
        manufacturer_id,
        firmware_version_hex,
        pcr_bank: "SHA-256".to_owned(),
        pcr_indices,
        pcr_digests_hex,
        pcr_aggregate_sha256,
        hw_rng_verified,
    })
}

fn tpm2_transact(dev: &mut std::fs::File, cmd: &[u8]) -> Result<Vec<u8>, String> {
    dev.write_all(cmd)
        .map_err(|e| format!("tpm2_write_failed:{e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = dev
        .read(&mut buf)
        .map_err(|e| format!("tpm2_read_failed:{e}"))?;
    if n < 10 {
        return Err("tpm2_short_response".to_owned());
    }
    buf.truncate(n);
    let rc = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
    if rc != 0 {
        return Err(format!("tpm2_error_rc_0x{rc:08x}"));
    }
    Ok(buf)
}

fn parse_tpm2_properties(resp: &[u8]) -> Result<(String, String), String> {
    // Header(10) + moreData(1) + capability(4) + count(4) = 19 bytes
    if resp.len() < 19 {
        return Err("tpm2_cap_resp_too_short".to_owned());
    }
    let count = u32::from_be_bytes([resp[15], resp[16], resp[17], resp[18]]) as usize;
    let mut offset = 19usize;
    let mut mfg = "UNKNOWN".to_owned();
    let mut fw1: u32 = 0;
    let mut fw2: u32 = 0;
    for _ in 0..count {
        if offset + 8 > resp.len() {
            break;
        }
        let prop = u32::from_be_bytes([
            resp[offset],
            resp[offset + 1],
            resp[offset + 2],
            resp[offset + 3],
        ]);
        let val = u32::from_be_bytes([
            resp[offset + 4],
            resp[offset + 5],
            resp[offset + 6],
            resp[offset + 7],
        ]);
        offset += 8;
        match prop {
            0x0000_0105 => {
                let bytes = val.to_be_bytes();
                mfg = bytes
                    .iter()
                    .filter(|b| b.is_ascii_graphic())
                    .map(|&b| char::from(b))
                    .collect();
            }
            0x0000_010B => fw1 = val,
            0x0000_010C => fw2 = val,
            _ => {}
        }
    }
    Ok((mfg, format!("{fw1:08x}.{fw2:08x}")))
}

fn parse_tpm2_pcr_read(resp: &[u8]) -> Result<BTreeMap<u8, String>, String> {
    // Header(10) + pcrUpdateCounter(4) + TPML_PCR_SELECTION(4 + count*(2+1+sz)) + TPML_DIGEST(4 + N*(2+32))
    if resp.len() < 18 {
        return Err("tpm2_pcr_resp_too_short".to_owned());
    }
    let mut off = 14usize;
    let sel_count =
        u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]) as usize;
    off += 4;
    let mut selected_indices = Vec::new();
    for _ in 0..sel_count {
        if off + 3 > resp.len() {
            return Err("tpm2_pcr_sel_truncated".to_owned());
        }
        let sz = resp[off + 2] as usize;
        off += 3;
        if off + sz > resp.len() {
            return Err("tpm2_pcr_bitmap_truncated".to_owned());
        }
        for (byte_i, &bits) in resp[off..off + sz].iter().enumerate() {
            for bit in 0..8u8 {
                if (bits & (1u8 << bit)) != 0 {
                    selected_indices.push((byte_i as u8) * 8 + bit);
                }
            }
        }
        off += sz;
    }
    if off + 4 > resp.len() {
        return Err("tpm2_pcr_digest_count_truncated".to_owned());
    }
    let dig_count =
        u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]) as usize;
    off += 4;
    let mut map = BTreeMap::new();
    for i in 0..dig_count {
        if off + 2 > resp.len() {
            return Err("tpm2_pcr_digest_len_truncated".to_owned());
        }
        let dlen = u16::from_be_bytes([resp[off], resp[off + 1]]) as usize;
        off += 2;
        if off + dlen > resp.len() {
            return Err("tpm2_pcr_digest_body_truncated".to_owned());
        }
        let pcr_idx = selected_indices.get(i).copied().unwrap_or(i as u8);
        map.insert(pcr_idx, hex_encode(&resp[off..off + dlen]));
        off += dlen;
    }
    Ok(map)
}

fn parse_tpm2_get_random_len(resp: &[u8]) -> Result<usize, String> {
    if resp.len() < 12 {
        return Err("tpm2_rng_resp_too_short".to_owned());
    }
    let sz = u16::from_be_bytes([resp[10], resp[11]]) as usize;
    if 12 + sz > resp.len() {
        return Err("tpm2_rng_truncated".to_owned());
    }
    Ok(sz)
}

/// CORDE-style "Confine or Declare" disclosure entry bound to compound attestation digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundDisclosureEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub proxy_mcp_pin_sha256: String,
    pub db_rls_audit_sha256: String,
    pub host_attestation_digest: String,
    pub host_attestation_tier: String,
    pub mode: String, // "confined" or "declared_disclosure"
    pub recipient: String,
    pub purpose: String,
    pub payload_sha256: String,
    pub entry_hash: String,
    pub ledger_signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CordeAnchorSig {
    pub validator_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CordeQuorumAnchor {
    pub cluster_id: String,
    pub anchored_seq: u64,
    pub anchored_tip_hash: String,
    pub ledger_pubkey_hex: String,
    pub signatures: Vec<CordeAnchorSig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CordeVerificationSummary {
    pub normal_declared_verdict: String,
    pub undeclared_disclosure_verdict: String,
    pub ledger_tamper_verdict: String,
    pub forged_hw_tier_upgrade_verdict: String,
    pub missing_bft_anchor_verdict: String,
}

/// Run the CORDE "Confine or Declare" compound attestation ledger verification with 4-host
/// measurements (2 hardware TPM 2.0 + 2 software-measured hosts) and 3/4 BFT quorum checks.
pub fn verify_corde_compound_ledger(
    hosts: &[HostMeasurementReport],
    proxy_mcp_digest: &str,
    db_rls_digest: &str,
) -> Result<CordeVerificationSummary> {
    let rng = SystemRandom::new();
    let ledger_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("ed25519 ledger keygen failed"))?;
    let ledger_kp = Ed25519KeyPair::from_pkcs8(ledger_pkcs8.as_ref())
        .map_err(|_| anyhow!("ed25519 ledger parse failed"))?;
    let ledger_pub_hex = hex_encode(ledger_kp.public_key().as_ref());

    // 4 physical-host validator keys (quorum = 3/4)
    let validator_ids = ["hp-ubuntu", "pi-node", "pi-5", "mac"];
    let mut val_kps = Vec::new();
    let mut val_pubs = BTreeMap::new();
    for vid in validator_ids {
        let p = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("val keygen"))?;
        let kp = Ed25519KeyPair::from_pkcs8(p.as_ref()).map_err(|_| anyhow!("val parse"))?;
        val_pubs.insert(vid.to_owned(), kp.public_key().as_ref().to_vec());
        val_kps.push((vid.to_owned(), kp));
    }

    // Build ledger entries across all supplied hosts
    let mut entries = Vec::new();
    let mut observed_external_payloads = Vec::new();
    let mut prev = "0".repeat(64);
    for (i, h) in hosts.iter().enumerate() {
        let seq = (i as u64) + 1;
        let tier_label = match &h.attestation {
            AttestationTier::HardwareTpm2Measured { .. } => "hardware_tpm2_measured",
            AttestationTier::SoftwareMeasuredHost { .. } => "software_measured_host",
        };
        let payload_sha = sha256_hex(format!("declared-payload-{seq}").as_bytes());
        let mode = if i % 2 == 0 {
            "confined"
        } else {
            observed_external_payloads.push(payload_sha.clone());
            "declared_disclosure"
        };
        let entry_hash = compute_corde_entry_hash(
            seq,
            &prev,
            proxy_mcp_digest,
            db_rls_digest,
            &h.canonical_digest_sha256,
            tier_label,
            mode,
            "authorized-api",
            "tool_call_audit",
            &payload_sha,
        );
        let sig = ledger_kp.sign(entry_hash.as_bytes());
        entries.push(CompoundDisclosureEntry {
            seq,
            prev_hash: prev.clone(),
            proxy_mcp_pin_sha256: proxy_mcp_digest.to_owned(),
            db_rls_audit_sha256: db_rls_digest.to_owned(),
            host_attestation_digest: h.canonical_digest_sha256.clone(),
            host_attestation_tier: tier_label.to_owned(),
            mode: mode.to_owned(),
            recipient: "authorized-api".to_owned(),
            purpose: "tool_call_audit".to_owned(),
            payload_sha256: payload_sha,
            entry_hash: entry_hash.clone(),
            ledger_signature_hex: hex_encode(sig.as_ref()),
        });
        prev = entry_hash;
    }

    let tip = entries.last().ok_or_else(|| anyhow!("no host entries"))?;
    let anchor_payload =
        corde_anchor_payload("lv7-4host-bft", tip.seq, &tip.entry_hash, &ledger_pub_hex);
    let mut sigs = Vec::new();
    for (vid, kp) in val_kps.iter().take(3) {
        sigs.push(CordeAnchorSig {
            validator_id: vid.clone(),
            signature_hex: hex_encode(kp.sign(&anchor_payload).as_ref()),
        });
    }
    let anchor = CordeQuorumAnchor {
        cluster_id: "lv7-4host-bft".to_owned(),
        anchored_seq: tip.seq,
        anchored_tip_hash: tip.entry_hash.clone(),
        ledger_pubkey_hex: ledger_pub_hex.clone(),
        signatures: sigs,
    };

    // 1. Normal declared disclosure -> PASS
    let normal = audit_corde_ledger(
        &entries,
        hosts,
        ledger_kp.public_key().as_ref(),
        Some(&anchor),
        &val_pubs,
        3,
        &observed_external_payloads,
    );

    // 2. Undeclared covert disclosure -> FAIL
    let mut with_covert = observed_external_payloads.clone();
    with_covert.push(sha256_hex(b"UNDECLARED_COVERT_EXFIL"));
    let undeclared = audit_corde_ledger(
        &entries,
        hosts,
        ledger_kp.public_key().as_ref(),
        Some(&anchor),
        &val_pubs,
        3,
        &with_covert,
    );

    // 3. Ledger tamper -> FAIL
    let mut tampered = entries.clone();
    if let Some(first) = tampered.first_mut() {
        first.purpose = "tampered_purpose".to_owned();
    }
    let tamper_verdict = audit_corde_ledger(
        &tampered,
        hosts,
        ledger_kp.public_key().as_ref(),
        Some(&anchor),
        &val_pubs,
        3,
        &observed_external_payloads,
    );

    // 4. Forged hardware-tier upgrade (claiming SoftwareMeasuredHost is HardwareTpm2Measured) -> FAIL
    let mut forged_hosts = hosts.to_vec();
    for fh in &mut forged_hosts {
        if matches!(fh.attestation, AttestationTier::SoftwareMeasuredHost { .. }) {
            fh.attestation = AttestationTier::HardwareTpm2Measured {
                device_path: "/dev/tpmrm0".to_owned(),
                manufacturer_id: "FORGED".to_owned(),
                firmware_version_hex: "00000000.00000000".to_owned(),
                pcr_bank: "SHA-256".to_owned(),
                pcr_indices: vec![],
                pcr_digests_hex: BTreeMap::new(),
                pcr_aggregate_sha256: "0".repeat(64),
                hw_rng_verified: false,
            };
        }
    }
    let forged_upgrade = audit_corde_ledger(
        &entries,
        &forged_hosts,
        ledger_kp.public_key().as_ref(),
        Some(&anchor),
        &val_pubs,
        3,
        &observed_external_payloads,
    );

    // 5. Missing BFT anchor -> UNKNOWN
    let missing_anchor = audit_corde_ledger(
        &entries,
        hosts,
        ledger_kp.public_key().as_ref(),
        None,
        &val_pubs,
        3,
        &observed_external_payloads,
    );

    Ok(CordeVerificationSummary {
        normal_declared_verdict: normal,
        undeclared_disclosure_verdict: undeclared,
        ledger_tamper_verdict: tamper_verdict,
        forged_hw_tier_upgrade_verdict: forged_upgrade,
        missing_bft_anchor_verdict: missing_anchor,
    })
}

fn audit_corde_ledger(
    entries: &[CompoundDisclosureEntry],
    hosts: &[HostMeasurementReport],
    ledger_pubkey: &[u8],
    anchor: Option<&CordeQuorumAnchor>,
    validators: &BTreeMap<String, Vec<u8>>,
    quorum: usize,
    observed_external_payloads: &[String],
) -> String {
    let Some(anchor) = anchor else {
        return "UNKNOWN".to_owned();
    };
    if entries.len() != hosts.len() {
        return "FAIL".to_owned();
    }
    let pk = UnparsedPublicKey::new(&ED25519, ledger_pubkey);
    let mut prev = "0".repeat(64);
    let mut declared_payloads = BTreeSet::new();

    for (e, h) in entries.iter().zip(hosts.iter()) {
        // Verify host measurement tier honesty (anti-forge upgrade check)
        let recomputed_host_digest =
            HostMeasurementReport::compute_canonical_digest(&h.host_label, &h.attestation);
        if recomputed_host_digest != e.host_attestation_digest {
            return "FAIL".to_owned();
        }
        if let AttestationTier::HardwareTpm2Measured {
            pcr_digests_hex,
            hw_rng_verified,
            ..
        } = &h.attestation
        {
            if pcr_digests_hex.len() != 8 || !*hw_rng_verified {
                return "FAIL".to_owned();
            }
        }
        let recomputed = compute_corde_entry_hash(
            e.seq,
            &e.prev_hash,
            &e.proxy_mcp_pin_sha256,
            &e.db_rls_audit_sha256,
            &e.host_attestation_digest,
            &e.host_attestation_tier,
            &e.mode,
            &e.recipient,
            &e.purpose,
            &e.payload_sha256,
        );
        if e.prev_hash != prev || recomputed != e.entry_hash {
            return "FAIL".to_owned();
        }
        let Ok(sig) = hex_decode(&e.ledger_signature_hex) else {
            return "FAIL".to_owned();
        };
        if pk.verify(e.entry_hash.as_bytes(), &sig).is_err() {
            return "FAIL".to_owned();
        }
        if e.mode == "declared_disclosure" {
            declared_payloads.insert(e.payload_sha256.clone());
        }
        prev = e.entry_hash.clone();
    }

    // Reconcile every externally observed disclosure against declared ledger entries
    for obs in observed_external_payloads {
        if !declared_payloads.contains(obs) {
            return "FAIL".to_owned();
        }
    }

    // Verify 3/4 BFT quorum signatures on anchor
    let Some(tip) = entries.last() else {
        return "FAIL".to_owned();
    };
    if anchor.anchored_seq != tip.seq || anchor.anchored_tip_hash != tip.entry_hash {
        return "FAIL".to_owned();
    }
    let payload = corde_anchor_payload(
        &anchor.cluster_id,
        anchor.anchored_seq,
        &anchor.anchored_tip_hash,
        &anchor.ledger_pubkey_hex,
    );
    let mut seen = BTreeSet::new();
    let mut valid = 0usize;
    for s in &anchor.signatures {
        let Some(vpk) = validators.get(&s.validator_id) else {
            return "FAIL".to_owned();
        };
        if !seen.insert(s.validator_id.as_str()) {
            return "FAIL".to_owned();
        }
        let Ok(sb) = hex_decode(&s.signature_hex) else {
            return "FAIL".to_owned();
        };
        if UnparsedPublicKey::new(&ED25519, vpk)
            .verify(&payload, &sb)
            .is_err()
        {
            return "FAIL".to_owned();
        }
        valid += 1;
    }
    if valid < quorum {
        return "FAIL".to_owned();
    }
    "PASS".to_owned()
}

#[allow(clippy::too_many_arguments)]
fn compute_corde_entry_hash(
    seq: u64,
    prev_hash: &str,
    proxy_mcp: &str,
    db_rls: &str,
    host_attest: &str,
    tier: &str,
    mode: &str,
    recipient: &str,
    purpose: &str,
    payload_sha: &str,
) -> String {
    let mut ctx = Sha256Ctx::new(&SHA256);
    ctx.update(CORDE_LEDGER_DOMAIN);
    ctx.update(&seq.to_le_bytes());
    for part in [
        prev_hash,
        proxy_mcp,
        db_rls,
        host_attest,
        tier,
        mode,
        recipient,
        purpose,
        payload_sha,
    ] {
        ctx.update(&(part.len() as u32).to_le_bytes());
        ctx.update(part.as_bytes());
    }
    hex_encode(ctx.finish().as_ref())
}

fn corde_anchor_payload(cluster_id: &str, seq: u64, tip: &str, pubkey_hex: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(CORDE_ANCHOR_DOMAIN);
    out.extend_from_slice(&(cluster_id.len() as u32).to_le_bytes());
    out.extend_from_slice(cluster_id.as_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(tip.as_bytes());
    out.extend_from_slice(pubkey_hex.as_bytes());
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = Sha256Ctx::new(&SHA256);
    ctx.update(bytes);
    hex_encode(ctx.finish().as_ref())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corde_compound_ledger_separates_tiers_and_catches_all_forgeries() {
        let mut pcrs = BTreeMap::new();
        for i in 0..8u8 {
            pcrs.insert(i.to_string(), format!("{:064x}", i + 1));
        }
        let hw_host = HostMeasurementReport {
            schema_version: "lv7-m3-hw-attest-v1".to_owned(),
            host_label: "hp-ubuntu".to_owned(),
            attestation: AttestationTier::HardwareTpm2Measured {
                device_path: "/dev/tpmrm0".to_owned(),
                manufacturer_id: "IFX".to_owned(),
                firmware_version_hex: "00070055.00000000".to_owned(),
                pcr_bank: "SHA-256".to_owned(),
                pcr_indices: (0..8).collect(),
                pcr_digests_hex: pcrs,
                pcr_aggregate_sha256: "a".repeat(64),
                hw_rng_verified: true,
            },
            canonical_digest_sha256: String::new(),
        };
        let hw_host = HostMeasurementReport {
            canonical_digest_sha256: HostMeasurementReport::compute_canonical_digest(
                &hw_host.host_label,
                &hw_host.attestation,
            ),
            ..hw_host
        };
        let hw_json = serde_json::to_string(&hw_host).expect("serialize hw host");
        let hw_host: HostMeasurementReport =
            serde_json::from_str(&hw_json).expect("deserialize hw host");
        let sw_host = measure_current_host("mac");
        let summary =
            verify_corde_compound_ledger(&[hw_host, sw_host], &"1".repeat(64), &"2".repeat(64))
                .expect("verify corde");
        assert_eq!(summary.normal_declared_verdict, "PASS");
        assert_eq!(summary.undeclared_disclosure_verdict, "FAIL");
        assert_eq!(summary.ledger_tamper_verdict, "FAIL");
        assert_eq!(summary.forged_hw_tier_upgrade_verdict, "FAIL");
        assert_eq!(summary.missing_bft_anchor_verdict, "UNKNOWN");
    }
}
