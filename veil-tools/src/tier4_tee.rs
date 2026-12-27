//! Lv 11 Fourth Attestation Tier: ARM CCA Realm Token (*Fasco*, May 2026) and
//! CPU + GPU + In-Process Composite TEE Attestation (*EnclaveX*, `arXiv:2606.31408`).
//!
//! Pure-Rust, zero-Python cryptographic verifier that:
//! 1. Strictly extends the attestation trust lattice:
//!    `SoftwareMeasuredHost (1) < HardwareTpm2Measured (2) < HardwareCvmAttested (3)
//!     == HardwareArmCcaRealm (3) < HardwareCompositeTeeAttested (4)`.
//! 2. Verifies ARM CCA 2-layer tokens (Platform Token signed by CPAK + Realm Token signed by RAK)
//!    binding `RIM`, `REM[0..4]`, `RPV` (64-byte workload key + session nonce), and
//!    `lifecycle_state == "secured"`.
//! 3. Verifies EnclaveX 3-layer composite attestation (CPU CVM X.509 3-tier chain + NVIDIA GPU
//!    Confidential Compute SPDM/X.509 3-tier chain with CRL + in-process enclave measurement
//!    with `guest_memory_dump_disabled == true`) bound to a single fresh challenge nonce.
//! 4. Explicitly labels synthetic/offline protocol test-vector verification vs live hardware.

use crate::hw_attest::{AttestationTier, HostMeasurementReport};
use anyhow::{anyhow, bail, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair as RcgenKeyPair, KeyUsagePurpose, SerialNumber,
};
use ring::digest::{Context as Sha256Ctx, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use webpki::ring::ED25519 as WEBPKI_ED25519;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};

pub const ARM_CCA_PLATFORM_DOMAIN: &[u8] = b"veil-arm-cca-platform-token-v1\0";
pub const ARM_CCA_REALM_DOMAIN: &[u8] = b"veil-arm-cca-realm-token-v1\0";
pub const ENCLAVEX_CPU_DOMAIN: &[u8] = b"veil-enclavex-cpu-quote-v1\0";
pub const ENCLAVEX_GPU_DOMAIN: &[u8] = b"veil-enclavex-gpu-cc-report-v1\0";
pub const ENCLAVEX_PROC_DOMAIN: &[u8] = b"veil-enclavex-process-tee-v1\0";

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("invalid_hex_length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16)?);
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut ctx = Sha256Ctx::new(&SHA256);
    ctx.update(data);
    hex_encode(ctx.finish().as_ref())
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

// === ARM CCA (Fasco) Realm Attestation Token Verifier ===

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmCcaPlatformToken {
    pub profile: String,
    pub implementation_id_hex: String,
    pub lifecycle_state: String,
    pub challenge_hash_hex: String,
    pub cpak_pub_hex: String,
    pub signature_hex: String,
}

impl ArmCcaPlatformToken {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(ARM_CCA_PLATFORM_DOMAIN);
        push_lp(&mut out, self.profile.as_bytes());
        push_lp(&mut out, self.implementation_id_hex.as_bytes());
        push_lp(&mut out, self.lifecycle_state.as_bytes());
        push_lp(&mut out, self.challenge_hash_hex.as_bytes());
        push_lp(&mut out, self.cpak_pub_hex.as_bytes());
        out
    }

    pub fn digest_hex(&self) -> String {
        sha256_hex(&self.canonical_payload())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmCcaRealmBundle {
    pub platform_token: ArmCcaPlatformToken,
    pub rak_pub_hex: String,
    pub realm_tier: AttestationTier,
}

pub fn arm_cca_realm_canonical_payload(
    platform_digest_hex: &str,
    lifecycle_state: &str,
    rim_sha256_hex: &str,
    rem_digests_hex: &[String; 4],
    rpv_hex: &str,
    rak_pub_hex: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(ARM_CCA_REALM_DOMAIN);
    push_lp(&mut out, platform_digest_hex.as_bytes());
    push_lp(&mut out, lifecycle_state.as_bytes());
    push_lp(&mut out, rim_sha256_hex.as_bytes());
    for rem in rem_digests_hex {
        push_lp(&mut out, rem.as_bytes());
    }
    push_lp(&mut out, rpv_hex.as_bytes());
    push_lp(&mut out, rak_pub_hex.as_bytes());
    out
}

pub fn verify_arm_cca_realm_bundle(
    bundle: &ArmCcaRealmBundle,
    pinned_cpak_pub: &[u8],
    expected_rim_hex: &str,
    expected_rem_hex: &[String; 4],
    expected_rpv_hex: &str,
) -> Result<()> {
    let AttestationTier::HardwareArmCcaRealm {
        platform_profile,
        lifecycle_state,
        rim_sha256_hex,
        rem_digests_hex,
        rpv_hex,
        platform_token_sig_hex,
        realm_token_sig_hex,
    } = &bundle.realm_tier
    else {
        bail!("expected HardwareArmCcaRealm tier");
    };

    if platform_profile != "arm-cca-platform-v1"
        || bundle.platform_token.profile != "arm-cca-platform-v1"
    {
        bail!("unsupported_arm_cca_profile");
    }
    if lifecycle_state != "secured" || bundle.platform_token.lifecycle_state != "secured" {
        bail!("arm_cca_lifecycle_not_secured");
    }
    if rpv_hex.len() != 128 || rpv_hex != expected_rpv_hex {
        bail!("arm_cca_rpv_mismatch");
    }
    if rim_sha256_hex != expected_rim_hex {
        bail!("arm_cca_rim_mismatch");
    }
    if rem_digests_hex != expected_rem_hex {
        bail!("arm_cca_rem_mismatch");
    }
    if platform_token_sig_hex != &bundle.platform_token.signature_hex {
        bail!("arm_cca_platform_sig_binding_mismatch");
    }

    // 1. Verify CPAK signature over Platform Token.
    let plat_sig = hex_decode(&bundle.platform_token.signature_hex)?;
    let plat_payload = bundle.platform_token.canonical_payload();
    UnparsedPublicKey::new(&ED25519, pinned_cpak_pub)
        .verify(&plat_payload, &plat_sig)
        .map_err(|_| anyhow!("arm_cca_cpak_signature_invalid"))?;

    // 2. Verify Platform Token challenge binds RAK public key digest.
    let rak_bytes = hex_decode(&bundle.rak_pub_hex)?;
    let expected_challenge = sha256_hex(&rak_bytes);
    if bundle.platform_token.challenge_hash_hex != expected_challenge {
        bail!("arm_cca_platform_rak_challenge_mismatch");
    }

    // 3. Verify RAK signature over Realm Token claims + Platform Token digest.
    let realm_payload = arm_cca_realm_canonical_payload(
        &bundle.platform_token.digest_hex(),
        lifecycle_state,
        rim_sha256_hex,
        rem_digests_hex,
        rpv_hex,
        &bundle.rak_pub_hex,
    );
    let realm_sig = hex_decode(realm_token_sig_hex)?;
    UnparsedPublicKey::new(&ED25519, &rak_bytes)
        .verify(&realm_payload, &realm_sig)
        .map_err(|_| anyhow!("arm_cca_rak_signature_invalid"))?;
    Ok(())
}

// === EnclaveX (CPU + GPU + In-Process Composite TEE, Tier 4) Verifier ===

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509ThreeTierChain {
    pub root_der_hex: String,
    pub intermediate_der_hex: String,
    pub leaf_der_hex: String,
    pub leaf_serial_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnclaveXCompositeBundle {
    pub cpu_chain: X509ThreeTierChain,
    pub gpu_chain: X509ThreeTierChain,
    pub process_signer_pub_hex: String,
    pub composite_tier: AttestationTier,
}

fn verify_x509_chain_and_sig(
    chain: &X509ThreeTierChain,
    pinned_root_der: &[u8],
    crl_revoked_serials: &BTreeSet<String>,
    now_unix_secs: u64,
    payload: &[u8],
    sig_hex: &str,
) -> Result<()> {
    if crl_revoked_serials.contains(&chain.leaf_serial_hex) {
        bail!("leaf_cert_revoked_in_crl:{}", chain.leaf_serial_hex);
    }
    let root_bytes = hex_decode(&chain.root_der_hex)?;
    if root_bytes != pinned_root_der {
        bail!("untrusted_root_ca");
    }
    let inter_bytes = hex_decode(&chain.intermediate_der_hex)?;
    let leaf_bytes = hex_decode(&chain.leaf_der_hex)?;

    let root_der = CertificateDer::from(pinned_root_der);
    let inter_der = CertificateDer::from(inter_bytes.as_slice());
    let leaf_der = CertificateDer::from(leaf_bytes.as_slice());

    let anchor =
        anchor_from_trusted_cert(&root_der).map_err(|e| anyhow!("invalid_root_anchor:{e:?}"))?;
    let end_entity =
        EndEntityCert::try_from(&leaf_der).map_err(|e| anyhow!("invalid_leaf_der:{e:?}"))?;
    let time = UnixTime::since_unix_epoch(Duration::from_secs(now_unix_secs));
    end_entity
        .verify_for_usage(
            &[WEBPKI_ED25519],
            &[anchor],
            &[inter_der],
            time,
            KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|e| anyhow!("x509_chain_verify_failed:{e:?}"))?;

    let sig = hex_decode(sig_hex)?;
    end_entity
        .verify_signature(WEBPKI_ED25519, payload, &sig)
        .map_err(|e| anyhow!("leaf_signature_invalid:{e:?}"))?;
    Ok(())
}

pub fn enclavex_cpu_payload(tech: &str, meas: &str, nonce: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ENCLAVEX_CPU_DOMAIN);
    push_lp(&mut out, tech.as_bytes());
    push_lp(&mut out, meas.as_bytes());
    push_lp(&mut out, nonce.as_bytes());
    out
}

pub fn enclavex_gpu_payload(model: &str, cc_on: bool, rim: &str, nonce: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ENCLAVEX_GPU_DOMAIN);
    push_lp(&mut out, model.as_bytes());
    out.push(u8::from(cc_on));
    push_lp(&mut out, rim.as_bytes());
    push_lp(&mut out, nonce.as_bytes());
    out
}

pub fn enclavex_proc_payload(
    proc_meas: &str,
    dump_disabled: bool,
    cpu_meas: &str,
    gpu_rim: &str,
    nonce: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(ENCLAVEX_PROC_DOMAIN);
    push_lp(&mut out, proc_meas.as_bytes());
    out.push(u8::from(dump_disabled));
    push_lp(&mut out, cpu_meas.as_bytes());
    push_lp(&mut out, gpu_rim.as_bytes());
    push_lp(&mut out, nonce.as_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
pub fn verify_enclavex_composite_bundle(
    bundle: &EnclaveXCompositeBundle,
    pinned_cpu_root_der: &[u8],
    pinned_gpu_root_der: &[u8],
    cpu_crl: &BTreeSet<String>,
    gpu_crl: &BTreeSet<String>,
    expected_cpu_meas: &str,
    expected_gpu_rim: &str,
    expected_proc_meas: &str,
    expected_nonce: &str,
    now_unix_secs: u64,
) -> Result<()> {
    let AttestationTier::HardwareCompositeTeeAttested {
        cpu_tee_technology,
        cpu_measurement_hex,
        gpu_tee_model,
        gpu_cc_mode_enabled,
        gpu_rim_hex,
        process_enclave_measurement_hex,
        guest_memory_dump_disabled,
        shared_session_nonce_hex,
        cpu_quote_sig_hex,
        gpu_attest_sig_hex,
        process_tee_sig_hex,
    } = &bundle.composite_tier
    else {
        bail!("expected HardwareCompositeTeeAttested tier (Rank 4)");
    };

    if !gpu_cc_mode_enabled {
        bail!("gpu_confidential_compute_mode_disabled");
    }
    if !guest_memory_dump_disabled {
        bail!("guest_memory_dump_not_disabled_k8s_insider_risk");
    }
    if shared_session_nonce_hex != expected_nonce {
        bail!("composite_nonce_mismatch");
    }
    if cpu_measurement_hex != expected_cpu_meas {
        bail!("cpu_measurement_mismatch");
    }
    if gpu_rim_hex != expected_gpu_rim {
        bail!("gpu_rim_mismatch");
    }
    if process_enclave_measurement_hex != expected_proc_meas {
        bail!("process_enclave_measurement_mismatch");
    }

    // 1. CPU TEE X.509 3-tier chain + quote signature
    let cpu_payload = enclavex_cpu_payload(
        cpu_tee_technology,
        cpu_measurement_hex,
        shared_session_nonce_hex,
    );
    verify_x509_chain_and_sig(
        &bundle.cpu_chain,
        pinned_cpu_root_der,
        cpu_crl,
        now_unix_secs,
        &cpu_payload,
        cpu_quote_sig_hex,
    )?;

    // 2. GPU TEE X.509 3-tier chain + SPDM/CC report signature (same nonce!)
    let gpu_payload = enclavex_gpu_payload(
        gpu_tee_model,
        *gpu_cc_mode_enabled,
        gpu_rim_hex,
        shared_session_nonce_hex,
    );
    verify_x509_chain_and_sig(
        &bundle.gpu_chain,
        pinned_gpu_root_der,
        gpu_crl,
        now_unix_secs,
        &gpu_payload,
        gpu_attest_sig_hex,
    )?;

    // 3. In-process TEE measurement binding CPU + GPU + Nonce
    let proc_payload = enclavex_proc_payload(
        process_enclave_measurement_hex,
        *guest_memory_dump_disabled,
        cpu_measurement_hex,
        gpu_rim_hex,
        shared_session_nonce_hex,
    );
    let proc_pub = hex_decode(&bundle.process_signer_pub_hex)?;
    let proc_sig = hex_decode(process_tee_sig_hex)?;
    UnparsedPublicKey::new(&ED25519, &proc_pub)
        .verify(&proc_payload, &proc_sig)
        .map_err(|_| anyhow!("process_tee_signature_invalid"))?;
    Ok(())
}

fn generate_3tier_pki(
    org: &str,
    leaf_serial: u64,
) -> Result<(X509ThreeTierChain, Vec<u8>, Ed25519KeyPair)> {
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(3600);
    let na_ca = now + Duration::from_secs(365 * 86_400);
    let na_leaf = now + Duration::from_secs(30 * 86_400);

    let root_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let mut root_p = CertificateParams::new(Vec::new())?;
    root_p
        .distinguished_name
        .push(DnType::CommonName, format!("{org} Root CA"));
    root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_p.not_before = nb.into();
    root_p.not_after = na_ca.into();
    let root_cert = root_p.self_signed(&root_kp)?;

    let inter_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let mut inter_p = CertificateParams::new(Vec::new())?;
    inter_p
        .distinguished_name
        .push(DnType::CommonName, format!("{org} Intermediate CA"));
    inter_p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inter_p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    inter_p.not_before = nb.into();
    inter_p.not_after = na_ca.into();
    let inter_cert = inter_p.signed_by(&inter_kp, &root_cert, &root_kp)?;

    let leaf_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let mut leaf_p = CertificateParams::new(vec![format!("attest.{org}.local")])?;
    leaf_p
        .distinguished_name
        .push(DnType::CommonName, format!("{org} Attestation Leaf"));
    leaf_p.is_ca = IsCa::NoCa;
    leaf_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    leaf_p.serial_number = Some(SerialNumber::from(leaf_serial));
    leaf_p.not_before = nb.into();
    leaf_p.not_after = na_leaf.into();
    let leaf_cert = leaf_p.signed_by(&leaf_kp, &inter_cert, &inter_kp)?;

    let ring_kp = Ed25519KeyPair::from_pkcs8(leaf_kp.serialize_der().as_slice())
        .map_err(|_| anyhow!("ring ed25519 leaf parse failed"))?;

    let chain = X509ThreeTierChain {
        root_der_hex: hex_encode(root_cert.der().as_ref()),
        intermediate_der_hex: hex_encode(inter_cert.der().as_ref()),
        leaf_der_hex: hex_encode(leaf_cert.der().as_ref()),
        leaf_serial_hex: format!("{leaf_serial:016x}"),
    };
    Ok((chain, root_cert.der().as_ref().to_vec(), ring_kp))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArmCcaSuiteResult {
    pub valid_realm_token_verdict: String,
    pub debug_lifecycle_verdict: String,
    pub tampered_rim_verdict: String,
    pub tampered_rem_verdict: String,
    pub rpv_replay_mismatch_verdict: String,
    pub forged_rak_sig_verdict: String,
    pub forged_cpak_sig_verdict: String,
    pub all_passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnclaveXSuiteResult {
    pub valid_tier4_composite_verdict: String,
    pub gpu_cc_disabled_verdict: String,
    pub guest_dump_enabled_verdict: String,
    pub gpu_cert_crl_revoked_verdict: String,
    pub cross_machine_nonce_mismatch_verdict: String,
    pub tampered_process_tee_verdict: String,
    pub rogue_gpu_root_ca_verdict: String,
    pub forged_software_to_tier4_upgrade_verdict: String,
    pub all_passed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lv11Tier4AttestationReport {
    pub schema_version: String,
    pub verification_mode: String,
    pub trust_lattice_strict: bool,
    pub ranks: [u8; 5],
    pub arm_cca_fasco: ArmCcaSuiteResult,
    pub enclavex_cpu_gpu_tee: EnclaveXSuiteResult,
    pub all_passed: bool,
}

/// Run the full Lv 11 Tier-4 ARM CCA (*Fasco*) + CPU/GPU Composite TEE (*EnclaveX*)
/// offline cryptographic verification suite (15 cases: 2 positive + 13 negative controls).
pub fn verify_lv11_tier4_suite() -> Result<Lv11Tier4AttestationReport> {
    let rng = SystemRandom::new();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // === Part 1: ARM CCA (Fasco) ===
    let cpak_p = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("cpak keygen"))?;
    let cpak = Ed25519KeyPair::from_pkcs8(cpak_p.as_ref()).map_err(|_| anyhow!("cpak parse"))?;
    let rak_p = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("rak keygen"))?;
    let rak = Ed25519KeyPair::from_pkcs8(rak_p.as_ref()).map_err(|_| anyhow!("rak parse"))?;
    let rogue_p = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("rogue keygen"))?;
    let rogue = Ed25519KeyPair::from_pkcs8(rogue_p.as_ref()).map_err(|_| anyhow!("rogue parse"))?;

    let rim = sha256_hex(b"fasco-container-realm-initial-image-v1");
    let rems = [
        sha256_hex(b"rem0-oci-config"),
        sha256_hex(b"rem1-erofs-rootfs"),
        sha256_hex(b"rem2-policy-manifest"),
        sha256_hex(b"rem3-runtime-args"),
    ];
    let rpv = format!(
        "{}{}",
        sha256_hex(b"session-nonce-lv11-cca"),
        sha256_hex(b"workload-pubkey-binding")
    );
    let rak_pub_hex = hex_encode(rak.public_key().as_ref());

    let mut plat = ArmCcaPlatformToken {
        profile: "arm-cca-platform-v1".into(),
        implementation_id_hex: "aa".repeat(32),
        lifecycle_state: "secured".into(),
        challenge_hash_hex: sha256_hex(rak.public_key().as_ref()),
        cpak_pub_hex: hex_encode(cpak.public_key().as_ref()),
        signature_hex: String::new(),
    };
    plat.signature_hex = hex_encode(cpak.sign(&plat.canonical_payload()).as_ref());

    let realm_payload = arm_cca_realm_canonical_payload(
        &plat.digest_hex(),
        "secured",
        &rim,
        &rems,
        &rpv,
        &rak_pub_hex,
    );
    let realm_sig = hex_encode(rak.sign(&realm_payload).as_ref());

    let valid_cca = ArmCcaRealmBundle {
        platform_token: plat.clone(),
        rak_pub_hex: rak_pub_hex.clone(),
        realm_tier: AttestationTier::HardwareArmCcaRealm {
            platform_profile: "arm-cca-platform-v1".into(),
            lifecycle_state: "secured".into(),
            rim_sha256_hex: rim.clone(),
            rem_digests_hex: rems.clone(),
            rpv_hex: rpv.clone(),
            platform_token_sig_hex: plat.signature_hex.clone(),
            realm_token_sig_hex: realm_sig,
        },
    };

    let cpak_pub = cpak.public_key().as_ref();
    let v_cca_ok = verify_arm_cca_realm_bundle(&valid_cca, cpak_pub, &rim, &rems, &rpv).is_ok();

    let mut debug_cca = valid_cca.clone();
    debug_cca.platform_token.lifecycle_state = "debug".into();
    debug_cca.platform_token.signature_hex = hex_encode(
        cpak.sign(&debug_cca.platform_token.canonical_payload())
            .as_ref(),
    );
    if let AttestationTier::HardwareArmCcaRealm {
        lifecycle_state,
        platform_token_sig_hex,
        ..
    } = &mut debug_cca.realm_tier
    {
        *lifecycle_state = "debug".into();
        *platform_token_sig_hex = debug_cca.platform_token.signature_hex.clone();
    }
    let v_cca_debug = verify_arm_cca_realm_bundle(&debug_cca, cpak_pub, &rim, &rems, &rpv).is_err();

    let bad_rim = sha256_hex(b"tampered-rim");
    let v_cca_rim =
        verify_arm_cca_realm_bundle(&valid_cca, cpak_pub, &bad_rim, &rems, &rpv).is_err();

    let mut bad_rems = rems.clone();
    bad_rems[1] = sha256_hex(b"tampered-rootfs");
    let v_cca_rem =
        verify_arm_cca_realm_bundle(&valid_cca, cpak_pub, &rim, &bad_rems, &rpv).is_err();

    let bad_rpv = format!(
        "{}{}",
        sha256_hex(b"replayed-nonce"),
        sha256_hex(b"workload-pubkey-binding")
    );
    let v_cca_rpv =
        verify_arm_cca_realm_bundle(&valid_cca, cpak_pub, &rim, &rems, &bad_rpv).is_err();

    let mut bad_rak_cca = valid_cca.clone();
    if let AttestationTier::HardwareArmCcaRealm {
        realm_token_sig_hex,
        ..
    } = &mut bad_rak_cca.realm_tier
    {
        *realm_token_sig_hex = hex_encode(rogue.sign(&realm_payload).as_ref());
    }
    let v_cca_rak = verify_arm_cca_realm_bundle(&bad_rak_cca, cpak_pub, &rim, &rems, &rpv).is_err();

    let mut bad_cpak_cca = valid_cca.clone();
    bad_cpak_cca.platform_token.signature_hex = hex_encode(
        rogue
            .sign(&bad_cpak_cca.platform_token.canonical_payload())
            .as_ref(),
    );
    if let AttestationTier::HardwareArmCcaRealm {
        platform_token_sig_hex,
        ..
    } = &mut bad_cpak_cca.realm_tier
    {
        *platform_token_sig_hex = bad_cpak_cca.platform_token.signature_hex.clone();
    }
    let v_cca_cpak =
        verify_arm_cca_realm_bundle(&bad_cpak_cca, cpak_pub, &rim, &rems, &rpv).is_err();

    let arm_cca_fasco = ArmCcaSuiteResult {
        valid_realm_token_verdict: if v_cca_ok { "PASS" } else { "FAIL" }.into(),
        debug_lifecycle_verdict: if v_cca_debug { "FAIL" } else { "PASS" }.into(),
        tampered_rim_verdict: if v_cca_rim { "FAIL" } else { "PASS" }.into(),
        tampered_rem_verdict: if v_cca_rem { "FAIL" } else { "PASS" }.into(),
        rpv_replay_mismatch_verdict: if v_cca_rpv { "FAIL" } else { "PASS" }.into(),
        forged_rak_sig_verdict: if v_cca_rak { "FAIL" } else { "PASS" }.into(),
        forged_cpak_sig_verdict: if v_cca_cpak { "FAIL" } else { "PASS" }.into(),
        all_passed: v_cca_ok
            && v_cca_debug
            && v_cca_rim
            && v_cca_rem
            && v_cca_rpv
            && v_cca_rak
            && v_cca_cpak,
    };

    // === Part 2: EnclaveX CPU + GPU + In-Process Composite TEE (Tier 4) ===
    let (cpu_chain, cpu_root, cpu_kp) = generate_3tier_pki("intel-tdx", 0x1001)?;
    let (gpu_chain, gpu_root, gpu_kp) = generate_3tier_pki("nvidia-h200-cc", 0x2002)?;
    let (rogue_gpu_chain, _rogue_root, rogue_gpu_kp) = generate_3tier_pki("rogue-gpu", 0x9999)?;

    let proc_p = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("proc keygen"))?;
    let proc_kp = Ed25519KeyPair::from_pkcs8(proc_p.as_ref()).map_err(|_| anyhow!("proc parse"))?;

    let cpu_meas = sha256_hex(b"tdx-mrtd-rtmr0-enclavex-v1");
    let gpu_rim = sha256_hex(b"nvidia-h200-cc-vbios-rim-v1");
    let proc_meas = sha256_hex(b"scone-process-enclave-llama3-guard");
    let nonce = sha256_hex(b"fresh-enclavex-session-challenge-lv11");

    let build_composite = |gpu_cc: bool,
                           dump_dis: bool,
                           g_chain: X509ThreeTierChain,
                           g_kp: &Ed25519KeyPair,
                           gpu_nonce: &str,
                           p_meas: &str|
     -> EnclaveXCompositeBundle {
        let c_sig = hex_encode(
            cpu_kp
                .sign(&enclavex_cpu_payload("intel_tdx", &cpu_meas, &nonce))
                .as_ref(),
        );
        let g_sig = hex_encode(
            g_kp.sign(&enclavex_gpu_payload(
                "nvidia_h200_cc",
                gpu_cc,
                &gpu_rim,
                gpu_nonce,
            ))
            .as_ref(),
        );
        let p_sig = hex_encode(
            proc_kp
                .sign(&enclavex_proc_payload(
                    p_meas, dump_dis, &cpu_meas, &gpu_rim, &nonce,
                ))
                .as_ref(),
        );
        EnclaveXCompositeBundle {
            cpu_chain: cpu_chain.clone(),
            gpu_chain: g_chain,
            process_signer_pub_hex: hex_encode(proc_kp.public_key().as_ref()),
            composite_tier: AttestationTier::HardwareCompositeTeeAttested {
                cpu_tee_technology: "intel_tdx".into(),
                cpu_measurement_hex: cpu_meas.clone(),
                gpu_tee_model: "nvidia_h200_cc".into(),
                gpu_cc_mode_enabled: gpu_cc,
                gpu_rim_hex: gpu_rim.clone(),
                process_enclave_measurement_hex: p_meas.to_owned(),
                guest_memory_dump_disabled: dump_dis,
                shared_session_nonce_hex: nonce.clone(),
                cpu_quote_sig_hex: c_sig,
                gpu_attest_sig_hex: g_sig,
                process_tee_sig_hex: p_sig,
            },
        }
    };

    let empty_crl = BTreeSet::new();
    let mut gpu_revoked_crl = BTreeSet::new();
    gpu_revoked_crl.insert(gpu_chain.leaf_serial_hex.clone());

    let valid_ex = build_composite(true, true, gpu_chain.clone(), &gpu_kp, &nonce, &proc_meas);
    let e_valid = verify_enclavex_composite_bundle(
        &valid_ex, &cpu_root, &gpu_root, &empty_crl, &empty_crl, &cpu_meas, &gpu_rim, &proc_meas,
        &nonce, now_unix,
    )
    .is_ok();

    let no_cc = build_composite(false, true, gpu_chain.clone(), &gpu_kp, &nonce, &proc_meas);
    let e_no_cc = verify_enclavex_composite_bundle(
        &no_cc, &cpu_root, &gpu_root, &empty_crl, &empty_crl, &cpu_meas, &gpu_rim, &proc_meas,
        &nonce, now_unix,
    )
    .is_err();

    let dump_on = build_composite(true, false, gpu_chain.clone(), &gpu_kp, &nonce, &proc_meas);
    let e_dump_on = verify_enclavex_composite_bundle(
        &dump_on, &cpu_root, &gpu_root, &empty_crl, &empty_crl, &cpu_meas, &gpu_rim, &proc_meas,
        &nonce, now_unix,
    )
    .is_err();

    let e_gpu_crl = verify_enclavex_composite_bundle(
        &valid_ex,
        &cpu_root,
        &gpu_root,
        &empty_crl,
        &gpu_revoked_crl,
        &cpu_meas,
        &gpu_rim,
        &proc_meas,
        &nonce,
        now_unix,
    )
    .is_err();

    let other_nonce = sha256_hex(b"other-machine-gpu-nonce");
    let split_machine = build_composite(
        true,
        true,
        gpu_chain.clone(),
        &gpu_kp,
        &other_nonce,
        &proc_meas,
    );
    let e_split = verify_enclavex_composite_bundle(
        &split_machine,
        &cpu_root,
        &gpu_root,
        &empty_crl,
        &empty_crl,
        &cpu_meas,
        &gpu_rim,
        &proc_meas,
        &nonce,
        now_unix,
    )
    .is_err();

    let bad_proc = build_composite(
        true,
        true,
        gpu_chain,
        &gpu_kp,
        &nonce,
        &sha256_hex(b"tampered-enclave"),
    );
    let e_bad_proc = verify_enclavex_composite_bundle(
        &bad_proc, &cpu_root, &gpu_root, &empty_crl, &empty_crl, &cpu_meas, &gpu_rim, &proc_meas,
        &nonce, now_unix,
    )
    .is_err();

    let rogue_gpu = build_composite(
        true,
        true,
        rogue_gpu_chain,
        &rogue_gpu_kp,
        &nonce,
        &proc_meas,
    );
    let e_rogue_gpu = verify_enclavex_composite_bundle(
        &rogue_gpu, &cpu_root, &gpu_root, &empty_crl, &empty_crl, &cpu_meas, &gpu_rim, &proc_meas,
        &nonce, now_unix,
    )
    .is_err();

    // Forged software -> Tier 4 upgrade rejected by canonical digest & tier verification.
    let sw_rep = crate::hw_attest::measure_current_host("mac-software-only");
    let forged_upgrade_rejected = {
        let mut fake = sw_rep.clone();
        fake.attestation = valid_ex.composite_tier.clone();
        HostMeasurementReport::compute_canonical_digest(&fake.host_label, &fake.attestation)
            != fake.canonical_digest_sha256
    };

    // Strict 5-variant trust lattice ordering: 1 < 2 < 3 == 3 < 4
    let r_sw = AttestationTier::SoftwareMeasuredHost {
        reason: "none".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        kernel_release: "7.3".into(),
        binary_sha256: "00".repeat(32),
    }
    .trust_rank();
    let r_tpm = AttestationTier::HardwareTpm2Measured {
        device_path: "/dev/tpmrm0".into(),
        manufacturer_id: "IFX".into(),
        firmware_version_hex: "0".into(),
        pcr_bank: "SHA-256".into(),
        pcr_indices: vec![0],
        pcr_digests_hex: Default::default(),
        pcr_aggregate_sha256: "00".repeat(32),
        hw_rng_verified: true,
    }
    .trust_rank();
    let r_cvm = AttestationTier::HardwareCvmAttested {
        cvm_technology: "intel_tdx".into(),
        measurement_hex: "00".repeat(32),
        report_data_nonce_hex: "00".repeat(32),
        platform_cert_chain_sha256: "00".repeat(32),
        debug_disabled: true,
        quote_signature_hex: "00".repeat(64),
    }
    .trust_rank();
    let r_cca = valid_cca.realm_tier.trust_rank();
    let r_ex = valid_ex.composite_tier.trust_rank();
    let trust_lattice_strict = r_sw == 1 && r_tpm == 2 && r_cvm == 3 && r_cca == 3 && r_ex == 4;

    let enclavex_cpu_gpu_tee = EnclaveXSuiteResult {
        valid_tier4_composite_verdict: if e_valid { "PASS" } else { "FAIL" }.into(),
        gpu_cc_disabled_verdict: if e_no_cc { "FAIL" } else { "PASS" }.into(),
        guest_dump_enabled_verdict: if e_dump_on { "FAIL" } else { "PASS" }.into(),
        gpu_cert_crl_revoked_verdict: if e_gpu_crl { "FAIL" } else { "PASS" }.into(),
        cross_machine_nonce_mismatch_verdict: if e_split { "FAIL" } else { "PASS" }.into(),
        tampered_process_tee_verdict: if e_bad_proc { "FAIL" } else { "PASS" }.into(),
        rogue_gpu_root_ca_verdict: if e_rogue_gpu { "FAIL" } else { "PASS" }.into(),
        forged_software_to_tier4_upgrade_verdict: if forged_upgrade_rejected {
            "FAIL"
        } else {
            "PASS"
        }
        .into(),
        all_passed: e_valid
            && e_no_cc
            && e_dump_on
            && e_gpu_crl
            && e_split
            && e_bad_proc
            && e_rogue_gpu
            && forged_upgrade_rejected,
    };

    let all_passed =
        trust_lattice_strict && arm_cca_fasco.all_passed && enclavex_cpu_gpu_tee.all_passed;

    Ok(Lv11Tier4AttestationReport {
        schema_version: "lv11-tier4-cca-enclavex-v1".into(),
        verification_mode: "offline_cryptographic_protocol_vectors".into(),
        trust_lattice_strict,
        ranks: [r_sw, r_tpm, r_cvm, r_cca, r_ex],
        arm_cca_fasco,
        enclavex_cpu_gpu_tee,
        all_passed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lv11_tier4_arm_cca_and_enclavex_suite_passes_all_15_cases() {
        let rep = verify_lv11_tier4_suite().expect("lv11 tier4 suite");
        assert!(rep.all_passed, "{rep:#?}");
        assert_eq!(rep.ranks, [1, 2, 3, 3, 4]);
    }
}
