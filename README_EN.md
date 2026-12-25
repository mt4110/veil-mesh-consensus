# veil-mesh-consensus (Revived 2026-12-25 — Pure Rust)

> [!NOTE]
> **Unarchived and revived on December 25, 2026 as the core mTLS QUIC + BFT + Aya eBPF engine for Veil Phase 2 (Lv 6).**  
> This repository remains an active research and verification codebase; do not deploy unverified configurations into production.

## Why development resumed (2026-12-25)

In October 2026, development was paused because deploying a standalone autonomous BAN mesh across general managed clouds incurred kernel/NIC/driver overhead that was not justified for a single-purpose tool.

In December 2026, Veil Phase 1 (`veil-arena v0.7.0`, `veil-warden v0.2.0`, `veil-tell v0.7.1`, Lv 1–5) validated deterministic single-host Linux multi-layer defense under fault injection. That validation exposed the exact next research frontier:

1. **Breaking single-host `root` compromise and the Zero-Trust signing paradox**: Running all `3f+1` BFT validators on a single host's loopback allows a single host-`root` adversary to seize all keys. Defeating control-plane CA single points of failure (split-view) and Endpoint-Substitution Relay (ESR) across **physically separated hosts, isolated VMs, and Kubernetes Pods** requires real cross-host **mTLS QUIC + `3f+1` BFT consensus**.
2. **Kernel enforcement for QUIC (`UDP/443`) and covert channels**: TCP-only eBPF leaves UDP/443 and DNS exfiltration open, making **Linux eBPF (`aya`)** paired with strict mTLS QUIC boundaries essential.

Because this repository already implements **`quinn` + `rustls` (offline-CA mTLS with config-digest-bound SAN verification in `node_tls.rs` and `quic_mtls.rs`), two-phase BFT `QuorumCertificate`, WAL persistence, and `aya` Linux eBPF**, it was unarchived to serve as the Phase 2 core engine.

### Phase 0 revival milestone (Pure Rust, zero Python)

- Removed all Python files and runtime invocations (`0` `.py` files across the repository; replaced `python3` UDP flood spawning in `veil-node/src/tui.rs` with native Rust `--rogue-udp-flood`).
- Consolidated offline TLS PKI provisioning and preflight checks, WAL startup/lock/recovery checks, 4-node mTLS QUIC + BFT acceptance checks, isolated vendored rebuild orchestration, and USTAR package / namespace / `nft-boundary` contract verification into the new pure-Rust workspace crate **`veil-tools`**.
- Next milestones (M1+): explicit 0-RTT rejection, active BSISA QUIC defense verification, and heterogeneous 4-host (`x86_64` + `aarch64`) mTLS QUIC BFT validation.

Historical October 2026 closure records remain preserved in [docs/history/local-final/README_EN.md](docs/history/local-final/README_EN.md) and [docs/PROJECT_CLOSURE.md](docs/PROJECT_CLOSURE.md).

---

## 🛡️ veil-mesh-consensus

[![CI Checks](https://github.com/mt4110/veil-mesh-consensus/actions/workflows/ci.yml/badge.svg)](https://github.com/mt4110/veil-mesh-consensus/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/mt4110/veil-mesh-consensus)](https://github.com/mt4110/veil-mesh-consensus/releases)

CI badges and release numbers are historical entry points; they do not establish a real-kernel run or production acceptance.

[日本語 (Main)](README.md) · [🧭 Historical Design & Ended Roadmap](docs/V1_ARCHITECTURE_AND_ROADMAP.md) · [📋 Historical Review & Incomplete Proposals](docs/FEASIBILITY_REVIEW_AND_V1_DESIGN.md) · [☁️ Historical Cloud/Edge Proposals (Deployment and Integration Unverified)](docs/CLOUD_DEPLOYMENT_GUIDE.md) · [🧪 Scenario Tests & Limitations](docs/CONSENSUS_AND_EBPF_PROOF.md) · [🔒 Security](SECURITY.md) · [🤝 Contributing](CONTRIBUTING.md)

An experimental prototype containing a signed consensus state machine, mTLS QUIC, IPv4 XDP and a TUI. Component implementations and scenario tests do not establish an operational defense mesh that tolerates compromised servers.

![Historical TUI experiment diagram; not a defense or zero-leakage guarantee](./assets/extermination-flow.svg)

---

## 🎬 Historical Isolated-veth and TUI Demo

<!-- rgc:start -->
![Historical isolated-veth and single-process TUI demo](./assets/demo.gif)
<!-- rgc:end -->

The TUI uses four state machines and demo keys in one process. This is not evidence of four independent hosts, automatic attack detection, production acceptance or general BFT safety.

- `[a]` starts a test-owned process: UDP generation in the dedicated Linux namespace, otherwise `sleep`. A roughly 1 ms wait is a program setting, not a measured 1,000 pkt/s rate.
- `[b]` injects a forged RPC into the state machines. It does not establish real-world attack detection.
- `[x]` drives the in-process consensus demonstration, bridge updates where connected, dummy-buffer clearing and termination of a test-owned process. Actual kernel effects must be checked independently. No application-secret erasure or host-wide protection was demonstrated.

---

## 🛡️ Implementation, Test Scope and Unmet Conditions

See the [public-code validation status](docs/VALIDATION_STATUS.md) and [scenario-test guide](docs/CONSENSUS_AND_EBPF_PROOF.md) (Japanese). `proof_*` names do not constitute mathematical proofs of BFT safety.

| Area | Present in public code | Limit |
| --- | --- | --- |
| Signatures, QC, prefix hashes | Validation functions and selected regression cases | No general BFT, input-truth or false-positive guarantee |
| mTLS, shared PKI, WAL | Read/write paths and scenario tests | Secure key distribution, durability before every response and independent-host operation remain unaccepted |
| View-Change | TimeoutVote/TC state-machine functions and explicitly driven tests | No completed automatic timeout/censorship runtime or complete two-phase-QC BFT |
| TTL, emergency bypass, metrics | User-space functions and tests | No kernel expiry guarantee, kernel bypass operation, recovery CLI or HTTP exporter |
| XDP | Exact source-IPv4 HASH map; historical isolated-veth evidence | No IPv6/CIDR, kernel TTL, all-NIC support or rebuilt-object/source identity guarantee |
| LSM and secret clearing | Rust hook, optional attachment path and dummy-buffer clearing | No demonstrated application-secret erasure, PHP/host protection or zero leakage |
| Guardrails | Exact IPv4 and selected bounds checks | No automatic protection of all management networks, peers or gateways |

Root-compromised hosts, quorum-key compromise and upstream bandwidth saturation remain outside protection. Source spoofing, NAT and shared proxies can cause incorrect blocking. Consensus cannot make a detector's input true.

Warden, Blackhole, veil-rs, Arena, WAF and Nginx integrations were historical ideas; an accepted end-to-end detection→consensus→enforcement→audit integration was not confirmed. Another project's evidence is not evidence for this mesh.

---

## 🧪 Scenario Tests and Historical Check Scripts

`proof_1`–`proof_14` and regression cases cover different scopes: state machines, loopback QUIC in one process, mocks and a conditional Linux-veth test. They do not establish general safety.

```bash
# Historical development checks; inspect skipped and conditional checks separately
bash scripts/check.sh

# Dedicated historical host only; can change remote network and tracing state
bash scripts/deploy-pi-node.sh test

# Saves cargo output and a fixed-format summary
bash scripts/arena-smoke.sh
```

`proof_7` returns `Ok(())` when prerequisites are missing or attachment fails. Green CI or the smoke script's PASS summary does not establish a real-kernel run. `check.sh` omits ShellCheck when it cannot find it. This documentation audit did not rerun product or live-kernel tests. Nix MicroVM configurations and old commands likewise do not establish a working two-VM defense mesh.

---

## ☁️ Cloud & Edge Deployment Matrix (AWS / GCP / Azure / Cloudflare / Vercel)

The AWS/GCP measurements below concern a later local `veil-local-ban` implementation, not the public main defense mesh. Provider XDP capability alone does not establish successful deployment. See the [public AWS/GCP trial summary](docs/review/2026-10-27-CLOUD-VALIDATION-SUMMARY.md) (Japanese). The [historical deployment guide](docs/CLOUD_DEPLOYMENT_GUIDE.md) describes proposed configurations, not validated deployment procedures.

| Platform | Deployment / integration validation | Trial result / historical proposal | Historical guide |
| :--- | :---: | :--- | :--- |
| **AWS** (EC2 / EKS) | **Real-NIC attachment failed in the local EC2 trial** | Isolated XDP passed; ENA rejected attachment at MTU 9001. EKS and other configurations unverified | [AWS Historical Proposal](docs/CLOUD_DEPLOYMENT_GUIDE.md#3-aws-amazon-ec2--vpc-への実践導入手順) |
| **GCP** (Compute Engine / GKE) | **Real-NIC attachment failed in the local Compute Engine trial** | Isolated XDP passed; VirtIO-Net at MTU 1460 returned EINVAL. gVNIC, GKE and other configurations unverified | [GCP Historical Proposal](docs/CLOUD_DEPLOYMENT_GUIDE.md#4-gcp-google-compute-engine--vpc-への実践導入手順) |
| **Microsoft Azure** (Azure VM / AKS) | **Unverified** | Deployment of this implementation, including MANA / Accelerated Networking, has not been validated | [Azure Historical Proposal](docs/CLOUD_DEPLOYMENT_GUIDE.md#5-microsoft-azure-azure-virtual-machines--vnet-への実践導入手順) |
| **Cloudflare** (WAF / Workers) | **Integration unverified** | Historical proposal; API block synchronization and origin-protection integration implementation and acceptance records have not been confirmed | [Cloudflare Historical Proposal](docs/CLOUD_DEPLOYMENT_GUIDE.md#6-cloudflare--vercel-を使う場合のハイブリッド実践構成) |
| **Vercel** (Next.js / Edge) | **Integration unverified** | Historical separate-Linux-backend proposal; integration implementation and acceptance records have not been confirmed | [Vercel Historical Proposal](docs/CLOUD_DEPLOYMENT_GUIDE.md#6-cloudflare--vercel-を使う場合のハイブリッド実践構成) |
