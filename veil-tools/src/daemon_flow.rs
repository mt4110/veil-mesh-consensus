//! Pure-Rust port of `scripts/daemon-flow-check.py`:
//! 4-node black-box mTLS QUIC + BFT acceptance harness (zero Python).

use crate::pki::{self, create_dir_exclusive, is_lower_hex, sha256_hex};
use anyhow::{bail, ensure, Context, Result};
#[cfg(target_os = "linux")]
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const NAMES: [&str; 4] = ["a", "b", "c", "d"];
const SOURCE_IP: &str = "10.99.0.66";
const SERVICE_PORTS: [u16; 2] = [18443, 18444];

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn run_cmd(program: &Path, args: &[String]) -> Result<(bool, String, String)> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to execute {}", program.display()))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_prog(program: &str, args: &[&str]) -> Result<(bool, String, String)> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to execute {program}"))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn parse_kv(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn extract_hex_after_prefix(stdout: &str, prefix: &str) -> Result<String> {
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if is_lower_hex(trimmed, 64) {
                return Ok(trimmed.to_string());
            }
        }
    }
    bail!("missing 64-hex token after prefix '{prefix}'")
}

fn extract_u64_token(stdout: &str, key: &str) -> Result<u64> {
    let needle = format!("{key}=");
    for token in stdout.split_whitespace() {
        if let Some(val) = token.strip_prefix(&needle) {
            return val.parse::<u64>().context("invalid u64 token");
        }
    }
    bail!("missing token '{needle}' in stdout")
}

fn stop_child(mut child: Child) {
    #[cfg(unix)]
    unsafe {
        let pid = child.id() as libc::pid_t;
        libc::kill(pid, libc::SIGCONT);
        libc::kill(pid, libc::SIGINT);
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(target_os = "linux")]
pub fn send_raw_frame_on_iface(iface: &str, hex_frame: &str) -> Result<()> {
    ensure!(
        hex_frame.len().is_multiple_of(2),
        "hex frame must have even length"
    );
    let mut frame = Vec::with_capacity(hex_frame.len() / 2);
    for i in (0..hex_frame.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex_frame[i..i + 2], 16)?;
        frame.push(byte);
    }
    unsafe {
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        );
        ensure!(fd >= 0, "AF_PACKET socket failed");
        let c_iface = std::ffi::CString::new(iface)?;
        let ifindex = libc::if_nametoindex(c_iface.as_ptr());
        if ifindex == 0 {
            libc::close(fd);
            bail!("unknown interface: {iface}");
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = ifindex as i32;
        let rc = libc::bind(
            fd,
            (&sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
        if rc != 0 {
            libc::close(fd);
            bail!("AF_PACKET bind failed on {iface}");
        }
        let sent = libc::send(fd, frame.as_ptr().cast(), frame.len(), 0);
        libc::close(fd);
        ensure!(sent == frame.len() as isize, "raw frame send incomplete");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn send_raw_frame_on_iface(_iface: &str, _hex_frame: &str) -> Result<()> {
    bail!("send-raw-frame requires Linux AF_PACKET")
}

#[cfg(target_os = "linux")]
fn internet_checksum(data: &[u8]) -> u16 {
    let mut total: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        total += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        total += u32::from(u16::from_be_bytes([data[i], 0]));
    }
    while (total >> 16) != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

#[cfg(target_os = "linux")]
fn probe_veth_ingress(
    protocol: &str,
    outside: bool,
    destination: &str,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
) -> Result<bool> {
    let port = SERVICE_PORTS[usize::from(outside)];
    let mut nonce = [0u8; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    let src_ip: std::net::Ipv4Addr = SOURCE_IP.parse()?;
    let dst_ip: std::net::Ipv4Addr = destination.parse()?;
    let proto_num: u8 = if protocol == "udp" { 17 } else { 6 };

    let segment = if protocol == "udp" {
        let mut seg = Vec::with_capacity(8 + nonce.len());
        seg.extend_from_slice(&49123u16.to_be_bytes());
        seg.extend_from_slice(&port.to_be_bytes());
        seg.extend_from_slice(&((8 + nonce.len()) as u16).to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes());
        seg.extend_from_slice(&nonce);
        seg
    } else {
        let mut seg = Vec::with_capacity(20 + nonce.len());
        seg.extend_from_slice(&49123u16.to_be_bytes());
        seg.extend_from_slice(&port.to_be_bytes());
        seg.extend_from_slice(&1u32.to_be_bytes());
        seg.extend_from_slice(&0u32.to_be_bytes());
        seg.push(0x50);
        seg.push(2);
        seg.extend_from_slice(&4096u16.to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes());
        seg.extend_from_slice(&nonce);
        let mut pseudo = Vec::with_capacity(12 + seg.len());
        pseudo.extend_from_slice(&src_ip.octets());
        pseudo.extend_from_slice(&dst_ip.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&seg);
        let cksum = internet_checksum(&pseudo);
        seg[16..18].copy_from_slice(&cksum.to_be_bytes());
        seg
    };

    let mut hdr = Vec::with_capacity(20);
    hdr.push(0x45);
    hdr.push(0);
    hdr.extend_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
    hdr.extend_from_slice(&123u16.to_be_bytes());
    hdr.extend_from_slice(&0u16.to_be_bytes());
    hdr.push(64);
    hdr.push(proto_num);
    hdr.extend_from_slice(&0u16.to_be_bytes());
    hdr.extend_from_slice(&src_ip.octets());
    hdr.extend_from_slice(&dst_ip.octets());
    let hdr_cksum = internet_checksum(&hdr);
    hdr[10..12].copy_from_slice(&hdr_cksum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + hdr.len() + segment.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(&segment);

    let frame_hex: String = frame.iter().map(|b| format!("{b:02x}")).collect();
    let self_exe = std::env::current_exe()?;

    unsafe {
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        );
        ensure!(fd >= 0, "capture AF_PACKET socket failed");
        let c_iface = std::ffi::CString::new("veth-victim")?;
        let ifindex = libc::if_nametoindex(c_iface.as_ptr());
        if ifindex == 0 {
            libc::close(fd);
            bail!("missing veth-victim");
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = ifindex as i32;
        if libc::bind(
            fd,
            (&sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        ) != 0
        {
            libc::close(fd);
            bail!("bind capture socket failed");
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );

        let (ok, _, err) = run_prog(
            "ip",
            &[
                "netns",
                "exec",
                "ns-veil-rogue",
                self_exe.to_str().context("non-UTF-8 exe path")?,
                "send-raw-frame",
                "--iface",
                "veth-rogue",
                "--hex",
                &frame_hex,
            ],
        )?;
        if !ok {
            libc::close(fd);
            bail!("packet injection failed: {err}");
        }

        let end = Instant::now() + Duration::from_millis(400);
        let mut buf = [0u8; 2048];
        while Instant::now() < end {
            let n = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0);
            if n > 0 && &buf[..n as usize] == frame.as_slice() {
                libc::close(fd);
                return Ok(true);
            }
        }
        libc::close(fd);
    }
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
fn probe_veth_ingress(
    _protocol: &str,
    _outside: bool,
    _destination: &str,
    _src_mac: [u8; 6],
    _dst_mac: [u8; 6],
) -> Result<bool> {
    bail!("--xdp packet probing requires Linux")
}

#[cfg(target_os = "linux")]
fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    ensure!(parts.len() == 6, "invalid MAC: {s}");
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16)?;
    }
    Ok(mac)
}

struct Receipt {
    index: u64,
    hash: String,
    deadline: u64,
    approval: PathBuf,
    request_id: String,
}

/// Pure-Rust 4-node black-box mTLS QUIC + BFT acceptance harness.
pub fn run_daemon_flow_check(
    binary: &Path,
    output_dir: &Path,
    xdp: Option<&Path>,
    checkpoints: bool,
) -> Result<serde_json::Value> {
    let binary = fs::canonicalize(binary)
        .with_context(|| format!("binary not found: {}", binary.display()))?;
    create_dir_exclusive(output_dir)?;
    let root = fs::canonicalize(output_dir)?;

    let mut phases: Vec<serde_json::Value> = Vec::new();
    let mut children: BTreeMap<String, Child> = BTreeMap::new();
    let mut controls: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut generations: BTreeMap<String, u32> = BTreeMap::new();
    let mut tls_dirs: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut tls_names: BTreeMap<String, String> = BTreeMap::new();
    let mut addresses: BTreeMap<String, String> = BTreeMap::new();
    let mut reserved_sockets: Vec<UdpSocket> = Vec::new();
    let mut approval_number: u64 = 0;

    let mut src_mac = [0u8; 6];
    let mut dst_mac = [0u8; 6];
    let _ = (&mut src_mac, &mut dst_mac);

    let no_xdp_attachment = || -> Result<bool> {
        let (ok, stdout, _) = run_prog("ip", &["-details", "link", "show", "veth-victim"])?;
        ensure!(ok, "isolated veth fixture missing");
        Ok(!stdout.contains("prog/xdp"))
    };

    let outcome: Result<serde_json::Value> = (|| {
        if let Some(_xdp_obj) = xdp {
            #[cfg(target_os = "linux")]
            {
                ensure!(unsafe { libc::geteuid() } == 0, "--xdp requires root");
                ensure!(
                    no_xdp_attachment()?,
                    "fixture already has XDP; refusing replacement"
                );
                let (_, host_json, _) = run_prog("ip", &["-j", "link", "show", "veth-victim"])?;
                let host_links: serde_json::Value = serde_json::from_str(&host_json)?;
                let dst_s = host_links[0]["address"]
                    .as_str()
                    .context("missing veth-victim MAC")?;
                dst_mac = parse_mac(dst_s)?;

                let (_, peer_json, _) = run_prog(
                    "ip",
                    &["-n", "ns-veil-rogue", "-j", "address", "show", "veth-rogue"],
                )?;
                let peer_links: serde_json::Value = serde_json::from_str(&peer_json)?;
                let src_s = peer_links[0]["address"]
                    .as_str()
                    .context("missing veth-rogue MAC")?;
                src_mac = parse_mac(src_s)?;

                ensure!(
                    probe_veth_ingress("udp", false, "10.99.0.1", src_mac, dst_mac)?
                        && probe_veth_ingress("tcp", false, "10.99.0.1", src_mac, dst_mac)?,
                    "baseline fixture TCP/UDP ingress failed"
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                bail!("--xdp requires Linux");
            }
        }

        let operator_key = root.join("operator.pk8");
        let (ok, op_out, op_err) = run_cmd(
            &binary,
            &[
                "--init-approver".into(),
                "--approval-key-file".into(),
                operator_key.display().to_string(),
            ],
        )?;
        ensure!(ok, "operator provisioning failed: {op_err}");
        let operator_public = extract_hex_after_prefix(&op_out, "approver ")?;
        let profile = vec![
            "--approval-public-key".to_string(),
            operator_public,
            "--scope".to_string(),
            format!("10.99.0.1/tcp/{}", SERVICE_PORTS[0]),
            "--scope".to_string(),
            format!("10.99.0.1/udp/{}", SERVICE_PORTS[0]),
        ];

        let mut members: Vec<String> = Vec::new();
        for name in NAMES {
            let (ok, out, err) = run_cmd(
                &binary,
                &[
                    "--init-key".into(),
                    "--node-id".into(),
                    name.into(),
                    "--key-file".into(),
                    root.join(format!("{name}.pk8")).display().to_string(),
                ],
            )?;
            ensure!(ok, "key provisioning failed for {name}: {err}");
            let pubkey = extract_hex_after_prefix(&out, &format!("{name} "))?;
            let sock = UdpSocket::bind("127.0.0.1:0")?;
            let addr = format!("127.0.0.1:{}", sock.local_addr()?.port());
            reserved_sockets.push(sock);
            addresses.insert(name.to_string(), addr.clone());
            members.push("--member".into());
            members.push(format!("{name}@{addr}={pubkey}"));
        }

        pki::init_ca(&root.join("offline-ca"), 365)?;
        let mut cert_hashes: BTreeMap<String, String> = BTreeMap::new();
        for name in NAMES {
            let mut name_args = vec![
                "--node-id".into(),
                name.into(),
                "--listen".into(),
                addresses[name].clone(),
                "--cluster-id".into(),
                "daemon-flow-fixture".into(),
                "--config-epoch".into(),
                "1".into(),
                "--print-tls-name".into(),
            ];
            name_args.extend(members.clone());
            name_args.extend(profile.clone());
            let (ok, out, err) = run_cmd(&binary, &name_args)?;
            ensure!(ok, "TLS name failed for {name}: {err}");
            let tname = out.trim().to_string();
            tls_names.insert(name.to_string(), tname.clone());

            let req_dir = root.join(format!("{name}-request"));
            let iss_dir = root.join(format!("{name}-issued"));
            let t_dir = root.join(format!("{name}-tls"));
            pki::request(&req_dir)?;
            pki::issue(
                &root.join("offline-ca"),
                &req_dir.join("node.csr.der"),
                &tname,
                &iss_dir,
                30,
            )?;
            pki::bundle(&req_dir, &iss_dir, &iss_dir.join("revoked.txt"), &t_dir)?;
            let bundle_names: BTreeSet<String> = fs::read_dir(&t_dir)?
                .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
                .collect::<Result<_>>()?;
            let expected_bundle: BTreeSet<String> = [
                "node.key.der",
                "node.cert.der",
                "ca.cert.der",
                "revoked.txt",
            ]
            .into_iter()
            .map(String::from)
            .collect();
            ensure!(
                bundle_names == expected_bundle,
                "daemon bundle contains extra material"
            );
            cert_hashes.insert(
                name.to_string(),
                sha256_hex(&fs::read(t_dir.join("node.cert.der"))?),
            );
            tls_dirs.insert(name.to_string(), t_dir);

            let mut init_state_args = vec![
                "--init-state".into(),
                "--node-id".into(),
                name.into(),
                "--listen".into(),
                addresses[name].clone(),
                "--cluster-id".into(),
                "daemon-flow-fixture".into(),
                "--config-epoch".into(),
                "1".into(),
                "--key-file".into(),
                root.join(format!("{name}.pk8")).display().to_string(),
                "--wal-file".into(),
                root.join(format!("{name}.wal")).display().to_string(),
            ];
            init_state_args.extend(members.clone());
            init_state_args.extend(profile.clone());
            let (ok, _, err) = run_cmd(&binary, &init_state_args)?;
            ensure!(ok, "initial state failed for {name}: {err}");
        }
        ensure!(
            cert_hashes.values().collect::<BTreeSet<_>>().len() == 4,
            "TLS certificates are not distinct"
        );

        drop(reserved_sockets);

        let start_node = |name: &str,
                          generations: &mut BTreeMap<String, u32>,
                          controls: &mut BTreeMap<String, PathBuf>,
                          tls_dirs: &BTreeMap<String, PathBuf>,
                          children: &mut BTreeMap<String, Child>|
         -> Result<()> {
            let gen = generations.get(name).copied().unwrap_or(0) + 1;
            generations.insert(name.to_string(), gen);
            let sock = root.join(format!("{name}-{gen}.sock"));
            controls.insert(name.to_string(), sock.clone());
            let mut argv = vec![
                "--node-id".into(),
                name.into(),
                "--listen".into(),
                addresses[name].clone(),
                "--cluster-id".into(),
                "daemon-flow-fixture".into(),
                "--config-epoch".into(),
                "1".into(),
                "--cluster-dir".into(),
                root.join("state").display().to_string(),
                "--tls-dir".into(),
                tls_dirs[name].display().to_string(),
                "--key-file".into(),
                root.join(format!("{name}.pk8")).display().to_string(),
                "--wal-file".into(),
                root.join(format!("{name}.wal")).display().to_string(),
                "--control-socket".into(),
                sock.display().to_string(),
            ];
            argv.extend(members.clone());
            argv.extend(profile.clone());
            if let Some(xdp_obj) = xdp {
                if name == "d" {
                    argv.extend([
                        "--iface".into(),
                        "veth-victim".into(),
                        "--ebpf-obj".into(),
                        fs::canonicalize(xdp_obj)?.display().to_string(),
                    ]);
                }
            }
            let out = fs::File::create(root.join(format!("{name}-{gen}.stdout")))?;
            let err = fs::File::create(root.join(format!("{name}-{gen}.stderr")))?;
            let child = Command::new(&binary)
                .args(&argv)
                .stdin(Stdio::null())
                .stdout(Stdio::from(out))
                .stderr(Stdio::from(err))
                .spawn()?;
            children.insert(name.to_string(), child);
            Ok(())
        };

        let cli = |controls: &BTreeMap<String, PathBuf>, name: &str, extra: &[String]| {
            let mut argv = vec![
                "--control-socket".to_string(),
                controls[name].display().to_string(),
            ];
            argv.extend(extra.iter().cloned());
            run_cmd(&binary, &argv)
        };

        let status = |controls: &BTreeMap<String, PathBuf>,
                      name: &str,
                      index: Option<u64>|
         -> Result<BTreeMap<String, String>> {
            let mut argv = vec![
                "--status-local".to_string(),
                "--status-ip".to_string(),
                SOURCE_IP.to_string(),
            ];
            if let Some(idx) = index {
                argv.push("--entry-index".to_string());
                argv.push(idx.to_string());
            }
            let (ok, out, err) = cli(controls, name, &argv)?;
            ensure!(ok, "{name} status failed: {err}");
            Ok(parse_kv(&out))
        };

        for name in NAMES {
            start_node(
                name,
                &mut generations,
                &mut controls,
                &tls_dirs,
                &mut children,
            )?;
        }

        let wait_sockets = |names_list: &[&str],
                            controls: &BTreeMap<String, PathBuf>,
                            children: &mut BTreeMap<String, Child>|
         -> Result<()> {
            let until = Instant::now() + Duration::from_secs(20);
            while Instant::now() < until {
                for (n, c) in children.iter_mut() {
                    ensure!(c.try_wait()?.is_none(), "{n} unexpectedly exited");
                }
                if names_list.iter().all(|n| controls[*n].exists()) {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(100));
            }
            bail!("timed out waiting for control sockets")
        };

        let wait_elected = |active: &[&str],
                            controls: &BTreeMap<String, PathBuf>,
                            children: &mut BTreeMap<String, Child>|
         -> Result<String> {
            let until = Instant::now() + Duration::from_secs(20);
            while Instant::now() < until {
                for (n, c) in children.iter_mut() {
                    ensure!(c.try_wait()?.is_none(), "{n} unexpectedly exited");
                }
                let mut states = BTreeMap::new();
                for n in active {
                    states.insert(*n, status(controls, n, None)?);
                }
                let leaders: Vec<&str> = states
                    .iter()
                    .filter_map(|(n, s)| {
                        (s.get("role").map(String::as_str) == Some("Leader")).then_some(*n)
                    })
                    .collect();
                if leaders.len() == 1 {
                    let leader = leaders[0];
                    let ls = &states[leader];
                    let ci: u64 = ls
                        .get("commit_index")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let phase = ls.get("entry_phase").map(String::as_str).unwrap_or("");
                    let lterm = ls.get("term").map(String::as_str).unwrap_or("");
                    if ci > 0
                        && matches!(phase, "applied" | "compacted")
                        && states.values().all(|st| {
                            st.get("leader").map(String::as_str) == Some(leader)
                                && st.get("term").map(String::as_str) == Some(lterm)
                        })
                    {
                        return Ok(leader.to_string());
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
            bail!("timed out waiting for leader election")
        };

        let wait_applied = |active: &[&str],
                            receipt: &Receipt,
                            verdict: Option<&str>,
                            secs: u64,
                            controls: &BTreeMap<String, PathBuf>,
                            children: &mut BTreeMap<String, Child>|
         -> Result<()> {
            let until = Instant::now() + Duration::from_secs(secs);
            while Instant::now() < until {
                for (n, c) in children.iter_mut() {
                    ensure!(c.try_wait()?.is_none(), "{n} unexpectedly exited");
                }
                let mut ok_all = true;
                for n in active {
                    let s = status(controls, n, Some(receipt.index))?;
                    let phase = s.get("entry_phase").map(String::as_str).unwrap_or("");
                    let hash = s.get("entry_hash").map(String::as_str).unwrap_or("");
                    let last_applied: u64 = s
                        .get("last_applied")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let commit_idx: u64 = s
                        .get("commit_index")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let p_err = s.get("persistence_error").map(String::as_str).unwrap_or("");
                    let a_err = s.get("apply_error").map(String::as_str).unwrap_or("");
                    let mirror = s.get("policy_mirror").map(String::as_str).unwrap_or("");
                    if !(matches!(phase, "applied" | "compacted")
                        && hash == receipt.hash
                        && last_applied >= receipt.index
                        && commit_idx >= receipt.index
                        && p_err == "None"
                        && a_err == "None"
                        && verdict.is_none_or(|v| mirror == v))
                    {
                        ok_all = false;
                        break;
                    }
                }
                if ok_all {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(100));
            }
            bail!(
                "timed out waiting for applied receipt index={}",
                receipt.index
            )
        };

        wait_sockets(&NAMES, &controls, &mut children)?;
        let leader = wait_elected(&NAMES, &controls, &mut children)?;
        phases
            .push(serde_json::json!({"name": "startup_and_automatic_election", "leader": leader}));
        println!("startup_and_automatic_election: PASS");

        let follower = NAMES.iter().copied().find(|n| *n != leader).unwrap();
        let (ok, _, err) = cli(
            &controls,
            follower,
            &[
                "--ban-ip".into(),
                SOURCE_IP.into(),
                "--ttl-secs".into(),
                "8".into(),
            ],
        )?;
        ensure!(!ok && err.contains("not leader"), "follower accepted BAN");
        let before = status(&controls, &leader, None)?["last_log_index"].clone();
        let (ok, _, err) = cli(
            &controls,
            &leader,
            &[
                "--ban-ip".into(),
                SOURCE_IP.into(),
                "--ttl-secs".into(),
                "8".into(),
            ],
        )?;
        ensure!(
            !ok && err.to_lowercase().contains("approval"),
            "raw BAN accepted without operator approval"
        );
        ensure!(
            status(&controls, &leader, None)?["last_log_index"] == before,
            "rejected BAN changed log"
        );
        phases.push(serde_json::json!({"name": "follower_and_unapproved_input_rejected"}));
        println!("follower_and_unapproved_input_rejected: PASS");

        let make_approval = |name: &str,
                             ttl: u64,
                             unban: bool,
                             ip: &str,
                             approval_number: &mut u64,
                             controls: &BTreeMap<String, PathBuf>|
         -> Result<(PathBuf, u64)> {
            *approval_number += 1;
            let path = root.join(format!("approval-{approval_number}.bin"));
            let revision = status(controls, name, None)?["authorization_revision"].clone();
            let mut argv = vec![
                "--node-id".into(),
                name.into(),
                "--listen".into(),
                addresses[name].clone(),
                "--cluster-id".into(),
                "daemon-flow-fixture".into(),
                "--config-epoch".into(),
                "1".into(),
            ];
            argv.extend(members.clone());
            argv.extend(profile.clone());
            argv.extend([
                "--approval-key-file".into(),
                operator_key.display().to_string(),
                "--expected-policy-revision".into(),
                revision,
                "--approval-output".into(),
                path.display().to_string(),
                if unban {
                    "--approve-unban-ip".into()
                } else {
                    "--approve-ban-ip".into()
                },
                ip.into(),
            ]);
            if !unban {
                argv.extend(["--ttl-secs".into(), ttl.to_string()]);
            }
            let (ok, out, err) = run_cmd(&binary, &argv)?;
            ensure!(ok, "operator approval failed: {err}");
            let deadline = extract_u64_token(&out, "not_after_unix_ns")?;
            Ok((path, deadline))
        };

        // Protected loopback IP rejection
        let mut prot_args = vec![
            "--node-id".into(),
            leader.clone(),
            "--listen".into(),
            addresses[&leader].clone(),
            "--cluster-id".into(),
            "daemon-flow-fixture".into(),
            "--config-epoch".into(),
            "1".into(),
        ];
        prot_args.extend(members.clone());
        prot_args.extend(profile.clone());
        prot_args.extend([
            "--approval-key-file".into(),
            operator_key.display().to_string(),
            "--expected-policy-revision".into(),
            status(&controls, &leader, None)?["authorization_revision"].clone(),
            "--approval-output".into(),
            root.join("protected-rejected.bin").display().to_string(),
            "--approve-ban-ip".into(),
            "127.0.0.2".into(),
            "--ttl-secs".into(),
            "30".into(),
        ]);
        let (ok, _, err) = run_cmd(&binary, &prot_args)?;
        ensure!(
            !ok && err.to_lowercase().contains("loopback")
                && !root.join("protected-rejected.bin").exists(),
            "operator could approve protected loopback"
        );
        phases.push(serde_json::json!({"name": "protected_ip_rejected_even_with_operator_key"}));
        println!("protected_ip_rejected_even_with_operator_key: PASS");

        let submit_ban = |name: &str,
                          ttl: u64,
                          unban: bool,
                          approval_number: &mut u64,
                          controls: &BTreeMap<String, PathBuf>,
                          children: &mut BTreeMap<String, Child>|
         -> Result<Receipt> {
            let (path, deadline) =
                make_approval(name, ttl, unban, SOURCE_IP, approval_number, controls)?;
            let (ok, out, err) = cli(
                controls,
                name,
                &["--submit-approval".into(), path.display().to_string()],
            )?;
            ensure!(ok, "approval submission failed: {err}");
            let request_id = extract_hex_after_prefix(&out, "REQUESTED id=")?;
            let until = Instant::now() + Duration::from_secs(5);
            let mut entry_index = 0u64;
            while Instant::now() < until {
                for (n, c) in children.iter_mut() {
                    ensure!(c.try_wait()?.is_none(), "{n} unexpectedly exited");
                }
                let (ok, st_out, _) = cli(
                    controls,
                    name,
                    &[
                        "--status-local".into(),
                        "--request-id".into(),
                        request_id.clone(),
                    ],
                )?;
                ensure!(ok, "request status failed");
                let fields = parse_kv(&st_out);
                let idx: u64 = fields
                    .get("entry_index")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if idx > 0 {
                    entry_index = idx;
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            ensure!(entry_index > 0, "timed out waiting for approved op logged");
            let st = status(controls, name, Some(entry_index))?;
            Ok(Receipt {
                index: entry_index,
                hash: st["entry_hash"].clone(),
                deadline,
                approval: path,
                request_id,
            })
        };

        let sleep_past = |deadline_ns: u64| {
            let now = now_unix_ns();
            let extra_ns = deadline_ns.saturating_sub(now) + 200_000_000;
            thread::sleep(Duration::from_nanos(extra_ns));
        };

        // Phase: BAN commit, apply, expiry
        let receipt = submit_ban(
            &leader,
            8,
            false,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        wait_applied(&NAMES, &receipt, Some("Drop"), 5, &controls, &mut children)?;
        if xdp.is_some() {
            ensure!(
                !probe_veth_ingress("udp", false, "10.99.0.1", src_mac, dst_mac)?,
                "BAN did not drop fixture packet"
            );
            #[cfg(unix)]
            unsafe {
                libc::kill(children["d"].id() as libc::pid_t, libc::SIGSTOP);
            }
        }
        sleep_past(receipt.deadline);
        if xdp.is_some() {
            ensure!(
                probe_veth_ingress("udp", false, "10.99.0.1", src_mac, dst_mac)?,
                "expired BAN blocked while daemon SIGSTOP"
            );
            #[cfg(unix)]
            unsafe {
                libc::kill(children["d"].id() as libc::pid_t, libc::SIGCONT);
            }
        }
        wait_applied(&NAMES, &receipt, Some("Pass"), 20, &controls, &mut children)?;
        phases.push(serde_json::json!({"name": "ban_commit_apply_and_expiry"}));
        println!("ban_commit_apply_and_expiry: PASS");

        // Phase: follower witnessed request
        let current = wait_elected(&NAMES, &controls, &mut children)?;
        let witness = NAMES.iter().copied().find(|n| *n != current).unwrap();
        let requested = submit_ban(
            witness,
            8,
            false,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        wait_applied(
            &NAMES,
            &requested,
            Some("Drop"),
            5,
            &controls,
            &mut children,
        )?;
        sleep_past(requested.deadline);
        wait_applied(
            &NAMES,
            &requested,
            Some("Pass"),
            20,
            &controls,
            &mut children,
        )?;
        phases.push(serde_json::json!({"name": "follower_witnessed_request_commit_apply_expiry", "witness": witness, "request_id": requested.request_id}));
        println!("follower_witnessed_request_commit_apply_expiry: PASS");

        // Phase: leader stop, 3-of-4 re-election, WAL restart catch-up
        let old_leader = wait_elected(&NAMES, &controls, &mut children)?;
        let before_term: u64 = status(&controls, &old_leader, None)?["term"].parse()?;
        if let Some(ch) = children.remove(&old_leader) {
            stop_child(ch);
        }
        let remaining: Vec<&str> = NAMES.iter().copied().filter(|n| *n != old_leader).collect();
        let new_leader = wait_elected(&remaining, &controls, &mut children)?;
        let after_term: u64 = status(&controls, &new_leader, None)?["term"].parse()?;
        ensure!(
            new_leader != old_leader && after_term > before_term,
            "replacement election did not advance term"
        );
        let receipt2 = submit_ban(
            &new_leader,
            8,
            false,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        wait_applied(
            &remaining,
            &receipt2,
            Some("Drop"),
            5,
            &controls,
            &mut children,
        )?;
        start_node(
            &old_leader,
            &mut generations,
            &mut controls,
            &tls_dirs,
            &mut children,
        )?;
        wait_sockets(&[old_leader.as_str()], &controls, &mut children)?;
        wait_applied(&NAMES, &receipt2, Some("Drop"), 5, &controls, &mut children)?;
        phases.push(serde_json::json!({"name": "leader_stop_reelection_and_wal_restart", "old_leader": old_leader, "new_leader": new_leader}));
        println!("leader_stop_reelection_and_wal_restart: PASS");
        sleep_past(receipt2.deadline);
        wait_applied(
            &NAMES,
            &receipt2,
            Some("Pass"),
            20,
            &controls,
            &mut children,
        )?;

        // Phase: minority pending & expired catch-up
        let leader = {
            let until = Instant::now() + Duration::from_secs(20);
            let mut found = None;
            while Instant::now() < until {
                if let Ok(l) = wait_elected(&NAMES, &controls, &mut children) {
                    let mut ready = true;
                    for n in NAMES {
                        let s = status(&controls, n, None)?;
                        let retired: u64 = s
                            .get("retired_through_unix_ns")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        if !(retired >= receipt2.deadline
                            && s["last_log_index"] == s["commit_index"]
                            && s["commit_index"] == s["last_applied"])
                        {
                            ready = false;
                            break;
                        }
                    }
                    if ready {
                        found = Some(l);
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
            found.ok_or_else(|| {
                anyhow::anyhow!("timed out waiting for retirement before quorum loss")
            })?
        };
        let stopped: Vec<&str> = NAMES
            .iter()
            .copied()
            .filter(|n| *n != leader)
            .take(2)
            .collect();
        for n in &stopped {
            if let Some(ch) = children.remove(*n) {
                stop_child(ch);
            }
        }
        let active: Vec<&str> = NAMES
            .iter()
            .copied()
            .filter(|n| !stopped.contains(n))
            .collect();
        let prior_commit = status(&controls, &leader, None)?["commit_index"].clone();
        let pending = submit_ban(
            &leader,
            4,
            false,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        thread::sleep(Duration::from_millis(700));
        let minority = status(&controls, &leader, Some(pending.index))?;
        ensure!(
            minority["entry_phase"] == "pending" && minority["commit_index"] == prior_commit,
            "minority proposal falsely committed"
        );
        for n in &active {
            ensure!(
                status(&controls, n, None)?["policy_mirror"] == "Pass",
                "minority BAN applied"
            );
        }
        sleep_past(pending.deadline);
        for n in &stopped {
            start_node(n, &mut generations, &mut controls, &tls_dirs, &mut children)?;
        }
        wait_sockets(&NAMES, &controls, &mut children)?;
        let leader = wait_elected(&NAMES, &controls, &mut children)?;
        for n in NAMES {
            ensure!(
                status(&controls, n, None)?["policy_mirror"] == "Pass",
                "expired bare approval activated"
            );
        }
        ensure!(
            status(&controls, &leader, None)?["authorization_revision"]
                == minority["authorization_revision"],
            "expired unprepared op advanced revision"
        );
        phases.push(serde_json::json!({"name": "minority_pending_and_expired_catchup"}));
        println!("minority_pending_and_expired_catchup: PASS");

        // Phase: online node TLS rotation & distributed revocation
        let target = "a";
        let orig_key_hash = sha256_hex(&fs::read(root.join(format!("{target}.pk8")))?);
        let prior_commit: u64 = status(&controls, target, None)?["commit_index"].parse()?;
        let old_tls = tls_dirs[target].clone();
        pki::request(&root.join("a-request-rotated"))?;
        pki::issue(
            &root.join("offline-ca"),
            &root.join("a-request-rotated/node.csr.der"),
            &tls_names[target],
            &root.join("a-issued-rotated"),
            30,
        )?;
        pki::revoke(
            &old_tls.join("node.cert.der"),
            &old_tls.join("revoked.txt"),
            &root.join("revoked-next.txt"),
        )?;
        if let Some(ch) = children.remove(target) {
            stop_child(ch);
        }
        for name in NAMES {
            let req = if name == target {
                root.join("a-request-rotated")
            } else {
                root.join(format!("{name}-request"))
            };
            let iss = if name == target {
                root.join("a-issued-rotated")
            } else {
                root.join(format!("{name}-issued"))
            };
            let next_tls = root.join(format!("{name}-tls-next"));
            pki::bundle(&req, &iss, &root.join("revoked-next.txt"), &next_tls)?;
            tls_dirs.insert(name.to_string(), next_tls);
        }
        start_node(
            target,
            &mut generations,
            &mut controls,
            &tls_dirs,
            &mut children,
        )?;
        wait_sockets(&[target], &controls, &mut children)?;
        for name in NAMES {
            if name != target {
                if let Some(ch) = children.remove(name) {
                    stop_child(ch);
                }
                start_node(
                    name,
                    &mut generations,
                    &mut controls,
                    &tls_dirs,
                    &mut children,
                )?;
                wait_sockets(&[name], &controls, &mut children)?;
            }
        }
        let leader = wait_elected(&NAMES, &controls, &mut children)?;
        ensure!(
            sha256_hex(&fs::read(root.join(format!("{target}.pk8")))?) == orig_key_hash,
            "TLS rotation modified consensus key"
        );
        let target_commit: u64 = status(&controls, target, None)?["commit_index"].parse()?;
        ensure!(
            target_commit >= prior_commit,
            "TLS rotation lost committed WAL"
        );
        let rot_receipt = submit_ban(
            &leader,
            4,
            false,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        wait_applied(
            &NAMES,
            &rot_receipt,
            Some("Drop"),
            5,
            &controls,
            &mut children,
        )?;
        sleep_past(rot_receipt.deadline);
        wait_applied(
            &NAMES,
            &rot_receipt,
            Some("Pass"),
            20,
            &controls,
            &mut children,
        )?;
        phases.push(serde_json::json!({"name": "node_tls_rotation_and_distributed_revocation"}));
        println!("node_tls_rotation_and_distributed_revocation: PASS");

        // Phase: scoped auth, individual unban, replay & tamper rejection
        let leader = wait_elected(&NAMES, &controls, &mut children)?;
        let scoped = submit_ban(
            &leader,
            30,
            false,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        wait_applied(&NAMES, &scoped, Some("Drop"), 5, &controls, &mut children)?;
        let released = submit_ban(
            &leader,
            0,
            true,
            &mut approval_number,
            &controls,
            &mut children,
        )?;
        wait_applied(&NAMES, &released, Some("Pass"), 5, &controls, &mut children)?;
        let (ok, _, _) = cli(
            &controls,
            &leader,
            &[
                "--submit-approval".into(),
                scoped.approval.display().to_string(),
            ],
        )?;
        ensure!(!ok, "old BAN replay accepted");
        let (forged, _) = make_approval(
            &leader,
            30,
            false,
            SOURCE_IP,
            &mut approval_number,
            &controls,
        )?;
        let mut raw = fs::read(&forged)?;
        if let Some(last) = raw.last_mut() {
            *last ^= 1;
        }
        let damaged = root.join("tampered-approval.bin");
        fs::write(&damaged, &raw)?;
        let (ok, _, _) = cli(
            &controls,
            &leader,
            &["--submit-approval".into(), damaged.display().to_string()],
        )?;
        ensure!(!ok, "tampered approval accepted");
        phases
            .push(serde_json::json!({"name": "scoped_authorization_individual_unban_and_replay"}));
        println!("scoped_authorization_individual_unban_and_replay: PASS");

        if checkpoints {
            let leader = wait_elected(&NAMES, &controls, &mut children)?;
            let late = NAMES
                .iter()
                .copied()
                .find(|n| *n != leader && *n != "d")
                .unwrap();
            if let Some(ch) = children.remove(late) {
                stop_child(ch);
            }
            let active: Vec<&str> = NAMES.iter().copied().filter(|n| *n != late).collect();
            let init_idx: u64 = status(&controls, &leader, None)?["last_log_index"].parse()?;
            let target_height = ((init_idx / 32) + 2) * 32;
            let mut latest: Option<Receipt> = None;
            while status(&controls, &leader, None)?["last_log_index"].parse::<u64>()?
                < target_height
            {
                let r = submit_ban(
                    &leader,
                    8,
                    false,
                    &mut approval_number,
                    &controls,
                    &mut children,
                )?;
                wait_applied(&active, &r, Some("Drop"), 5, &controls, &mut children)?;
                latest = Some(r);
            }
            let latest = latest.ok_or_else(|| anyhow::anyhow!("checkpoint workload missing"))?;
            sleep_past(latest.deadline);
            start_node(
                late,
                &mut generations,
                &mut controls,
                &tls_dirs,
                &mut children,
            )?;
            wait_sockets(&[late], &controls, &mut children)?;
            let until = Instant::now() + Duration::from_secs(20);
            while Instant::now() < until {
                let h: u64 = status(&controls, late, None)?
                    .get("checkpoint_height")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if h == target_height {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            wait_applied(&NAMES, &latest, Some("Pass"), 20, &controls, &mut children)?;
            phases.push(serde_json::json!({
                "name": "stable_checkpoints_state_transfer_and_restart",
                "offline": late,
                "target_height": target_height,
            }));
            println!("stable_checkpoints_state_transfer_and_restart: PASS");
        }

        Ok(serde_json::json!({
            "binary": binary.display().to_string(),
            "evidence": root.display().to_string(),
            "xdp": xdp.is_some(),
            "phases": phases,
            "success": true,
        }))
    })();

    for (_, ch) in children {
        stop_child(ch);
    }

    if xdp.is_some() {
        let clean = no_xdp_attachment().unwrap_or(false);
        if !clean {
            bail!("XDP cleanup verification failed after daemon-flow-check");
        }
    }

    let report = outcome?;
    fs::write(
        root.join("result.json"),
        format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;
    Ok(report)
}
