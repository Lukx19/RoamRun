//! Fixed-function dashboard worker. Never interpret a shell
//! command, arbitrary URL or executable from the coordinator.
#[cfg(any(target_os = "macos", test))]
mod firewall;
mod platform_tools;
use crate::{device, wire, zerotier, Side};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as URL},
    Engine,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ring::{aead, agreement, hkdf, rand::SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{mpsc, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(clap::Subcommand)]
pub enum Action {
    #[command(hide = true)]
    Enroll,
    // The Mac app supplies an inherited local socket. Never emit a PIN on stdout.
    #[cfg(unix)]
    #[command(hide = true)]
    Dashboard {
        #[arg(long, conflicts_with = "profile")]
        join: Option<String>,
        #[arg(long)]
        profile: Option<PathBuf>,
    },
    /// Join your trusted HTTPS dashboard by PIN, then run until stopped
    Join { url: String },
    /// Show a dashboard PIN and QR from a private installer profile
    Code {
        #[arg(long)]
        profile: PathBuf,
    },
    /// Run the enrolled worker in the foreground
    Run,
    /// Remove only the local dashboard registration
    Leave,
    #[command(hide = true)]
    One,
}

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "invalid or expired dashboard message";
const STORAGE: &str = "private worker storage unavailable";
const NET: &str = "private coordinator unavailable";
const BAD_ROUTE: &str = "check the enrolled VPN route";
const REV: &str = match option_env!("RR_REVISION") {
    Some(r) => r,
    None => "development",
};
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Config {
    name: String,
    ip: Ipv4Addr,
    server: Ipv4Addr,
    key: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    config: Config,
    token: String,
    until: u64,
}
#[derive(Clone, Deserialize, Serialize)]
struct Phone {
    name: String,
    ip: Ipv4Addr,
    lan: Ipv4Addr,
}
#[derive(Deserialize)]
struct Packet {
    body: String,
    sig: String,
}
#[derive(Deserialize)]
struct Reply {
    name: Option<String>,
    nonce: String,
    at: u64,
    state: String,
    device: Phone,
    #[serde(default)]
    phones: BTreeMap<String, Phone>,
    active: String,
    launch: Option<Value>,
    pin: Option<String>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|_| INVALID)?;
    Ok(out)
}
fn home() -> Result<PathBuf> {
    let d = device::folder()
        .map_err(|_| STORAGE)?
        .with_file_name("worker");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&d).map_err(|_| STORAGE)?;
    if !fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
        return Err(STORAGE);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&d).map_err(|_| STORAGE)?.permissions().mode() & 0o077 != 0 {
            return Err(STORAGE);
        }
    }
    Ok(d)
}
fn route_to(other: Ipv4Addr, vpn: bool) -> Option<(Ipv4Addr, String)> {
    if !(if vpn {
        zerotier::vpn_ip(other)
    } else {
        other.is_private()
    }) {
        return None;
    }
    let own = zerotier::routed(other)?;
    let list = if_addrs::get_if_addrs().ok()?;
    if list.iter().any(|i| i.ip() == other) {
        return None;
    }
    for i in list {
        if !i.is_oper_up() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v) = i.addr {
            if vpn {
                if v.ip == own && zerotier::vpn_peer(own, other, v.netmask) {
                    return Some((own, i.name));
                }
                continue;
            }
            let part = u32::from(other) & !u32::from(v.netmask);
            if v.ip == own
                && (1..=30).contains(&v.prefixlen)
                && crate::same_net(own, other, v.netmask)
                && part != 0
                && part != !u32::from(v.netmask)
            {
                return Some((own, i.name));
            }
        }
    }
    None
}
fn decode<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    B64.decode(encoded)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(INVALID)
}
fn verify(packet: Packet, key: &str, nonce: &str) -> Result<Reply> {
    let k = VerifyingKey::from_bytes(&decode(key)?).map_err(|_| INVALID)?;
    k.verify_strict(
        format!("rr-reply-v1\n{}", packet.body).as_bytes(),
        &Signature::from_bytes(&decode(&packet.sig)?),
    )
    .map_err(|_| INVALID)?;
    let reply: Reply = serde_json::from_str(&packet.body).map_err(|_| INVALID)?;
    if reply.nonce != nonce || reply.at.abs_diff(now()) > 30000 {
        return Err(INVALID);
    }
    Ok(reply)
}

struct Agent {
    cfg: Config,
    signing: SigningKey,
    phones: BTreeMap<String, Phone>,
    wrapping: agreement::EphemeralPrivateKey,
}
fn ephemeral() -> Result<agreement::EphemeralPrivateKey> {
    agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
        .map_err(|_| INVALID)
}
fn public(k: &agreement::EphemeralPrivateKey) -> Result<String> {
    Ok(B64.encode(k.compute_public_key().map_err(|_| INVALID)?))
}
fn cipher(
    private: agreement::EphemeralPrivateKey,
    peer: &str,
    id: &str,
) -> Result<aead::LessSafeKey> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, decode::<65>(peer)?);
    agreement::agree_ephemeral(private, &peer, |shared| {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes()).extract(shared);
        let mut bytes = [0; 32];
        prk.expand(&[b"roamrun-code-v1"], &aead::AES_256_GCM)?
            .fill(&mut bytes)?;
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &bytes);
        bytes.fill(0);
        key.map(aead::LessSafeKey::new)
    })
    .and_then(|x| x)
    .map_err(|_| INVALID)
}
fn seal(peer: &str, id: &str, digits: &str) -> Result<Value> {
    if digits.len() != 6 || !digits.bytes().all(|n| n.is_ascii_digit()) {
        return Err(INVALID);
    }
    let key = ephemeral()?;
    let sender = public(&key)?;
    let iv = random::<12>()?;
    let mut data = digits.as_bytes().to_vec();
    cipher(key, peer, id)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(id.as_bytes()),
            &mut data,
        )
        .map_err(|_| INVALID)?;
    Ok(json!({"pub":sender,"iv":B64.encode(iv),"data":B64.encode(data)}))
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or(INVALID)
}
fn unseal(k: agreement::EphemeralPrivateKey, id: &str, b: &Value) -> Result<[u8; 6]> {
    let mut data = decode::<22>(field(b, "data")?)?;
    let plain = cipher(k, field(b, "pub")?, id)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(decode(field(b, "iv")?)?),
            aead::Aad::from(id.as_bytes()),
            &mut data,
        )
        .map_err(|_| INVALID)?;
    if !plain.iter().all(u8::is_ascii_digit) {
        return Err(INVALID);
    }
    let result = plain.try_into().map_err(|_| INVALID);
    data.fill(0);
    result
}

fn checked_profiles(
    primary: &Phone,
    extra: &BTreeMap<String, Phone>,
) -> Result<BTreeMap<String, Phone>> {
    if extra.len() > 7 || !alias_ok(&primary.name) {
        return Err(INVALID);
    }
    let mut seen = std::collections::HashSet::from([primary.ip, primary.lan]);
    for (id, phone) in extra {
        let suffix = id.strip_prefix("ios-").ok_or(INVALID)?;
        if suffix.len() != 16
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || phone.name != *id
            || id.eq_ignore_ascii_case(&primary.name)
            || !zerotier::vpn_ip(phone.ip)
            || !phone.lan.is_private()
            || !seen.insert(phone.ip)
            || !seen.insert(phone.lan)
        {
            return Err(INVALID);
        }
    }
    let mut out = extra.clone();
    out.insert("ios".into(), primary.clone());
    Ok(out)
}

impl Agent {
    fn poll(&mut self, invite: &str, event: &Value) -> Result<Reply> {
        let c = &self.cfg;
        let (ip, iface) = route_to(c.server, true).ok_or(BAD_ROUTE)?;
        if ip != c.ip {
            return Err(BAD_ROUTE);
        }
        let nonce = URL.encode(random::<24>()?);
        let mut phones = json!({});
        for (id, d) in &self.phones {
            let near = route_to(d.lan, false).is_some_and(|(own, _)| own != ip);
            let saved = device::dashboard_record(&d.name, d.ip, false);
            phones[id] = json!({"near":near,"saved":saved,"lan":d.lan,"ip":d.ip});
        }
        // Keep the original fields for a coordinator that predates named profiles.
        let near = phones["ios"]["near"] == true;
        let saved = phones["ios"]["saved"].as_str().unwrap_or("unknown");
        let body=json!({"name":c.name,"ip":c.ip,"public":B64.encode(self.signing.verifying_key().as_bytes()),
        "interface":iface,"platform":std::env::consts::OS,"arch":std::env::consts::ARCH,"revision":REV,
        "nonce":nonce,"at":now(),"invite":invite,"phones":phones,"near":near,"saved":saved,"canReplace":true,"canLocal":true,"canForward":true,"canInstall":platform_tools::supported(),"wrap":public(&self.wrapping)?,
        "adb":adb_path(false).is_some(),"event":event}).to_string();
        let sig = B64.encode(
            self.signing
                .sign(format!("rr-worker-v1\n{body}").as_bytes())
                .to_bytes(),
        );
        let timeout = Duration::from_secs(5);
        let mut s =
            TcpStream::connect_timeout(&(c.server, wire::PORT).into(), timeout).map_err(|_| NET)?;
        if s.local_addr().map_err(|_| NET)?.ip() != c.ip {
            return Err(BAD_ROUTE);
        }
        s.set_read_timeout(Some(timeout))
            .and_then(|_| s.set_write_timeout(Some(timeout)))
            .map_err(|_| NET)?;
        writeln!(s, "\x04{}", json!({"body":body,"sig":sig})).map_err(|_| NET)?;
        let mut line = String::new();
        BufReader::new(s.take(16384))
            .read_line(&mut line)
            .map_err(|_| NET)?;
        let reply = verify(
            serde_json::from_str(line.trim()).map_err(|_| INVALID)?,
            &c.key,
            &nonce,
        )?;
        if reply.state == "approved" {
            self.phones = checked_profiles(&reply.device, &reply.phones)?;
        }
        Ok(reply)
    }
}

static DISPLAY: OnceLock<(String, String)> = OnceLock::new();
pub fn dashboard_pairing() -> bool {
    DISPLAY.get().is_some()
}
pub fn stage(name: &'static str) {
    if dashboard_pairing() {
        println!("{}", json!({"stage":name}))
    }
}
pub fn contact() {
    stage("contact");
}
pub fn ready() {
    stage("ready");
}
pub fn display(digits: &str) -> bool {
    let Some((id, peer)) = DISPLAY.get() else {
        return false;
    };
    if let Ok(b) = seal(peer, id, digits) {
        println!("{}", json!({"stage":"sealed","box":b}))
    } else {
        stage("display-failed");
    }
    true
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn adb_path(verify: bool) -> Option<PathBuf> {
    let file = if cfg!(windows) { "adb.exe" } else { "adb" };
    let mut dirs: Vec<_> = ["ANDROID_SDK_ROOT", "ANDROID_HOME"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|p| PathBuf::from(p).join("platform-tools"))
        .collect();
    if let Some(p) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(p).join("Android/Sdk/platform-tools"))
    }
    if let Some(p) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(p).join("Library/Android/sdk/platform-tools"))
    }
    dirs.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    dirs.into_iter()
        .filter(|d| d.is_absolute())
        .map(|d| d.join(file))
        .find(|p| p.is_file())
        .or_else(|| platform_tools::cached(verify))
}
fn port(v: &Value) -> Result<u16> {
    v.as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n >= 30000 && ![38443, 41830].contains(n))
        .ok_or(INVALID)
}
fn adb(cmd: &str, target: &str, pin: Option<&[u8]>) -> Result<String> {
    let mut child = Command::new(adb_path(true).ok_or("adb-missing")?)
        .env_remove("ADB_SERVER_SOCKET")
        .env_remove("ADB_SERVER_PORT")
        .env_remove("ANDROID_ADB_SERVER_ADDRESS")
        .env_remove("ANDROID_ADB_SERVER_PORT")
        .env_remove("ADB_TRACE")
        .args(["-P", "5037"])
        .args(if cmd == "get-state" {
            vec!["-s", target, cmd]
        } else {
            vec![cmd, target]
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| NET)?;
    if let (Some(d), Some(mut input)) = (pin, child.stdin.take()) {
        input
            .write_all(d)
            .and_then(|_| input.write_all(b"\n"))
            .map_err(|_| NET)?;
    }
    let start = Instant::now();
    loop {
        if child.try_wait().map_err(|_| NET)?.is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(25) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(NET);
        }
        thread::sleep(Duration::from_millis(100))
    }
    let result = child.wait_with_output().map_err(|_| NET)?;
    if !result.status.success() {
        return Err(NET);
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
}
fn android(job: &Value, mut code: Option<[u8; 6]>, cfg: &Config) -> Result<()> {
    let addr: Ipv4Addr = field(job, "address")?.parse().map_err(|_| INVALID)?;
    let (source, _) = route_to(addr, job["overlay"].as_bool().ok_or(INVALID)?).ok_or(BAD_ROUTE)?;
    if addr == cfg.server || (source == cfg.ip) != job["overlay"].as_bool().ok_or(INVALID)? {
        return Err(BAD_ROUTE);
    }
    let connect = port(&job["connect"])?;
    if let Some(ref mut digits) = code {
        let pairing = port(&job["pair"])?;
        if pairing == connect {
            return Err(INVALID);
        }
        let paired = adb("pair", &format!("{addr}:{pairing}"), Some(digits));
        digits.fill(0);
        if !paired?.contains("Successfully paired") {
            return Err(NET);
        }
        println!("{}", json!({"stage":"paired"}))
    }
    let target = format!("{addr}:{connect}");
    adb("connect", &target, None)?;
    if adb("get-state", &target, None)? != "device" {
        return Err(NET);
    }
    Ok(())
}

fn cfg_at(dir: &Path) -> Result<Config> {
    serde_json::from_slice(
        &fs::read(dir.join("server.json")).map_err(|_| "enroll this computer first")?,
    )
    .map_err(|_| INVALID)
}
fn one(dir: &Path) -> Result<()> {
    let cfg = cfg_at(dir)?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(16384)
        .read_line(&mut line)
        .map_err(|_| INVALID)?;
    let mut input: Value = serde_json::from_str(line.trim()).map_err(|_| INVALID)?;
    line.clear();
    let job = input["job"].take();
    let id = field(&job, "id")?;
    if !valid_id(id) || route_to(cfg.server, true).is_none_or(|(addr, _)| addr != cfg.ip) {
        return Err(INVALID);
    }
    let action = field(&job, "action")?;
    // The supervisor owns the other end. A stopped supervisor must not
    // leave a helper advertising or making a second attempt.
    thread::spawn(move || {
        let _ = io::stdin().read_exact(&mut [0]);
        std::process::exit(1)
    });
    if action == "install-adb" {
        if job["role"] != "host" || job["accepted"] != true {
            return Err(INVALID);
        }
        return platform_tools::install();
    }
    if action == "android" || action == "reconnect" {
        let pin = if action == "android" {
            Some(serde_json::from_value::<[u8; 6]>(input["pin"].take()).map_err(|_| INVALID)?)
        } else {
            None
        };
        return android(&job, pin, &cfg);
    }
    let phone: Phone = serde_json::from_value(job["device"].clone()).map_err(|_| INVALID)?;
    if route_to(phone.ip, true).is_none_or(|(own, _)| own != cfg.ip) || phone.ip == cfg.server {
        return Err(BAD_ROUTE);
    }
    if action == "test" {
        return if device::dashboard_record(&phone.name, phone.ip, true) == "connected" {
            Ok(())
        } else {
            Err(NET)
        };
    }
    if matches!(action, "local-pair" | "local-replace" | "test-wifi") {
        if job["role"] != "host"
            || job["profile"]["host"]["name"] != cfg.name
            || job["profile"]["host"]["ip"] != cfg.ip.to_string()
            || job["profile"]["device"] != job["device"]
            || route_to(phone.lan, false).is_none_or(|(addr, _)| addr == cfg.ip)
        {
            return Err(BAD_ROUTE);
        }
        let profile = dir.join(format!("{id}.json"));
        let network = zerotier::Options::wifi(profile.clone(), action == "local-replace");
        if action != "test-wifi" {
            DISPLAY
                .set((id.to_string(), field(&job, "wrap")?.to_owned()))
                .map_err(|_| INVALID)?;
        }
        device::own_whole(&profile, job["profile"].to_string().as_bytes()).map_err(|_| STORAGE)?;
        let result = if action == "test-wifi" {
            network
                .load(zerotier::Role::Local)
                .map_err(|_| BAD_ROUTE)
                .and_then(|_| device::check_wifi(&phone.name, phone.ip, phone.lan).map_err(|_| NET))
        } else {
            crate::hold::here(&phone.name, Some(phone.name.clone()), false, network)
                .map(|_| ())
                .map_err(|_| NET)
        };
        let _ = fs::remove_file(profile);
        return result;
    }
    if !matches!(action, "pair" | "replace" | "forward" | "forward-replace")
        || job["profile"]["relay"]["ip"] != cfg.server.to_string()
        || job["profile"]["device"] != job["device"]
    {
        return Err(INVALID);
    }
    let side = match field(&job, "role")? {
        "host" => Side::Host,
        "near" => Side::Near,
        _ => return Err(INVALID),
    };
    let profile = dir.join(format!("{id}.json"));
    let mut network = zerotier::Options::session(profile.clone(), dir.join("worker.key"));
    network.forward = matches!(action, "forward" | "forward-replace");
    network.replace = matches!(action, "replace" | "forward-replace");
    let own = if matches!(side, Side::Host) {
        "host"
    } else {
        "introducer"
    };
    if job["profile"][own]["name"] != cfg.name || job["profile"][own]["ip"] != cfg.ip.to_string() {
        return Err(INVALID);
    }
    if network.replace
        && (!matches!(side, Side::Host) || job["profile"]["host"]["name"] != cfg.name)
    {
        return Err(INVALID);
    }
    DISPLAY
        .set((id.to_string(), field(&job, "wrap")?.to_owned()))
        .map_err(|_| INVALID)?;
    device::own_whole(&profile, job["profile"].to_string().as_bytes()).map_err(|_| STORAGE)?;
    let result = crate::start_session(side, network, false);
    let _ = fs::remove_file(profile);
    result.map(|_| ()).map_err(|_| NET)
}

struct Running {
    id: String,
    child: Child,
    events: mpsc::Receiver<Value>,
    deadline: Instant,
}
impl Drop for Running {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Ok(dir) = home() {
            let _ = fs::remove_file(dir.join(format!("{}.json", self.id)));
        }
    }
}
fn consume(dir: &Path, id: &str) -> Result<()> {
    if !valid_id(id) {
        return Err(INVALID);
    }
    let file = device::own_file(&dir.join(format!("spent-{id}"))).map_err(|_| INVALID)?;
    file.sync_all().map_err(|_| STORAGE)
}
// Bind each Apple job to the named phone in the same authenticated reply.
// Older servers omit deviceId and can only dispatch the original iPhone.
fn check_job_target(phones: &BTreeMap<String, Phone>, job: &Value) -> Result<()> {
    if matches!(
        field(job, "action")?,
        "install-adb" | "android" | "reconnect"
    ) {
        return Ok(());
    }
    let id = match job.get("deviceId") {
        None => "ios",
        Some(value) => value.as_str().ok_or(INVALID)?,
    };
    let phone = phones.get(id).ok_or(INVALID)?;
    if job["device"] != json!(phone) {
        return Err(INVALID);
    }
    Ok(())
}
fn launch(dir: &Path, worker: &mut Agent, job: &Value) -> Result<Running> {
    let id = field(job, "id")?.to_owned();
    let left = job["until"].as_u64().ok_or(INVALID)?.saturating_sub(now());
    if !(1..=45000).contains(&left) {
        return Err(INVALID);
    }
    check_job_target(&worker.phones, job)?;
    consume(dir, &id)?;
    let mut pin = None;
    if job["action"] == "android" {
        let old = std::mem::replace(&mut worker.wrapping, ephemeral()?);
        pin = Some(unseal(old, &id, &job["box"])?)
    }
    let mut cmd = Command::new(std::env::current_exe().map_err(|_| STORAGE)?);
    let mut child = cmd
        .args(["worker", "one"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| STORAGE)?;
    writeln!(
        child.stdin.as_mut().ok_or(STORAGE)?,
        "{}",
        json!({"job":job,"pin":pin})
    )
    .map_err(|_| STORAGE)?;
    if let Some(mut p) = pin.take() {
        p.fill(0)
    }
    let out = child.stdout.take().ok_or(STORAGE)?;
    let (tx, events) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out.take(8192)).lines().map_while(|r| r.ok()) {
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                if matches!(
                    value["stage"].as_str(),
                    Some(
                        "sealed"
                            | "ready"
                            | "paired"
                            | "contact"
                            | "before-pin-timeout"
                            | "before-pin-closed"
                            | "listener-failed"
                            | "route-failed"
                            | "bonjour-failed"
                            | "display-failed"
                            | "wrong-source"
                            | "relay-failed"
                            | "verifying"
                    )
                ) {
                    let _ = tx.send(value);
                }
            }
        }
    });
    Ok(Running {
        id,
        child,
        events,
        deadline: Instant::now() + Duration::from_secs(450),
    })
}
fn supervise(dir: &Path, mut agent: Agent, mut connected: impl FnMut() -> bool) -> Result<()> {
    let mut running: Option<Running> = None;
    let mut event = Value::Null;
    let mut last = Instant::now();
    loop {
        if !connected() {
            return Ok(());
        }
        if let Some(run) = running.as_mut() {
            if last.elapsed() > Duration::from_secs(18) || Instant::now() > run.deadline {
                event = json!({"id":run.id,"stage":"failed"});
                running = None;
            } else if event.is_null() {
                // Wait for the stdout reader to drain the last stage before
                // reporting exit. A short-lived child may already have exited.
                match run.events.try_recv() {
                    Ok(mut next) => {
                        next["id"] = json!(run.id);
                        event = next;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        if let Some(status) = run.child.try_wait().map_err(|_| STORAGE)? {
                            event = json!({"id":run.id,"stage":if status.success(){"done"}else{"failed"}});
                            running = None;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
        }
        let Ok(reply) = agent.poll("", &event) else {
            thread::sleep(Duration::from_secs(3));
            continue;
        };
        if !connected() {
            return Ok(());
        }
        last = Instant::now();
        if reply.state != "approved" {
            return Err("registration revoked or expired");
        }
        event = Value::Null;
        if running.as_ref().is_some_and(|r| r.id != reply.active) {
            running = None
        }
        if let Some(job) = reply
            .launch
            .filter(|j| running.is_none() && j["id"] == reply.active)
        {
            match launch(dir, &mut agent, &job) {
                Ok(run) => running = Some(run),
                Err(_) => event = json!({"id":reply.active,"stage":"failed"}),
            }
        }
        thread::sleep(Duration::from_millis(if running.is_some() {
            600
        } else {
            2500
        }));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    config: Config,
    origin: String,
}

// Both the terminal and app use the same signed enrollment, storage and lock.
enum Screen {
    Terminal,
    #[cfg(unix)]
    App(std::os::unix::net::UnixStream),
}
impl Screen {
    #[cfg(unix)]
    fn app() -> Result<Self> {
        use std::os::fd::AsFd;
        let fd = io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| INVALID)?;
        let socket = std::os::unix::net::UnixStream::from(fd);
        if !socket.peer_addr().is_ok_and(|a| a.is_unnamed())
            || !socket.local_addr().is_ok_and(|a| a.is_unnamed())
        {
            return Err(INVALID);
        }
        socket.set_nonblocking(true).map_err(|_| INVALID)?;
        Ok(Self::App(socket))
    }

    fn connected(&mut self) -> bool {
        match self {
            Self::Terminal => true,
            #[cfg(unix)]
            Self::App(stream) => {
                matches!(stream.read(&mut [0u8]), Err(ref e) if e.kind()==io::ErrorKind::WouldBlock)
            }
        }
    }

    fn present(&mut self, origin: &str, name: &str, fingerprint: &str, pin: &str) -> Result<()> {
        if pin.len() != 6 || !pin.bytes().all(|d| d.is_ascii_digit()) {
            return Err(INVALID);
        }
        match self {
            Self::Terminal => {
                note!("Computer: {name}");
                note!("Fingerprint: {fingerprint}");
                if !crate::enrollment::show(origin, pin) {
                    return Err(INVALID);
                }
            }
            #[cfg(unix)]
            Self::App(stream) => {
                let message =
                    json!({"name":name,"origin":origin,"fingerprint":fingerprint,"pin":pin});
                writeln!(stream, "{message}").map_err(|_| INVALID)?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Discovery {
    server: Ipv4Addr,
    key: String,
}

fn trusted_origin(url: &str) -> Result<&str> {
    let origin = url.strip_suffix('/').unwrap_or(url);
    if !origin.starts_with("https://") || !crate::enrollment::origin_ok(origin) {
        return Err("use the trusted dashboard HTTPS origin without a path or credentials");
    }
    Ok(origin)
}

fn https(timeout: Duration) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .max_response_header_size(16384)
        .timeout_global(Some(timeout))
        .build()
        .new_agent()
}
fn discover(url: &str) -> Result<Bootstrap> {
    const FAILED: &str = "could not verify the dashboard URL; check HTTPS, VPN and WORKER_JOIN";
    let origin = trusted_origin(url)?;
    let client = https(Duration::from_secs(10));
    let mut reply = client
        .get(format!("{origin}/.well-known/roamrun"))
        .call()
        .map_err(|_| FAILED)?;
    if reply.status() != 200 || reply.body().mime_type() != Some("application/json") {
        return Err(FAILED);
    }
    let bytes = reply
        .body_mut()
        .with_config()
        .limit(1024)
        .read_to_vec()
        .map_err(|_| FAILED)?;
    let Discovery { server, key } = serde_json::from_slice(&bytes).map_err(|_| FAILED)?;
    let (ip, _) = route_to(server, true).ok_or(BAD_ROUTE)?;
    Ok(Bootstrap {
        origin: origin.to_owned(),
        config: Config {
            name: String::new(),
            ip,
            server,
            key,
        },
    })
}

fn alias_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn enroll_code(dir: &Path, profile: &Path, screen: Screen) -> Result<()> {
    let mut bytes = Vec::new();
    fs::File::open(profile)
        .map_err(|_| INVALID)?
        .take(2049)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.len() > 2048 {
        return Err(INVALID);
    }
    let bootstrap: Bootstrap = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    enroll(dir, bootstrap, screen, false)
}

fn enroll(dir: &Path, bootstrap: Bootstrap, mut screen: Screen, joining: bool) -> Result<()> {
    use std::io::IsTerminal;
    if matches!(screen, Screen::Terminal) && !io::stderr().is_terminal() {
        return Err("open an interactive terminal to enroll");
    }
    let Bootstrap { config, origin } = bootstrap;
    if !crate::enrollment::origin_ok(&origin)
        || (!joining && !alias_ok(&config.name))
        || !zerotier::vpn_ip(config.ip)
        || !zerotier::vpn_ip(config.server)
        || VerifyingKey::from_bytes(&decode(&config.key)?)
            .map_err(|_| INVALID)?
            .is_weak()
    {
        return Err(INVALID);
    }
    let file = dir.join("server.json");
    let key = dir.join("worker.key");
    if file.exists() {
        return Err("already enrolled; keep your existing registration");
    }
    let guard = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("running.lock"))
        .map_err(|_| STORAGE)?;
    guard.try_lock().map_err(|_| "another worker is running")?;
    if !key.exists() {
        zerotier::identity(&key).map_err(|_| STORAGE)?;
    }
    let mut agent = Agent {
        cfg: config,
        signing: zerotier::secret(&key).map_err(|_| STORAGE)?,
        phones: BTreeMap::new(),
        wrapping: ephemeral()?,
    };
    let request = format!("code-v1:{}", URL.encode(random::<24>()?));
    let mut shown = None;
    let limit = Instant::now() + Duration::from_secs(300);
    while Instant::now() < limit && screen.connected() {
        let reply = match agent.poll(&request, &Value::Null) {
            Err(NET) if shown.is_some() => {
                thread::sleep(Duration::from_secs(2));
                continue;
            }
            result => result?,
        };
        if joining {
            // Alias comes only from the verified, nonce-bound reply to our signed poll.
            let name = reply
                .name
                .as_deref()
                .filter(|n| alias_ok(n))
                .ok_or(INVALID)?;
            if agent.cfg.name.is_empty() {
                if reply.state != "display" {
                    return Err("join requires a new PIN; check previous enrollment");
                }
                agent.cfg.name = name.to_owned();
            } else if name != agent.cfg.name {
                return Err(INVALID);
            }
        }
        match reply.state.as_str() {
            "display" => {
                let pin = reply.pin.ok_or(INVALID)?;
                if let Some(first) = &shown {
                    if &pin != first {
                        return Err("enrollment expired; reopen the installer");
                    }
                } else {
                    screen.present(
                        &origin,
                        &agent.cfg.name,
                        &URL.encode(
                            &Sha256::digest(agent.signing.verifying_key().as_bytes())[..12],
                        ),
                        &pin,
                    )?;
                    shown = Some(pin);
                }
            }
            "approved" => {
                device::own_whole(&file, &serde_json::to_vec(&agent.cfg).map_err(|_| STORAGE)?)
                    .map_err(|_| STORAGE)?;
                note!("Computer approved.");
                return Ok(());
            }
            _ => return Err("enrollment refused; check the selected computer and its VPN address"),
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err("code expired; restart enrollment for a fresh code")
}

fn operation(action: Action) -> Result<()> {
    let dir = home()?;
    let key = dir.join("worker.key");
    let file = dir.join("server.json");
    match action {
        Action::One => one(&dir),
        Action::Join { url } => {
            use std::io::IsTerminal;
            if file.exists() {
                return Err("already enrolled; use worker run");
            }
            if !io::stderr().is_terminal() {
                return Err("open an interactive terminal to enroll");
            }
            enroll(&dir, discover(&url)?, Screen::Terminal, true)?;
            note!("Worker running. Leave this window open. Press Ctrl+C to stop.");
            run_worker(&dir, Screen::Terminal)
        }
        Action::Code { profile } => enroll_code(&dir, &profile, Screen::Terminal),
        Action::Leave => {
            if file.exists() {
                fs::remove_file(&file).map_err(|_| STORAGE)?
            }
            if key.exists() {
                fs::remove_file(&key).map_err(|_| STORAGE)?
            }
            Ok(())
        }
        Action::Enroll => {
            if file.exists() {
                return Err("already enrolled; stop the worker and leave before replacing this registration");
            }
            let raw = rpassword::prompt_password("Paste invitation from your private dashboard: ")
                .map_err(|_| INVALID)?;
            if raw.len() > 2048 {
                return Err(INVALID);
            }
            let inv: Invite = serde_json::from_slice(&URL.decode(raw.trim()).map_err(|_| INVALID)?)
                .map_err(|_| INVALID)?;
            if !zerotier::vpn_ip(inv.config.ip)
                || !zerotier::vpn_ip(inv.config.server)
                || inv.until <= now()
                || inv.until > now() + 660000
            {
                return Err(INVALID);
            }
            if !key.exists() {
                zerotier::identity(&key).map_err(|_| STORAGE)?;
            }
            let signing = zerotier::secret(&key).map_err(|_| STORAGE)?;
            let digest = Sha256::digest(signing.verifying_key().as_bytes());
            note!(
                "Approve {} in your dashboard only if the fingerprint matches: {}",
                inv.config.name,
                URL.encode(&digest[..12])
            );
            let mut agent = Agent {
                cfg: inv.config,
                signing,
                phones: BTreeMap::new(),
                wrapping: ephemeral()?,
            };
            while now() < inv.until {
                let reply = agent.poll(&inv.token, &Value::Null)?;
                match reply.state.as_str() {
                    "pending" => thread::sleep(Duration::from_secs(2)),
                    "approved" => {
                        device::own_whole(
                            &file,
                            &serde_json::to_vec(&agent.cfg).map_err(|_| STORAGE)?,
                        )
                        .map_err(|_| STORAGE)?;
                        note!("Enrolled. Start the worker with worker run.");
                        return Ok(());
                    }
                    _ => return Err(INVALID),
                }
            }
            Err(INVALID)
        }
        Action::Run => run_worker(&dir, Screen::Terminal),
        #[cfg(unix)]
        Action::Dashboard { profile, join } => {
            let screen = Screen::app()?;
            if let Some(url) = join {
                if file.exists() {
                    return Err("already enrolled; use Start");
                }
                return enroll(&dir, discover(&url)?, screen, true);
            }
            match profile {
                Some(path) => enroll_code(&dir, &path, screen),
                None => run_worker(&dir, screen),
            }
        }
    }
}

fn run_worker(dir: &Path, mut screen: Screen) -> Result<()> {
    let key = dir.join("worker.key");
    if std::env::var_os(crate::PROXY).is_some() {
        return Err("disable the device proxy first");
    }
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("running.lock"))
        .map_err(|_| STORAGE)?;
    lock.try_lock().map_err(|_| "another worker is running")?;
    let agent = Agent {
        cfg: cfg_at(dir)?,
        signing: zerotier::secret(&key).map_err(|_| STORAGE)?,
        phones: BTreeMap::new(),
        wrapping: ephemeral()?,
    };
    #[cfg(target_os = "macos")]
    firewall::on_start();
    supervise(dir, agent, || screen.connected())
}

pub fn run(action: Action) -> i32 {
    match operation(action) {
        Ok(()) => 0,
        Err(why) => {
            note!("Worker: {why}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_phone_catalog_and_dispatch_are_bound_to_each_other() {
        let primary = Phone {
            name: "iphone".into(),
            ip: "10.77.0.4".parse().unwrap(),
            lan: "192.168.22.3".parse().unwrap(),
        };
        let id = "ios-0123456789abcdef";
        let other = Phone {
            name: id.into(),
            ip: "10.77.0.9".parse().unwrap(),
            lan: "192.168.22.9".parse().unwrap(),
        };
        let catalog = |d: Phone| checked_profiles(&primary, &BTreeMap::from([(d.name.clone(), d)]));
        let phones = catalog(other.clone()).unwrap();
        let mut job = json!({"action":"test","device":primary});
        check_job_target(&phones, &job).unwrap();
        job["device"] = json!(other);
        assert!(check_job_target(&phones, &job).is_err());
        job["deviceId"] = json!(id);
        check_job_target(&phones, &job).unwrap();
        job["device"]["lan"] = json!(primary.lan);
        assert!(check_job_target(&phones, &job).is_err());
        for key in ["../phone", "ios-ABCDEF0123456789", "ios", "ios-bad"] {
            assert!(catalog(Phone {
                name: key.into(),
                ..other.clone()
            })
            .is_err());
        }
        assert!(catalog(Phone {
            ip: primary.ip,
            ..other.clone()
        })
        .is_err());
        assert!(catalog(Phone {
            lan: primary.lan,
            ..other
        })
        .is_err());
    }
    #[test]
    fn join_origin_and_discovery_are_strict() {
        assert_eq!(
            trusted_origin("https://desk.example:38444/").unwrap(),
            "https://desk.example:38444"
        );
        for bad in [
            "http://localhost:38444",
            "https://u@desk",
            "https://desk/?q",
            "https://desk/#fragment",
            "https://desk/path",
            "file:///tmp/x",
            "https://desk:0",
        ] {
            assert!(trusted_origin(bad).is_err());
        }
        assert!(serde_json::from_str::<Discovery>(
            r#"{"server":"10.1.1.1","key":"x","name":"desk"}"#
        )
        .is_err());
        for bad in ["", "../desk", "bad alias", "desk/other"] {
            assert!(!alias_ok(bad));
        }
    }

    #[cfg(unix)]
    #[test]
    fn app_display_is_local_and_stops_when_its_owner_disconnects() {
        use std::os::unix::net::UnixStream;
        let (writer, reader) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        let mut screen = Screen::App(writer);
        assert!(screen.connected());
        assert!(screen
            .present("https://dashboard.example", "desk", "test", "123")
            .is_err());
        screen
            .present("https://dashboard.example", "desk", "test", "001234")
            .unwrap();
        let line = BufReader::new(reader).lines().next().unwrap().unwrap();
        let decoded: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(decoded["pin"], "001234");
        assert_eq!(decoded["fingerprint"], "test");
        assert!(!screen.connected());
    }

    #[test]
    fn display_is_bound_to_attempt_and_private_key() {
        let k = ephemeral().unwrap();
        let b = seal(&public(&k).unwrap(), "a", "123456").unwrap();
        assert_eq!(unseal(k, "a", &b).unwrap(), *b"123456");
        let s = ephemeral().unwrap();
        let b = seal(&public(&s).unwrap(), "b", "001234").unwrap();
        assert!(unseal(s, "c", &b).is_err());
        assert!(seal("invalid", "a", "123456").is_err());
    }
    #[test]
    fn enrollment_pins_the_server_and_nonce() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let key = B64.encode(k.verifying_key().as_bytes());
        let make = || {
            let body=json!({"at":now(),"nonce":"ok","state":"approved","active":"","device":{"name":"phone","ip":"10.12.0.5","lan":"192.168.10.13"}}).to_string();
            let sig = B64.encode(k.sign(format!("rr-reply-v1\n{body}").as_bytes()).to_bytes());
            Packet { body, sig }
        };
        assert!(verify(make(), &key, "ok").is_ok());
        assert!(verify(make(), &key, "stale").is_err());
        assert!(verify(make(), &B64.encode([9; 32]), "ok").is_err());
    }
    #[test]
    fn no_overwrite_or_path_jobs() {
        let d = std::env::temp_dir().join(URL.encode(random::<16>().unwrap()));
        fs::create_dir(&d).unwrap();
        let id = "e".repeat(32);
        assert!(consume(&d, "../bad").is_err());
        consume(&d, &id).unwrap();
        assert!(consume(&d, &id).is_err());
        fs::remove_dir_all(&d).unwrap();
        for bad in [0, 5037, 38443, 41830, 65536] {
            assert!(port(&json!(bad)).is_err())
        }
    }
}
