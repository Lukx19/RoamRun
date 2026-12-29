//! Explicit IPv4 assignments on a private VPN. The local
//! profile is the authority for addresses. The two computers additionally pin
//! each other's dedicated introduction keys, independent of the Apple pairing.
use crate::{tailscale::Peer, wire::Wire};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(clap::Args)]
pub struct Options {
    /// Use an explicit private VPN IPv4 profile (including ZeroTier and Tailscale)
    #[arg(long, visible_alias = "vpn", value_name = "PROFILE")]
    zerotier: Option<PathBuf>,
    /// This computer's private introduction key (pair identity), for remote pairing only
    #[arg(long, requires = "zerotier", value_name = "FILE")]
    identity: Option<PathBuf>,
    #[arg(skip)]
    require_relay: bool,
    #[arg(skip)]
    pub(crate) replace: bool,
    #[arg(skip)]
    pub(crate) forward: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Computer {
    pub name: String,
    pub ip: Ipv4Addr,
    interface: String,
    public: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Phone {
    name: String,
    ip: Ipv4Addr,
    lan: Ipv4Addr,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    host: Computer,
    introducer: Option<Computer>,
    device: Phone,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay: Option<Computer>,
}

#[derive(clap::ValueEnum, PartialEq, Copy, Clone)]
pub enum Role {
    Host,
    Introducer,
    Local,
    Relay,
}

pub struct Route {
    profile: Profile,
    role: Role,
    signing: Option<SigningKey>,
}

fn random() -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "no secure randomness")?;
    Ok(bytes)
}

/// The secret never goes through the command line or stdout.
pub fn identity(out: &Path) -> Result<String, String> {
    let key = SigningKey::from_bytes(&random()?);
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|e| format!("cannot create a new private key file ({e})"))?;
    file.write_all(&key.to_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| "cannot save private key")?;
    Ok(B64.encode(key.verifying_key().as_bytes()))
}

pub(crate) fn secret(path: &Path) -> Result<SigningKey, String> {
    let file = std::fs::File::open(path).map_err(|_| "cannot open --identity")?;
    let meta = file.metadata().map_err(|_| "cannot inspect --identity")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("--identity must be private (mode 600)".into());
        }
    }
    let mut bytes = Vec::new();
    if !meta.is_file() || file.take(33).read_to_end(&mut bytes).ok() != Some(32) {
        return Err("invalid --identity".into());
    }
    SigningKey::try_from(bytes.as_slice()).map_err(|_| "invalid --identity".into())
}

impl Computer {
    pub fn key(&self) -> Result<VerifyingKey, String> {
        self.public
            .as_ref()
            .and_then(|s| B64.decode(s).ok())
            .and_then(|b| VerifyingKey::try_from(b.as_slice()).ok())
            .filter(|k| !k.is_weak())
            .ok_or_else(|| "missing or invalid public introduction key".into())
    }
    pub fn peer(&self) -> Peer {
        Peer {
            id: String::new(),
            dns: self.name.clone(),
            ip: self.ip,
            lan: None,
        }
    }
}

impl Options {
    pub fn wifi(path: PathBuf, replace: bool) -> Self {
        Self {
            zerotier: Some(path),
            identity: None,
            require_relay: false,
            replace,
            forward: false,
        }
    }
    pub fn session(path: PathBuf, identity: PathBuf) -> Self {
        Self {
            zerotier: Some(path),
            identity: Some(identity),
            require_relay: true,
            replace: false,
            forward: false,
        }
    }

    pub fn load(&self, role: Role) -> Result<Option<Route>, String> {
        let Some(path) = &self.zerotier else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(8193).read_to_end(&mut bytes))
            .map_err(|_| "cannot read VPN profile")?;
        if bytes.len() > 8192 {
            return Err("VPN profile too large".into());
        }
        let profile =
            serde_json::from_slice(&bytes).map_err(|_| "invalid VPN profile JSON or fields")?;
        let route = Route::new(
            profile,
            role,
            self.identity.as_deref().map(secret).transpose()?,
        )?;
        if self.require_relay && route.relay().is_none() {
            return Err("pair start requires a relay profile; direct fallback is disabled".into());
        }
        route.check()?;
        Ok(Some(route))
    }
}

impl Route {
    fn new(profile: Profile, role: Role, signing: Option<SigningKey>) -> Result<Self, String> {
        let route = Self {
            profile,
            role,
            signing,
        };
        let p = &route.profile;
        let mut ips = vec![p.host.ip, p.device.ip, p.device.lan];
        let mut names = vec![&p.host.name, &p.device.name];
        if p.host.interface.trim().is_empty() {
            return Err("specify the VPN interface".into());
        }
        if let Some(relay) = &p.relay {
            if role == Role::Local || relay.interface.trim().is_empty() || relay.public.is_some() {
                return Err(
                    "a relay needs a dedicated VPN interface and no private identity".into(),
                );
            }
            ips.push(relay.ip);
            names.push(&relay.name);
        } else if role == Role::Relay {
            return Err("pair rendezvous needs a relay in the VPN profile".into());
        }
        if role == Role::Local {
            if route.signing.is_some() || p.introducer.is_some() {
                return Err("local pairing uses no introducer or --identity".into());
            }
        } else {
            let other = p.introducer.as_ref().ok_or("missing ZeroTier introducer")?;
            ips.push(other.ip);
            names.push(&other.name);
            if other.interface.trim().is_empty() || other.key()? == p.host.key()? {
                return Err("use two distinct identities and specify both interfaces".into());
            }
            if role == Role::Relay {
                if route.signing.is_some() {
                    return Err("do not give the relay a private identity".into());
                }
            } else if route
                .signing
                .as_ref()
                .ok_or("remote ZeroTier pairing requires --identity")?
                .verifying_key()
                != route.own().key()?
            {
                return Err("wrong local introduction key".into());
            }
        }
        for (i, ip) in ips.iter().enumerate() {
            if !vpn_ip(*ip) || !p.device.lan.is_private() || ips[..i].contains(ip) {
                return Err("use distinct private IPv4 addresses".into());
            }
        }
        for (i, n) in names.iter().enumerate() {
            if !(1..=48).contains(&n.len())
                || !n.as_bytes()[0].is_ascii_lowercase()
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || names[..i].contains(n)
            {
                return Err("use distinct lowercase aliases starting with a letter".into());
            }
        }
        Ok(route)
    }

    pub fn relay(&self) -> Option<&Computer> {
        self.profile.relay.as_ref()
    }
    pub fn host(&self) -> &Computer {
        &self.profile.host
    }
    pub fn near(&self) -> Result<&Computer, String> {
        self.profile
            .introducer
            .as_ref()
            .ok_or_else(|| "missing discovery computer".into())
    }
    pub fn phone(&self) -> Ipv4Addr {
        self.profile.device.ip
    }
    pub fn phone_name(&self) -> &str {
        &self.profile.device.name
    }
    pub fn join_signature(&self, challenge: &[u8]) -> Result<[u8; 64], String> {
        let key = self.signing.as_ref().ok_or("missing introduction key")?;
        Ok(key.sign(challenge).to_bytes())
    }
    pub fn own(&self) -> &Computer {
        match self.role {
            Role::Introducer => self.profile.introducer.as_ref().unwrap(),
            Role::Relay => self.profile.relay.as_ref().unwrap(),
            _ => &self.profile.host,
        }
    }
    fn other(&self) -> Result<&Computer, String> {
        match self.role {
            Role::Host => self
                .profile
                .introducer
                .as_ref()
                .ok_or_else(|| "no introducer".into()),
            Role::Introducer => Ok(&self.profile.host),
            Role::Local | Role::Relay => Err("no direct peer".into()),
        }
    }
    pub fn peer(&self, name: &str) -> Result<Peer, String> {
        let other = self.other()?;
        if other.name != name {
            return Err("computer alias does not match the VPN profile".into());
        }
        Ok(other.peer())
    }
    pub fn device(&self, name: &str) -> Result<Peer, String> {
        let d = &self.profile.device;
        if name != d.name {
            return Err("device alias does not match the VPN profile".into());
        }
        Ok(Peer {
            id: String::new(),
            ip: d.ip,
            dns: d.name.clone(),
            lan: Some(d.lan),
        })
    }

    pub fn check(&self) -> Result<(), String> {
        if std::env::var_os(crate::PROXY).is_some_and(|s| !s.is_empty()) {
            return Err("unset the device proxy for direct ZeroTier pairing".into());
        }
        let own = self.own();
        let interfaces = if_addrs::get_if_addrs().map_err(|_| "cannot check VPN interface")?;
        let iface = interfaces
            .iter()
            .find(|i| i.name == own.interface && i.is_oper_up() && i.ip() == IpAddr::V4(own.ip))
            .ok_or("configured VPN interface or IPv4 is not up on this computer")?;
        let if_addrs::IfAddr::V4(v4) = &iface.addr else {
            return Err("expected IPv4".into());
        };
        let d = &self.profile.device;
        if !matches!(v4.prefixlen, 1..=32)
            || crate::same_net(own.ip, d.lan, v4.netmask)
            || (matches!(self.role, Role::Local | Role::Introducer)
                && interfaces.iter().any(|i| i.ip() == IpAddr::V4(d.lan)))
        {
            return Err(
                "phone LAN must be separate from ZeroTier and belong to another device".into(),
            );
        }
        let computers = std::iter::once(&self.profile.host)
            .chain(self.profile.introducer.iter())
            .chain(self.profile.relay.iter());
        for ip in std::iter::once(d.ip).chain(computers.map(|p| p.ip).filter(|ip| *ip != own.ip)) {
            if !vpn_peer(own.ip, ip, v4.netmask)
                || interfaces.iter().any(|i| i.ip() == IpAddr::V4(ip))
                || routed(ip) != Some(own.ip)
            {
                return Err("peer is not routed through the configured VPN IPv4".into());
            }
        }
        if matches!(self.role, Role::Local | Role::Introducer) {
            let local = routed(d.lan).ok_or("no local route to the phone LAN")?;
            let direct = interfaces.iter().any(|i| {
                let if_addrs::IfAddr::V4(a) = &i.addr else {
                    return false;
                };
                i.name != own.interface
                    && i.is_oper_up()
                    && a.ip == local
                    && matches!(a.prefixlen, 1..=30)
                    && usable_peer(a.ip, d.lan, a.netmask)
            });
            if !direct {
                return Err("the phone must be on a distinct, directly connected LAN".into());
            }
        }
        Ok(())
    }

    pub fn lan(&self) -> Result<Ipv4Addr, String> {
        routed(self.profile.device.lan).ok_or_else(|| "no local phone route".into())
    }

    pub fn secure(&self, wire: &mut Wire) -> Result<(), String> {
        let local = B64.encode(random()?);
        wire.send(&format!("zt1 {local}"))?;
        let line = wire.read(Duration::from_secs(8))?;
        let peer = line
            .strip_prefix("zt1 ")
            .filter(|s| B64.decode(s).is_ok_and(|b| b.len() == 32))
            .ok_or("expected a ZeroTier introduction")?;
        let (host, intro) = if self.role == Role::Host {
            (local.as_str(), peer)
        } else {
            (peer, local.as_str())
        };
        let profile = B64.encode(Sha256::digest(
            serde_json::to_vec(&self.profile).map_err(|_| "invalid profile")?,
        ));
        let context = format!("roamrun-zt-v1 {profile} {host} {intro}");
        let signing = self.signing.clone().ok_or("missing introduction key")?;
        let verifying = self.other()?.key()?;
        wire.authenticate(
            Tx {
                signing,
                context: context.clone(),
                seq: 0,
            },
            Rx {
                verifying,
                context,
                seq: 0,
            },
        );
        wire.send("hello")?;
        if wire.read(Duration::from_secs(8))? != "hello" {
            return Err("invalid introduction".into());
        }
        Ok(())
    }
}

fn usable_peer(own: Ipv4Addr, ip: Ipv4Addr, mask: Ipv4Addr) -> bool {
    let host = u32::from(ip) & !u32::from(mask);
    crate::same_net(own, ip, mask) && host != 0 && host != !u32::from(mask) && own != ip
}

pub(crate) fn vpn_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _])
}

// VPN adapters can use host routes /32 or route several subnets. Callers must
// also verify the OS-selected source and ensure the target is not local.
pub(crate) fn vpn_peer(own: Ipv4Addr, other: Ipv4Addr, mask: Ipv4Addr) -> bool {
    vpn_ip(own)
        && vpn_ip(other)
        && own != other
        && !mask.is_unspecified()
        && (u32::from(mask).count_ones() >= 31
            || !crate::same_net(own, other, mask)
            || usable_peer(own, other, mask))
}

pub(crate) fn routed(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    // UDP connect selects a route without sending a packet.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((ip, 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

pub struct Tx {
    signing: SigningKey,
    context: String,
    seq: u64,
}
pub struct Rx {
    verifying: VerifyingKey,
    context: String,
    seq: u64,
}

impl Tx {
    pub fn encode(&mut self, line: &str) -> String {
        let text = format!("{} {} {line}", self.context, self.seq);
        self.seq += 1;
        format!(
            "{} {line}",
            B64.encode(self.signing.sign(text.as_bytes()).to_bytes())
        )
    }
}

impl Rx {
    pub fn decode(&mut self, s: &str) -> Option<String> {
        let (sig, line) = s.split_once(' ')?;
        let signature = Signature::from_slice(&B64.decode(sig).ok()?).ok()?;
        let text = format!("{} {} {line}", self.context, self.seq);
        self.verifying
            .verify_strict(text.as_bytes(), &signature)
            .ok()?;
        self.seq += 1;
        Some(line.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::{atomic::AtomicBool, mpsc, Arc};
    use std::thread;

    #[test]
    fn vpn_host_routes_still_require_private_nonlocal_peers() {
        let own = Ipv4Addr::new(100, 72, 0, 10);
        for ip in ["100.64.0.2", "100.127.255.7", "10.44.0.3"] {
            assert!(vpn_peer(own, ip.parse().unwrap(), Ipv4Addr::BROADCAST));
        }
        for ip in ["100.63.255.255", "100.128.0.0", "127.0.0.1", "100.72.0.10"] {
            assert!(!vpn_peer(own, ip.parse().unwrap(), Ipv4Addr::BROADCAST));
        }
    }

    #[test]
    fn only_distinct_unicast_assignments_on_the_local_subnet() {
        let own = Ipv4Addr::new(10, 12, 0, 1);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        for ip in ["10.12.0.0", "10.12.0.255", "10.12.1.1", "10.12.0.1"] {
            assert!(!usable_peer(own, ip.parse().unwrap(), mask));
        }
        assert!(usable_peer(own, Ipv4Addr::new(10, 12, 0, 2), mask));
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn profile() -> Profile {
        serde_json::from_value(serde_json::json!({
            "host":{"name":"desk","ip":"10.12.0.1","interface":"zt-a","public":B64.encode(key(1).verifying_key().as_bytes())},
            "introducer":{"name":"near","ip":"10.12.0.2","interface":"zt-b","public":B64.encode(key(2).verifying_key().as_bytes())},
            "device":{"name":"phone","ip":"10.12.0.3","lan":"192.168.9.4"}
        })).unwrap()
    }
    fn wires() -> (Wire, Wire) {
        let s = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let a = TcpStream::connect(s.local_addr().unwrap()).unwrap();
        let b = s.accept().unwrap().0;
        (Wire::over(a).unwrap(), Wire::over(b).unwrap())
    }

    #[test]
    fn phone_lan_only_for_discovery() {
        let route = Route::new(profile(), Role::Host, Some(key(1))).unwrap();
        assert_eq!(route.peer("near").unwrap().ip.to_string(), "10.12.0.2");
        assert!(route.peer("desk").is_err());
        assert!(route.device("other").is_err());
        let d = route.device("phone").unwrap();
        assert_eq!(d.lan.unwrap().to_string(), "192.168.9.4");
        assert_eq!(d.ip.to_string(), "10.12.0.3");
        let mut p = profile();
        p.introducer = None;
        p.host.public = None;
        assert!(Route::new(p, Role::Local, None).is_ok());
    }

    #[test]
    fn refuses_ambiguous_or_untrusted_peers() {
        assert!(Route::new(profile(), Role::Host, None).is_err());
        assert!(Route::new(profile(), Role::Host, Some(key(2))).is_err());
        assert!(Route::new(profile(), Role::Local, None).is_err());
        for addr in [
            "127.0.0.1",
            "0.0.0.0",
            "203.0.113.1",
            "10.12.0.1",
            "10.12.0.2",
            "192.168.9.4",
        ] {
            let mut p = profile();
            p.device.ip = addr.parse().unwrap();
            assert!(Route::new(p, Role::Host, Some(key(1))).is_err());
        }
        let mut p = profile();
        p.introducer.as_mut().unwrap().public = p.host.public.clone();
        assert!(Route::new(p, Role::Host, Some(key(1))).is_err());
        for alias in ["", "near", "phone\ncode", "../x", "a b", "a.b"] {
            let mut p = profile();
            p.device.name = alias.into();
            assert!(Route::new(p, Role::Host, Some(key(1))).is_err());
        }
        let mut json = serde_json::to_value(profile()).unwrap();
        json["device"]["proxy"] = "x".into();
        assert!(serde_json::from_value::<Profile>(json).is_err());
    }

    #[test]
    fn matched_keys_sign_control_in_both_directions_including_watcher() {
        let (mut host, mut near) = wires();
        let timeout = Duration::from_secs(5);
        let remote = thread::spawn(move || {
            Route::new(profile(), Role::Host, Some(key(1)))
                .unwrap()
                .secure(&mut host)
                .unwrap();
            assert_eq!(host.read(timeout).unwrap(), "offer?");
            host.send("device?").unwrap();
            assert_eq!(host.read(timeout).unwrap(), "device synthetic");
            host.send("offer synthetic").unwrap();
            host.send("result done on").unwrap();
        });
        Route::new(profile(), Role::Introducer, Some(key(2)))
            .unwrap()
            .secure(&mut near)
            .unwrap();
        near.send("offer?").unwrap();
        assert_eq!(near.read(timeout).unwrap(), "device?");
        near.send("device synthetic").unwrap();
        assert_eq!(near.read(timeout).unwrap(), "offer synthetic");
        let (tx, rx) = mpsc::channel();
        let watcher = near
            .watch(Arc::new(AtomicBool::new(false)), move |s| {
                tx.send(s).unwrap();
                false
            })
            .unwrap();
        assert_eq!(
            rx.recv_timeout(timeout).unwrap().as_deref(),
            Some("result done on")
        );
        remote.join().unwrap();
        watcher.join().unwrap();
    }

    #[test]
    fn mismatched_profiles_abort_before_device_exchange() {
        let (mut host, mut near) = wires();
        let remote = thread::spawn(move || {
            Route::new(profile(), Role::Host, Some(key(1)))
                .unwrap()
                .secure(&mut host)
        });
        let mut p = profile();
        p.device.ip = "10.12.0.4".parse().unwrap();
        assert!(Route::new(p, Role::Introducer, Some(key(2)))
            .unwrap()
            .secure(&mut near)
            .is_err());
        assert!(remote.join().unwrap().is_err());
    }

    #[test]
    fn tampering_replays_and_cross_session_lines_are_rejected() {
        let mut tx = Tx {
            context: "session a".into(),
            signing: key(1),
            seq: 0,
        };
        let mut rx = Rx {
            context: "session a".into(),
            verifying: key(1).verifying_key(),
            seq: 0,
        };
        let line = tx.encode("offer?");
        assert!(rx.decode(&line.replace("offer?", "device?")).is_none());
        assert!(rx.decode("offer?").is_none());
        assert_eq!(rx.decode(&line).unwrap(), "offer?");
        assert!(rx.decode(&line).is_none());
        rx.context = "session b".into();
        assert!(rx.decode(&tx.encode("device?")).is_none());
    }

    #[test]
    fn identity_is_private_and_never_overwritten() {
        let path = std::env::temp_dir().join(format!(
            "roamrun-zt-{}",
            u128::from_le_bytes(random().unwrap()[..16].try_into().unwrap())
        ));
        let public = identity(&path).unwrap();
        assert!(identity(&path).is_err());
        assert_eq!(
            B64.encode(secret(&path).unwrap().verifying_key().as_bytes()),
            public
        );
        std::fs::remove_file(path).unwrap();
    }
}
