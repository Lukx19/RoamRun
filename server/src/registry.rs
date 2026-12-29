use crate::*;
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    pub ip: Ipv4Addr,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub name: String,
    pub ip: Ipv4Addr,
    pub interface: String,
}
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Phone {
    pub name: String,
    pub ip: Ipv4Addr,
    pub lan: Ipv4Addr,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub host: Option<Peer>,
    pub introducer: Option<Peer>,
    #[serde(default)]
    pub additional: Vec<Peer>,
    #[serde(default)]
    pub android_vpn: Vec<Ipv4Addr>,
    #[serde(default)]
    pub iphone_vpn: Vec<Ipv4Addr>,
    pub relay: Relay,
    pub device: Phone,
}
pub fn local(ip: Ipv4Addr) -> bool {
    ip.is_private() && !matches!(ip.octets()[3], 0 | 255)
}
fn shared(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [100, 64..=127, _, _])
}
pub fn vpn_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || shared(ip)
}
pub const MAX_COMPUTERS: usize = 32;

impl Policy {
    // Use the same validation for HTTP requests and the persisted roster.
    pub fn check_computer(&self, db: &Registry, peer: &Peer) -> Res<()> {
        if self.computers().count() >= MAX_COMPUTERS {
            return Err("computer-limit");
        }
        let name = &peer.name;
        if name.len() > 48
            || !name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || self.computers().any(|c| c.name.eq_ignore_ascii_case(name))
            || self.relay.name.eq_ignore_ascii_case(name)
            || self.device.name.eq_ignore_ascii_case(name)
            || db.is_ios(name)
            || db.is_android(name)
        {
            return Err("computer-name");
        }
        let ip = peer.ip;
        if !vpn_ip(ip)
            || self.reserved(ip)
            || self.device.lan == ip
            || self.iphone_vpn.contains(&ip)
            || self.android_vpn.contains(&ip)
            || db.apple_addresses(self, ip)
            || db.used_by_android("", ip)
        {
            return Err("computer-address");
        }
        Ok(())
    }

    // The default preserves existing small-LAN deployments. For routed VPNs
    // the operator can instead name the exact Android destinations.
    pub fn on_vpn(&self, ip: Ipv4Addr) -> bool {
        if !self.android_vpn.is_empty() {
            return self.android_vpn.contains(&ip);
        }
        if shared(self.relay.ip) {
            return shared(ip);
        }
        local(ip) && ip.octets()[..3] == self.relay.ip.octets()[..3]
    }
    pub fn computers(&self) -> impl Iterator<Item = &Peer> {
        self.host
            .iter()
            .chain(self.introducer.iter())
            .chain(self.additional.iter())
    }
    pub fn reserved(&self, ip: Ipv4Addr) -> bool {
        ip == self.relay.ip || ip == self.device.ip || self.computers().any(|c| c.ip == ip)
    }
    fn validate(&self) -> Res<()> {
        let mut names = HashSet::new();
        let mut ips = HashSet::new();
        for (name, ip) in self.computers().map(|p| (&p.name, p.ip)).chain([
            (&self.device.name, self.device.ip),
            (&self.relay.name, self.relay.ip),
        ]) {
            require(
                vpn_ip(ip)
                    && ips.insert(ip)
                    && names.insert(name)
                    && !name.is_empty()
                    && name.len() <= 48
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            )?;
        }
        require(
            self.computers().count() <= MAX_COMPUTERS
                && self.iphone_vpn.iter().all(|ip| {
                    vpn_ip(*ip)
                        && !self.reserved(*ip)
                        && !self.android_vpn.contains(ip)
                        && *ip != self.device.lan
                })
                && local(self.device.lan)
                && !self.reserved(self.device.lan)
                && !self.on_vpn(self.device.lan)
                && self
                    .android_vpn
                    .iter()
                    .all(|ip| vpn_ip(*ip) && !self.reserved(*ip)),
        )
    }
}
// Preserve legacy defaults. Additional profiles are written only after explicit configuration.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    key: String,
    pub accounts: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub computers: Vec<Peer>,
    pub lan: Ipv4Addr,
    pub spent: Vec<String>,
    pub android: BTreeMap<String, Value>,
    pub pending: Option<Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub iphones: BTreeMap<String, Phone>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub androids: BTreeMap<String, BTreeMap<String, Value>>,
}
pub struct Store {
    dir: PathBuf,
    pub db: Registry,
    pub signer: SigningKey,
}
impl Store {
    pub fn load(dir: &Path, policy: &mut Policy) -> Res<Self> {
        policy.validate()?;
        let path = dir.join("registry.json");
        let existing = path.try_exists().map_err(|_| "storage")?;
        let db: Registry = if existing {
            serde_json::from_slice(&fs::read(path).map_err(|_| "storage")?)
                .map_err(|_| "registry")?
        } else {
            Registry {
                key: SigningKey::generate(&mut OsRng)
                    .to_pkcs8_pem(Default::default())
                    .map_err(|_| "key")?
                    .to_string(),
                accounts: BTreeMap::new(),
                computers: Vec::new(),
                lan: policy.device.lan,
                spent: vec![],
                android: BTreeMap::new(),
                pending: None,
                labels: BTreeMap::new(),
                iphones: BTreeMap::new(),
                androids: BTreeMap::new(),
            }
        };
        let signer = SigningKey::from_pkcs8_pem(&db.key).map_err(|_| "key")?;
        require(local(db.lan) && !policy.on_vpn(db.lan) && !policy.reserved(db.lan))?;
        for peer in &db.computers {
            policy.check_computer(&db, peer)?;
            policy.additional.push(peer.clone());
        }
        db.validate_profiles(policy)?;
        for (name, key) in &db.accounts {
            require(policy.computers().any(|p| p.name == *name) && verify_key(key).is_ok())?;
        }
        let store = Self {
            dir: dir.into(),
            db,
            signer,
        };
        if !existing {
            store.save(&store.db).map_err(|_| "storage")?
        }
        Ok(store)
    }
    fn save(&self, next: &Registry) -> std::io::Result<()> {
        let tmp = self
            .dir
            .join(format!(".registry-{:032x}", rand::random::<u128>()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(next)?)?;
        f.sync_all()?;
        fs::rename(tmp, self.dir.join("registry.json"))?;
        File::open(&self.dir)?.sync_all()
    }
    pub fn change(&mut self, update: impl FnOnce(&mut Registry)) {
        let mut next = self.db.clone();
        update(&mut next);
        // Stop dispatch on any durability failure. Restart reads the last atomic snapshot.
        if self.save(&next).is_err() {
            eprintln!("Registry write failed");
            std::process::exit(1)
        }
        self.db = next;
    }
}
