//! The original pair of profiles keeps the original registry fields and aliases.
//! Display labels never become worker filenames.
use crate::*;
use registry::{Phone, Policy, Registry, local, vpn_ip};
use std::collections::{BTreeMap, HashSet};

pub const IOS: &str = "ios";
pub const ANDROID: &str = "android";
const MAX_EXTRA: usize = 7;

fn android_action(action: &Value) -> bool {
    matches!(
        action.as_str(),
        Some("android" | "reconnect" | "install-adb")
    )
}

// Pending attempts from the original registry have no explicit profile.
pub fn pending_profile(p: &Value) -> &str {
    p["deviceId"]
        .as_str()
        .unwrap_or(if android_action(&p["action"]) {
            ANDROID
        } else {
            IOS
        })
}

fn valid_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.trim() == name
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || " -_.'’()".contains(c))
        && name.chars().any(char::is_alphanumeric)
}

impl Registry {
    pub fn is_ios(&self, id: &str) -> bool {
        id == IOS || self.iphones.contains_key(id)
    }
    pub fn is_android(&self, id: &str) -> bool {
        id == ANDROID || self.androids.contains_key(id)
    }
    pub fn endpoints(&self, id: &str) -> &BTreeMap<String, Value> {
        self.androids.get(id).unwrap_or(&self.android)
    }
    pub fn endpoints_mut(&mut self, id: &str) -> &mut BTreeMap<String, Value> {
        if id == ANDROID {
            &mut self.android
        } else {
            self.androids
                .get_mut(id)
                .expect("validated Android profile")
        }
    }
    pub fn apple_addresses(&self, policy: &Policy, ip: Ipv4Addr) -> bool {
        policy.device.ip == ip
            || self.lan == ip
            || self.iphones.values().any(|d| d.ip == ip || d.lan == ip)
    }
    pub fn used_by_android(&self, except: &str, ip: Ipv4Addr) -> bool {
        let addr = ip.to_string();
        std::iter::once(ANDROID)
            .chain(self.androids.keys().map(String::as_str))
            .any(|id| id != except && self.endpoints(id).values().any(|r| r["address"] == addr))
    }
    fn ids(&self) -> impl Iterator<Item = &str> {
        [IOS, ANDROID].into_iter().chain(
            self.iphones
                .keys()
                .chain(self.androids.keys())
                .map(String::as_str),
        )
    }
    fn label(&self, id: &str) -> &str {
        self.labels
            .get(id)
            .map(String::as_str)
            .unwrap_or(if id == IOS { "iPhone" } else { "Android" })
    }
    pub fn catalog(&self) -> Vec<Value> {
        self.ids().map(|id|json!({"id":id,"kind":if self.is_ios(id){IOS}else{ANDROID},"label":self.label(id)})).collect()
    }
    fn check_label(&self, id: &str, name: &str) -> Res<()> {
        if !valid_label(name)
            || self
                .ids()
                .any(|other| other != id && self.label(other).to_lowercase() == name.to_lowercase())
        {
            return Err("device-name");
        }
        Ok(())
    }
    pub fn validate_profiles(&self, policy: &Policy) -> Res<()> {
        require(self.iphones.len() <= MAX_EXTRA && self.androids.len() <= MAX_EXTRA)?;
        require(!policy.iphone_vpn.contains(&self.lan))?;
        if let Some(p) = &self.pending {
            require(p.get("deviceId").is_none_or(Value::is_string))?;
            let id = pending_profile(p);
            require(if android_action(&p["action"]) {
                self.is_android(id)
            } else {
                self.is_ios(id)
            })?;
        }
        let mut addresses = HashSet::from([policy.device.ip, self.lan]);
        for (id, d) in &self.iphones {
            require(
                id == &d.name
                    && id.strip_prefix("ios-").is_some_and(|s| hex(s, 16))
                    && policy.computers().all(|c| c.name != *id)
                    && policy.relay.name != *id
                    && !policy.device.name.eq_ignore_ascii_case(id)
                    && self.labels.contains_key(id)
                    && policy.iphone_vpn(d.ip)
                    && local(d.lan)
                    && !policy.on_vpn(d.lan)
                    && !policy.iphone_vpn.contains(&d.lan)
                    && !policy.reserved(d.ip)
                    && !policy.reserved(d.lan)
                    && addresses.insert(d.ip)
                    && addresses.insert(d.lan),
            )?;
        }
        for (id, endpoints) in &self.androids {
            require(
                id.strip_prefix("android-").is_some_and(|s| hex(s, 16))
                    && self.labels.contains_key(id)
                    && endpoints.keys().all(|h| self.accounts.contains_key(h)),
            )?;
        }
        for (id, label) in &self.labels {
            require(self.is_ios(id) || self.is_android(id))?;
            self.check_label(id, label)?;
        }
        Ok(())
    }
}

// Use the existing private VPN range unless the operator supplied specific, routed peers.
impl Policy {
    fn iphone_vpn(&self, ip: Ipv4Addr) -> bool {
        vpn_ip(ip)
            && !self.android_vpn.contains(&ip)
            && if self.iphone_vpn.is_empty() {
                if self.device.ip.octets()[0] == 100 {
                    ip.octets()[0] == 100
                } else {
                    ip.octets()[..3] == self.device.ip.octets()[..3]
                }
            } else {
                self.iphone_vpn.contains(&ip)
            }
    }
}

impl Lab {
    pub fn device(&self, id: &str) -> Res<Phone> {
        if id == IOS {
            let mut d = self.policy.device.clone();
            d.lan = self.store.db.lan;
            Ok(d)
        } else {
            self.store
                .db
                .iphones
                .get(id)
                .cloned()
                .ok_or("unknown-device")
        }
    }
    pub fn add_device(&mut self, d: &Value) -> Res<String> {
        let kind = field(d, "kind")?;
        let label = field(d, "label")?;
        let id = format!("{kind}-{:016x}", rand::random::<u64>());
        let db = &self.store.db;
        db.check_label(&id, label)?;
        require(!db.is_ios(&id) && !db.is_android(&id))?;
        match kind {
            IOS => {
                if db.iphones.len() >= MAX_EXTRA {
                    return Err("device-limit");
                }
                let ip = field(d, "ip")?.parse().map_err(|_| "check-address")?;
                let lan = field(d, "lan")?.parse().map_err(|_| "check-address")?;
                if !self.policy.iphone_vpn(ip)
                    || !local(lan)
                    || self.policy.on_vpn(lan)
                    || self.policy.iphone_vpn.contains(&lan)
                    || ip == lan
                    || [ip, lan].iter().any(|&a| {
                        self.policy.reserved(a)
                            || db.apple_addresses(&self.policy, a)
                            || db.used_by_android("", a)
                    })
                {
                    return Err("device-address");
                }
                require(
                    self.policy.computers().all(|p| p.name != id)
                        && self.policy.relay.name != id
                        && !self.policy.device.name.eq_ignore_ascii_case(&id),
                )?;
                self.store.change(|db| {
                    db.iphones.insert(
                        id.clone(),
                        Phone {
                            name: id.clone(),
                            ip,
                            lan,
                        },
                    );
                    db.labels.insert(id.clone(), label.into());
                });
            }
            ANDROID => {
                if db.androids.len() >= MAX_EXTRA {
                    return Err("device-limit");
                }
                self.store.change(|db| {
                    db.androids.insert(id.clone(), BTreeMap::new());
                    db.labels.insert(id.clone(), label.into());
                });
            }
            _ => return Err(DENY),
        }
        Ok(id)
    }
    pub fn rename_device(&mut self, id: &str, name: &str) -> Res<()> {
        self.store.db.check_label(id, name)?;
        self.store.change(|db| {
            db.labels.insert(id.into(), name.into());
        });
        Ok(())
    }
    pub fn update_lan(&mut self, id: &str, ip: Ipv4Addr) -> Res<()> {
        if self.device(id)?.lan == ip {
            return Ok(());
        }
        let db = &self.store.db;
        if !local(ip)
            || self.policy.on_vpn(ip)
            || self.policy.iphone_vpn.contains(&ip)
            || self.policy.reserved(ip)
            || db.apple_addresses(&self.policy, ip)
            || db.used_by_android("", ip)
        {
            return Err("device-address");
        }
        self.store.change(|db| {
            if id == IOS {
                db.lan = ip
            } else if let Some(device) = db.iphones.get_mut(id) {
                device.lan = ip
            }
        });
        // The last result refers to the previous Wi-Fi address.
        if self
            .current
            .as_ref()
            .is_some_and(|a| !a.running() && a.device_id == id)
        {
            self.current = None;
        }
        self.results.retain(|(device, _), _| device != id);
        for r in self.live.values_mut() {
            if id == IOS {
                r["near"] = json!(false)
            }
            if let Some(reports) = r["phones"].as_object_mut() {
                reports.remove(id);
            }
        }
        Ok(())
    }
    // Ignore reports from before the address changed, including an in-flight poll.
    pub fn report<'a>(&self, id: &str, r: &'a Value) -> &'a Value {
        if id == IOS && r.get("phones").is_none() {
            return r;
        }
        let row = &r["phones"][id];
        let Ok(device) = self.device(id) else {
            return &Value::Null;
        };
        if row["ip"] == device.ip.to_string()
            && row["lan"] == device.lan.to_string()
            && matches!(
                row["saved"].as_str(),
                Some("missing" | "saved" | "locked" | "conflict" | "blocked" | "unknown")
            )
        {
            row
        } else {
            &Value::Null
        }
    }
}
