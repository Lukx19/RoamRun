use crate::*;
use registry::{Policy, Store, local, vpn_ip};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use tokio::{net::TcpStream, sync::watch};

pub struct Lab {
    pub codes: enrollment::Codes,
    pub policy: Policy,
    pub store: Store,
    pub current: Option<Attempt>,
    pub live: HashMap<String, Value>,
    pub invites: HashMap<String, Value>,
    pub nonces: HashMap<String, u64>,
}
pub struct Attempt {
    pub id: String,
    pub action: String,
    pub host: String,
    pub near: Option<String>,
    pub jobs: HashMap<String, Value>,
    pub phase: &'static str,
    pub contact: bool,
    pub forward: bool,
    pub reason: Option<&'static str>,
    pub slots: HashMap<u8, TcpStream>,
    pub control: bool,
    pub stop: watch::Sender<bool>,
    until: u64,
    end: u64,
    claim: String,
    offer: Option<Value>,
    sealed: bool,
    paired: bool,
    android: Option<Value>,
}
impl Attempt {
    pub fn running(&self) -> bool {
        !*self.stop.borrow()
    }
    pub fn participant(&self, name: &str) -> bool {
        self.host == name || self.near.as_deref() == Some(name)
    }
}
fn wrap(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| decode::<65>(s).ok())
        .is_some_and(|b| b[0] == 4)
}
fn valid_box(b: &Value) -> bool {
    b.as_object().is_some_and(|o| o.len() == 3)
        && wrap(&b["pub"])
        && b["iv"].as_str().is_some_and(|s| decode::<12>(s).is_ok())
        && b["data"].as_str().is_some_and(|s| decode::<22>(s).is_ok())
}
fn port(v: &Value) -> bool {
    matches!(v.as_u64(), Some(30000..=65535)) && !matches!(v.as_u64(), Some(38443 | 41830))
}
fn addr(v: &Value) -> Res<Ipv4Addr> {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .filter(|ip| local(*ip))
        .ok_or("check-address")
}
impl Lab {
    pub fn new(policy: Policy, dir: &Path) -> Res<Self> {
        let store = Store::load(dir, &policy)?;
        Ok(Self {
            codes: Default::default(),
            policy,
            store,
            current: None,
            live: HashMap::new(),
            invites: HashMap::new(),
            nonces: HashMap::new(),
        })
    }
    pub fn phone(&self) -> Value {
        let mut p = json!(self.policy.device);
        p["lan"] = json!(self.store.db.lan);
        p
    }
    fn online(&self, n: &str, t: u64) -> bool {
        self.live
            .get(n)
            .and_then(|r| r["last"].as_u64())
            .is_some_and(|v| t.abs_diff(v) < 12000)
    }
    pub fn active(&self) -> Option<&Attempt> {
        self.current.as_ref().filter(|a| a.running())
    }
    pub fn finish(&mut self, phase: &'static str, t: u64) {
        let Some(a) = self.current.as_mut().filter(|a| a.running()) else {
            return;
        };
        a.stop.send_replace(true);
        a.jobs.clear();
        a.slots.clear();
        a.offer = None;
        a.claim.clear();
        a.end = t;
        a.phase = phase;
        self.store.change(|db| {
            if phase == "connected"
                && let Some(data) = a.android.take()
            {
                db.android.insert(a.host.clone(), data);
            }
            if phase != "review" {
                db.pending = None
            }
        });
    }
    pub fn sweep(&mut self, t: u64) {
        self.codes.sweep(t);
        self.invites
            .retain(|_, r| r["until"].as_u64().unwrap_or_default() > t);
        self.nonces.retain(|_, until| *until > t);
        if let Some(a) = self.current.as_mut()
            && a.offer
                .as_ref()
                .is_some_and(|b| b["until"].as_u64().unwrap_or_default() <= t)
        {
            a.offer = None;
        }
        if let Some(a) = self.active()
            && (t >= a.end
                || (!a.jobs.is_empty() && t >= a.until)
                || !self.online(&a.host, t)
                || a.near.as_ref().is_some_and(|n| !self.online(n, t)))
        {
            self.finish(if a.contact { "review" } else { "expired" }, t);
        }
    }
    fn status(&self, t: u64) -> Value {
        let computers:Vec<_>=self.policy.computers().map(|p|{
            let n=&p.name;
            let r=self.live.get(n).unwrap_or(&Value::Null);
            let offer=self.invites.get(n).unwrap_or(&Value::Null);
            let online=self.online(n,t);
            json!({"name":n,"enrolled":self.store.db.accounts.contains_key(n),"online":online,
                "awaitingCode":self.codes.waiting(n),"pending":offer["request"]["fingerprint"],"platform":r["platform"].as_str().or(offer["request"]["platform"].as_str()),
                "canLocal":r["canLocal"]==true,"canForward":r["canForward"]==true,"canReplace":r["canReplace"]==true,"canInstall":r["canInstall"]==true,
                "arch":r["arch"],"revision":r["revision"],"adb":r["adb"]==true,"saved":r["saved"],
                "near":online&&r["near"]==true,"wrap":online.then_some(&r["wrap"]),"last":r["last"],"android":self.store.db.android.get(n)})
        }).collect();
        let attempt=self.current.as_ref().map(|a|json!({"id":a.id,"action":a.action,"host":a.host,"near":a.near,
            "phase":a.phase,"forward":a.forward,"reason":a.reason,"active":a.running(),"ends":a.end,"code":a.offer.is_some(),"paired":a.paired}));
        json!({"computers":computers,"device":self.phone(),"attempt":attempt,"review":self.store.db.pending.is_some()&&self.active().is_none()})
    }
    fn enroll(&mut self, action: &str, d: &Value, t: u64) -> Res<Option<Value>> {
        let name = field(d, "name")?;
        let p = self
            .policy
            .computers()
            .find(|p| p.name == name)
            .ok_or(DENY)?;
        if action == "revoke" {
            self.store.change(|db| {
                db.accounts.remove(name);
                db.android.remove(name);
            });
            self.live.remove(name);
        } else {
            require(!self.store.db.accounts.contains_key(name))?;
            if action == "profile" {
                return Ok(Some(
                    json!({"name":name,"ip":p.ip,"server":self.policy.relay.ip,"key":B64.encode(self.store.signer.verifying_key().as_bytes())}),
                ));
            }
            if action == "invite" {
                require(!self.codes.waiting(name))?;
                let until = t + 300000;
                let offer = json!({"config":{"name":name,"ip":p.ip,"server":self.policy.relay.ip,
                    "key":B64.encode(self.store.signer.verifying_key().as_bytes())},
                    "token":URL.encode(rand::random::<[u8;24]>()),"until":until});
                let invitation = URL.encode(offer.to_string());
                self.invites.insert(name.to_owned(), offer);
                return Ok(Some(json!({"invitation":invitation,"until":until})));
            }
            let r = &self.invites.get(name).ok_or(DENY)?["request"];
            let key = field(r, "public")?.to_owned();
            require(
                field(r, "fingerprint")? == field(d, "fingerprint")?
                    && !self.store.db.accounts.values().any(|k| k == &key),
            )?;
            self.store.change(|db| {
                db.accounts.insert(name.to_owned(), key);
            });
        }
        self.invites.remove(name);
        self.codes.remove(name);
        Ok(None)
    }
    pub fn owner(&mut self, d: Value, t: u64) -> Res<Value> {
        self.sweep(t);
        let action = field(&d, "action")?;
        let keys: &[&str] = match action {
            "status" | "discovery" => &[],
            "open" => &["id", "secret"],
            "cancel" => &["id"],
            "review" => &["confirm"],
            "lan" => &["lan"],
            "profile" | "invite" | "revoke" => &["name"],
            "lookup" => &["pin"],
            "confirm" => &["name", "ticket"],
            "approve" => &["name", "fingerprint"],
            "pair" | "replace" | "forward" | "forward-replace" | "local-pair" | "local-replace" => {
                &["host", "id", "wrap", "claim", "near"]
            }
            "test" | "test-wifi" => &["host", "id"],
            "install-adb" => &["host", "id", "accepted"],
            "android" => &[
                "host", "id", "address", "connect", "overlay", "pair", "wrap", "box",
            ],
            "reconnect" => &["host", "id", "address", "connect", "overlay"],
            _ => return Err(DENY),
        };
        require(d.as_object().is_some_and(|o| {
            o.len() == keys.len() + 1 && keys.iter().all(|k| o.contains_key(*k))
        }))?;
        match action {
            "discovery" => {
                return Ok(
                    json!({"server":self.policy.relay.ip,"key":B64.encode(self.store.signer.verifying_key().as_bytes())}),
                );
            }
            "status" => {}
            "open" | "cancel" => {
                let a = self
                    .current
                    .as_mut()
                    .filter(|a| a.running() && d["id"] == a.id)
                    .ok_or(DENY)?;
                if action == "open" {
                    let digest = format!("{:x}", Sha256::digest(field(&d, "secret")?.as_bytes()));
                    require(bool::from(digest.as_bytes().ct_eq(a.claim.as_bytes())))?;
                    return a.offer.take().ok_or(DENY);
                }
                self.finish(
                    if self.active().is_some_and(|a| a.contact) {
                        "review"
                    } else {
                        "cancelled"
                    },
                    t,
                );
            }
            _ if self.active().is_some() => return Err("busy"),
            "review" => {
                require(self.store.db.pending.is_some() && d["confirm"] == true)?;
                self.store.change(|db| db.pending = None);
                self.current = None;
            }
            "lan" => {
                let ip = addr(&d["lan"])?;
                if self.policy.on_vpn(ip) || self.policy.reserved(ip) {
                    return Err("check-address");
                }
                self.store.change(|db| db.lan = ip);
                for r in self.live.values_mut() {
                    r["near"] = json!(false)
                }
            }
            "lookup" => return self.review_code(&d, t),
            "confirm" => self.confirm_code(&d)?,
            "profile" | "invite" | "approve" | "revoke" => {
                if let Some(reply) = self.enroll(action, &d, t)? {
                    return Ok(reply);
                }
            }
            _ => self.start(action, &d, t)?,
        }
        Ok(self.status(t))
    }
    fn start(&mut self, action: &str, d: &Value, t: u64) -> Res<()> {
        if self.store.db.pending.is_some() {
            return Err("busy");
        }
        let id = field(d, "id")?.to_owned();
        if !hex(&id, 32) || self.store.db.spent.contains(&id) {
            return Err("duplicate");
        }
        let host = field(d, "host")?;
        if !self.online(host, t) || !self.store.db.accounts.contains_key(host) {
            return Err("offline");
        }
        let h = &self.live[host];
        let until = t + 30000;
        let replacing = matches!(action, "replace" | "local-replace" | "forward-replace");
        let forward = matches!(action, "forward" | "forward-replace");
        let local_pair = matches!(action, "local-pair" | "local-replace");
        let mut a = Attempt {
            id: id.clone(),
            action: if local_pair {
                "local-pair"
            } else if replacing || forward {
                "pair"
            } else {
                action
            }
            .into(),
            host: host.into(),
            near: None,
            phase: "starting",
            until,
            end: t + 110000,
            sealed: false,
            paired: false,
            control: false,
            contact: false,
            forward,
            reason: None,
            claim: String::new(),
            offer: None,
            android: None,
            jobs: HashMap::new(),
            slots: HashMap::new(),
            stop: watch::channel(false).0,
        };
        let mut job =
            json!({"id":id,"action":action,"until":until,"role":"host","device":self.phone()});
        let row = |p: &registry::Peer| json!({"name":p.name,"ip":p.ip,"interface":self.live[&p.name]["interface"],"public":self.store.db.accounts[&p.name]});
        if matches!(
            action,
            "pair" | "replace" | "forward" | "forward-replace" | "local-pair" | "local-replace"
        ) {
            if replacing {
                require(h["canReplace"] == true && h["saved"] == "saved")?;
            } else if h["saved"] != "missing" {
                return Err("already-saved");
            }
            require(wrap(&d["wrap"]) && hex(field(d, "claim")?, 64))?;
            a.end = t + 420000;
            a.claim = field(d, "claim")?.into();
            job["wrap"] = d["wrap"].clone();
        }
        match action {
            "install-adb" => {
                require(
                    d["accepted"] == true
                        && h["canInstall"] == true
                        && h["adb"] == false
                        && matches!(h["platform"].as_str(), Some("windows" | "macos")),
                )?;
                job = json!({"action":action,"id":id,"until":until,"role":"host","accepted":true});
            }
            "local-pair" | "local-replace" | "test-wifi" => {
                require(h["canLocal"] == true && h["near"] == true)?;
                if local_pair {
                    require(d["near"] == host)?;
                } else {
                    require(h["saved"] == "saved")?;
                }
                let owner = self
                    .policy
                    .computers()
                    .find(|p| p.name == host)
                    .ok_or(DENY)?;
                job["profile"] = json!({"host":row(owner),"device":self.phone()});
            }
            "pair" | "replace" | "forward" | "forward-replace" => {
                require(!forward || h["canForward"] == true)?;
                let near = self
                    .policy
                    .computers()
                    .find(|p| {
                        p.name != host
                            && (d["near"] == "auto" || d["near"] == p.name)
                            && self.online(&p.name, t)
                            && self.live[&p.name]["near"] == true
                            && (!forward || self.live[&p.name]["canForward"] == true)
                            && self.store.db.accounts.contains_key(&p.name)
                    })
                    .ok_or("no-nearby")?;
                let owner = self
                    .policy
                    .computers()
                    .find(|p| p.name == host)
                    .ok_or(DENY)?;
                a.near = Some(near.name.clone());
                job["profile"] = json!({"host":row(owner),"introducer":row(near),"device":self.phone(),"relay":self.policy.relay});
                let mut second = job.clone();
                second["role"] = json!("near");
                second["action"] = json!(if forward { "forward" } else { "pair" });
                a.jobs.insert(near.name.clone(), second);
            }
            "test" => {
                if h["saved"] != "saved" {
                    return Err("no-record");
                }
            }
            "android" | "reconnect" => {
                if h["adb"] != true {
                    return Err("no-adb");
                }
                let ip: Ipv4Addr = field(d, "address")?.parse().map_err(|_| "check-address")?;
                if !vpn_ip(ip) {
                    return Err("check-address");
                }
                if self.policy.reserved(ip) || !port(&d["connect"]) {
                    return Err("check-address");
                }
                if d["overlay"].as_bool() != Some(self.policy.on_vpn(ip))
                    || (!self.policy.on_vpn(ip) && !local(ip))
                {
                    return Err("check-network");
                }
                let data = json!({"address":ip,"connect":d["connect"],"overlay":d["overlay"]});
                for k in ["address", "connect", "overlay"] {
                    job[k] = data[k].clone()
                }
                a.android = Some(data);
                if action == "android" {
                    if !port(&d["pair"])
                        || d["connect"] == d["pair"]
                        || !valid_box(&d["box"])
                        || d["wrap"] != h["wrap"]
                    {
                        return Err("check-ports");
                    }
                    job["pair"] = d["pair"].clone();
                    job["box"] = d["box"].clone();
                }
            }
            _ => return Err(DENY),
        }
        a.jobs.insert(host.into(), job);
        self.store.change(|db| {
            if db.spent.len() >= 4096 {
                db.spent.drain(..db.spent.len() - 4095);
            }
            db.spent.push(id);
            db.pending = Some(json!({"host":host,"action":action}));
        });
        self.current = Some(a);
        Ok(())
    }
    pub fn update(&mut self, name: &str, e: &Value, t: u64) {
        let Some(a) = self.current.as_mut().filter(|a| {
            a.running() && e["id"] == a.id && a.participant(name) && !a.jobs.contains_key(name)
        }) else {
            return;
        };
        let host = name == a.host;
        let local = host && a.action == "local-pair";
        if local && !a.contact && matches!(e["stage"].as_str(), Some("contact" | "sealed")) {
            a.reason = None;
            a.contact = true;
            a.phase = "contact";
        }
        let apple = a.action == "pair" || local;
        let listener = local || (a.forward && !host);
        match e["stage"].as_str() {
            Some("wrong-source") if listener && !a.contact => a.reason = Some("wrong-source"),
            Some(stage)
                if listener
                    && !a.contact
                    && matches!(
                        stage,
                        "listener-failed" | "bonjour-failed" | "relay-failed" | "route-failed"
                    ) =>
            {
                a.reason = Some(match stage {
                    "listener-failed" => "listener-failed",
                    "bonjour-failed" => "bonjour-failed",
                    "relay-failed" => "relay-failed",
                    _ => "route-failed",
                });
                self.finish("failed", t);
            }
            // Only the owning worker has the Apple handshake state. The
            // introducer losing its stream is never proof of a safe retry.
            Some(stage @ ("before-pin-closed" | "before-pin-timeout"))
                if host && apple && !a.sealed && a.phase != "verifying" =>
            {
                a.reason = Some(if stage == "before-pin-closed" {
                    "before-pin-closed"
                } else {
                    "before-pin-timeout"
                });
                self.finish("failed", t)
            }
            Some("display-failed") if host && apple => {
                a.reason = Some("display-failed");
                self.finish("review", t);
            }
            Some("verifying") if host && apple && a.contact => {
                a.offer = None;
                a.phase = "verifying";
            }

            Some("failed") if host || !a.contact => {
                if a.phase == "verifying" {
                    a.reason = Some("verify-failed");
                }
                let phase = if a.contact { "review" } else { "failed" };
                self.finish(phase, t)
            }
            Some("done") if host && a.action == "install-adb" => self.finish(
                if self.live[name]["adb"] == true {
                    "installed"
                } else {
                    "failed"
                },
                t,
            ),
            Some("done") if host && (!(a.action == "pair" || local) || a.contact) => {
                self.finish("connected", t)
            }
            Some("ready") if (!host || local) && !a.contact => a.phase = "ready",
            Some("paired") if host && a.action == "android" => {
                a.paired = true;
                a.phase = "checking"
            }
            Some("sealed")
                if host
                    && (a.action == "pair" || local)
                    && a.contact
                    && !a.sealed
                    && valid_box(&e["box"]) =>
            {
                a.sealed = true;
                a.offer = Some(json!({"box":e["box"],"until":t+60000}));
                a.phase = "code";
            }
            _ => {}
        }
    }
}
