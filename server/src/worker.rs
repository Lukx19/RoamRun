use crate::*;
use ed25519_dalek::{Signature, Signer};
use tokio::{net::TcpStream, sync::watch};

impl Lab {
    pub fn poll(&mut self, ip: Ipv4Addr, packet: &Value, t: u64) -> Res<Value> {
        self.sweep(t);
        let body = field(packet, "body")?;
        require(body.len() < 4096)?;
        let mut r: Value = serde_json::from_str(body).map_err(|_| DENY)?;
        // A first signed code request may omit the alias. Only the transport
        // source selects its configured slot. Ordinary polls require both.
        let claimed = field(&r, "name")?;
        let name = self
            .policy
            .computers()
            .find(|p| p.ip == ip)
            .ok_or(DENY)?
            .name
            .clone();
        let discovering = claimed.is_empty() && field(&r, "invite")?.starts_with("code-v1:");
        require(r["ip"] == ip.to_string() && (claimed == name || discovering))?;
        let nonce = field(&r, "nonce")?.to_owned();
        require(
            URL.decode(&nonce).is_ok_and(|v| v.len() == 24)
                && !self.nonces.contains_key(&nonce)
                && self.nonces.len() < 1024
                && r["at"].as_u64().is_some_and(|at| at.abs_diff(t) < 30000),
        )?;
        let public = field(&r, "public")?.to_owned();
        let key = verify_key(&public)?;
        key.verify_strict(
            format!("rr-worker-v1\n{body}").as_bytes(),
            &Signature::from_bytes(&decode(field(packet, "sig")?)?),
        )
        .map_err(|_| DENY)?;
        let iface = field(&r, "interface")?;
        let rev = field(&r, "revision")?;
        require(
            !iface.is_empty()
                && iface.len() <= 160
                && !iface.chars().any(char::is_control)
                && decode::<65>(field(&r, "wrap")?)?[0] == 4
                && matches!(field(&r, "platform")?, "windows" | "macos" | "linux")
                && matches!(field(&r, "arch")?, "aarch64" | "x86_64")
                && matches!(
                    field(&r, "saved")?,
                    "saved" | "missing" | "locked" | "conflict" | "blocked" | "unknown"
                )
                && (rev == "development" || hex(rev, 40)),
        )?;
        self.nonces.insert(nonce.clone(), t + 61000);
        let mut state = "revoked";
        let mut active = String::new();
        let mut launch = None;
        let mut pin = None;
        let invite = field(&r, "invite")?;
        match self.store.db.accounts.get(&name) {
            Some(k) if k == &public => {
                state = "approved";
                if invite.is_empty() {
                    let event = r["event"].take();
                    r["last"] = json!(t);
                    self.live.insert(name.clone(), r);
                    self.update(&name, &event, t);
                    if let Some(a) = self
                        .current
                        .as_mut()
                        .filter(|a| a.running() && a.participant(&name))
                    {
                        active = a.id.clone();
                        launch = a.jobs.remove(&name);
                        if launch.is_some() {
                            if a.jobs.is_empty() {
                                a.phase = if matches!(a.action.as_str(), "pair" | "local-pair") {
                                    "discovering"
                                } else if a.action == "install-adb" {
                                    "installing"
                                } else {
                                    "checking"
                                }
                            }
                            if matches!(a.action.as_str(), "android" | "reconnect") {
                                a.contact = true
                            }
                        }
                    }
                }
            }
            None if invite.starts_with("code-v1:") => {
                require(
                    !self.store.db.accounts.values().any(|k| k == &public)
                        && self
                            .invites
                            .get(&name)
                            .is_none_or(|o| o["request"].is_null()),
                )?;
                pin = Some(self.codes.display(
                    &name,
                    &public,
                    &invite[8..],
                    field(&r, "platform")?,
                    t,
                )?);
                self.invites.remove(&name);
                state = "display";
            }
            None if !invite.is_empty() => {
                let offer = self.invites.get_mut(&name).ok_or(DENY)?;
                require(
                    offer["token"] == invite
                        && (offer["request"].is_null() || offer["request"]["public"] == public)
                        && !self.store.db.accounts.values().any(|k| k == &public),
                )?;
                let fingerprint = URL.encode(&Sha256::digest(key.as_bytes())[..12]);
                offer["request"] =
                    json!({"fingerprint":fingerprint,"public":public,"platform":r["platform"]});
                state = "pending";
            }
            _ => {}
        }
        let device = if state == "approved" {
            self.phone()
        } else {
            json!({"ip":"0.0.0.0","lan":"0.0.0.0","name":"none"})
        };
        let phones = if state == "approved" {
            json!(self.store.db.iphones)
        } else {
            json!({})
        };
        let body=json!({"phones":phones,"at":t,"name":name,"state":state,"pin":pin,"nonce":nonce,"active":active,"launch":launch,"device":device}).to_string();
        let sig = self
            .store
            .signer
            .sign(format!("rr-reply-v1\n{body}").as_bytes());
        Ok(json!({"body":body,"sig":B64.encode(sig.to_bytes())}))
    }

    fn allowed_slot(&self, name: &str, role: u8) -> Res<&control::Attempt> {
        let a = self.active().ok_or(DENY)?;
        require(
            a.action == "pair"
                && !a.jobs.contains_key(name)
                && !a.slots.contains_key(&role)
                && match role {
                    1 => !a.control && a.host == name,
                    2 => !a.control && a.near.as_deref() == Some(name),
                    3 => a.control && !a.contact && a.host == name,
                    5 => {
                        a.forward
                            && a.control
                            && !a.contact
                            && a.near.as_deref() == Some(name)
                            && a.slots.contains_key(&3)
                    }
                    _ => false,
                },
        )?;
        Ok(a)
    }
}

pub async fn accept(mut s: TcpStream, ip: Ipv4Addr, state: State) -> Res<()> {
    s.set_nodelay(true).map_err(|_| DENY)?;
    let (name, relay, round) = {
        let mut lab = state.lock().unwrap();
        lab.sweep(now());
        if lab.active().is_some_and(|a| a.phone_ip == Some(ip)) {
            let a = lab
                .current
                .as_mut()
                .filter(|a| a.running() && a.action == "pair" && !a.forward && !a.contact)
                .ok_or(DENY)?;
            let other = a.slots.remove(&3).ok_or(DENY)?;
            a.contact = true;
            a.phase = "contact";
            bridge(other, s, false, a.stop.subscribe());
            return Ok(());
        }
        let name = lab
            .policy
            .computers()
            .find(|p| p.ip == ip)
            .ok_or(DENY)?
            .name
            .clone();
        (
            name,
            lab.policy.relay.ip,
            lab.active().map(|a| a.id.clone()),
        )
    };
    let role = s.read_u8().await.map_err(|_| DENY)?;
    if role == 4 {
        let packet = serde_json::from_slice(&line(&mut s, 8192).await?).map_err(|_| DENY)?;
        let reply = state.lock().unwrap().poll(ip, &packet, now())?;
        return s
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .map_err(|_| DENY);
    }
    let key = {
        let lab = state.lock().unwrap();
        require(Some(&lab.allowed_slot(&name, role)?.id) == round.as_ref())?;
        verify_key(lab.store.db.accounts.get(&name).ok_or(DENY)?)?
    };
    let challenge = rand::random::<[u8; 32]>();
    s.write_all(&challenge).await.map_err(|_| DENY)?;
    let mut sig = [0u8; 64];
    s.read_exact(&mut sig).await.map_err(|_| DENY)?;
    let msg = [
        b"roamrun-join-v1\0".as_slice(),
        &[role],
        &relay.octets(),
        &challenge,
    ]
    .concat();
    key.verify_strict(&msg, &Signature::from_bytes(&sig))
        .map_err(|_| DENY)?;
    s.writable().await.map_err(|_| DENY)?;
    let mut lab = state.lock().unwrap();
    lab.sweep(now());
    require(Some(&lab.allowed_slot(&name, role)?.id) == round.as_ref())?;
    let a = lab.current.as_mut().ok_or(DENY)?;
    require(s.try_write(&[1]).ok() == Some(1))?;
    if role == 5 {
        let other = a.slots.remove(&3).ok_or(DENY)?;
        a.contact = true;
        a.phase = "contact";
        a.reason = None;
        bridge(other, s, false, a.stop.subscribe());
        return Ok(());
    }
    a.slots.insert(role, s);
    if a.slots.contains_key(&1) && a.slots.contains_key(&2) {
        a.control = true;
        bridge(
            a.slots.remove(&1).unwrap(),
            a.slots.remove(&2).unwrap(),
            true,
            a.stop.subscribe(),
        );
    }
    Ok(())
}
async fn pump(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl tokio::io::AsyncWrite + Unpin,
    mut left: usize,
) -> std::io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        let n = timeout(Duration::from_secs(240), src.read(&mut buf)).await??;
        if n == 0 {
            return dst.shutdown().await;
        }
        left = left.checked_sub(n).ok_or(std::io::ErrorKind::InvalidData)?;
        dst.write_all(&buf[..n]).await?;
    }
}
fn bridge(mut a: TcpStream, mut b: TcpStream, control: bool, mut stop: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let io = async {
            let limit = if control {
                a.write_all(&[2]).await?;
                b.write_all(&[2]).await?;
                65536
            } else {
                1048576
            };
            let (ar, aw) = a.split();
            let (br, bw) = b.split();
            tokio::try_join!(pump(ar, bw, limit), pump(br, aw, limit))
        };
        tokio::select! {_=stop.changed()=>{},_=io=>{}}
    });
}
