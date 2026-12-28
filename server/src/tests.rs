use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey};
use tempfile::tempdir;
const T: u64 = 1_900_000_000_000;
const ID: &str = "1234567890abcdef1234567890abcdef";
fn lab(dir: &Path) -> Lab {
    Lab::new(
        serde_json::from_str(include_str!("../policy.example.json")).unwrap(),
        dir,
    )
    .unwrap()
}
fn packet(key: &SigningKey, invite: &str) -> Value {
    let body=json!({"name":"desk","ip":"10.77.0.2","public":B64.encode(key.verifying_key().as_bytes()),
        "interface":"zt-test","platform":"windows","arch":"x86_64","revision":"development","saved":"saved",
        "wrap":B64.encode([4;65]),"at":T,"nonce":URL.encode(rand::random::<[u8;24]>()),
        "adb":true,"invite":invite}).to_string();
    json!({"body":body,"sig":B64.encode(key.sign(format!("rr-worker-v1\n{body}").as_bytes()).to_bytes())})
}
fn enroll(l: &mut Lab) -> SigningKey {
    let key = SigningKey::from_bytes(&[1; 32]);
    let ip = l.policy.host.ip;
    let r = l
        .owner(json!({"action":"invite","name":"desk"}), T)
        .unwrap();
    let offer: Value =
        serde_json::from_slice(&URL.decode(r["invitation"].as_str().unwrap()).unwrap()).unwrap();
    let p = packet(&key, field(&offer, "token").unwrap());
    assert!(l.poll(l.policy.introducer.ip, &p, T).is_err());
    let response = l.poll(ip, &p, T).unwrap();
    let body = field(&response, "body").unwrap();
    verify_key(field(&offer["config"], "key").unwrap())
        .unwrap()
        .verify_strict(
            format!("rr-reply-v1\n{body}").as_bytes(),
            &Signature::from_bytes(&decode(field(&response, "sig").unwrap()).unwrap()),
        )
        .unwrap();
    assert!(l.poll(ip, &p, T).is_err());
    assert!(
        l.owner(
            json!({"action":"approve","name":"desk","fingerprint":"incorrect"}),
            T
        )
        .is_err()
    );
    let fp = l.owner(json!({"action":"status"}), T).unwrap()["computers"][0]["pending"].clone();
    l.owner(
        json!({"action":"approve","name":"desk","fingerprint":fp}),
        T,
    )
    .unwrap();
    l.poll(ip, &packet(&key, ""), T).unwrap();
    key
}
#[test]
fn signed_enrollment_rejects_replay_tampering_and_stale_time() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let key = enroll(&mut l);
    let ip = l.policy.host.ip;
    let mut p = packet(&key, "");
    assert!(l.poll(ip, &p, T + 30001).is_err());
    p["sig"] = json!(B64.encode([0; 64]));
    assert!(l.poll(ip, &p, T).is_err());
    assert!(
        l.owner(json!({"action":"status","command":"unexpected"}), T)
            .is_err()
    );
}
#[test]
fn one_dispatch_and_recovery_lock_survive_restart() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let key = enroll(&mut l);
    let request = json!({"action":"test","host":"desk","id":ID});
    l.owner(request.clone(), T).unwrap();
    for expect in [true, false] {
        let r = l.poll(l.policy.host.ip, &packet(&key, ""), T).unwrap();
        let reply: Value = serde_json::from_str(field(&r, "body").unwrap()).unwrap();
        assert_eq!(reply["launch"].is_object(), expect);
    }
    drop(l);
    let mut l = lab(dir.path());
    assert_eq!(
        l.owner(json!({"action":"status"}), T).unwrap()["review"],
        true
    );
    assert_eq!(l.owner(request.clone(), T).unwrap_err(), "busy");
    l.owner(json!({"action":"review","confirm":true}), T)
        .unwrap();
    assert_eq!(l.owner(request, T).unwrap_err(), "duplicate");
}
#[test]
fn android_target_and_code_constraints() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let mut req = json!({"id":ID,"host":"desk","action":"android","address":"10.77.0.9","overlay":true,
        "pair":33123,"connect":33124,"box":{"pub":B64.encode([4;65]),"iv":B64.encode([5;12]),"data":B64.encode([6;22])},"wrap":B64.encode([4;65])});
    for (field, v) in [
        ("address", json!("10.77.0.1")),
        ("address", json!("8.8.8.8")),
        ("overlay", json!(false)),
        ("pair", json!(33124)),
        ("connect", json!(41830)),
        ("box", json!("raw")),
        ("wrap", json!("invalid")),
    ] {
        let mut bad = req.clone();
        bad[field] = v;
        assert!(l.owner(bad, T).is_err());
    }
    l.owner(req.take(), T).unwrap();
    l.sweep(T + 12001);
    assert_eq!(l.current.unwrap().phase, "expired");
}
#[test]
fn corrupt_registry_fails_closed() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("registry.json"), "{}").unwrap();
    assert!(
        Lab::new(
            serde_json::from_str(include_str!("../policy.example.json")).unwrap(),
            dir.path()
        )
        .is_err()
    );
}

fn display(l: &mut Lab, key: &SigningKey, token: &str, t: u64) -> Value {
    let mut r = packet(key, token);
    let mut b: Value = serde_json::from_str(field(&r, "body").unwrap()).unwrap();
    b["at"] = json!(t);
    r["body"] = json!(b.to_string());
    r["sig"] = json!(B64.encode(key.sign(format!("rr-worker-v1\n{b}").as_bytes()).to_bytes()));
    let out = l.poll(l.policy.host.ip, &r, t).unwrap();
    serde_json::from_str(field(&out, "body").unwrap()).unwrap()
}
fn request() -> String {
    format!("code-v1:{}", URL.encode([7; 24]))
}
#[test]
fn pin_requires_live_worker_explicit_review_and_matching_ticket() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let key = SigningKey::from_bytes(&[3; 32]);
    let profile = l
        .owner(json!({"action":"profile","name":"desk"}), T)
        .unwrap();
    assert_eq!(profile.as_object().unwrap().len(), 4);
    assert!(profile.get("token").is_none());
    let first = display(&mut l, &key, &request(), T);
    let pin = field(&first, "pin").unwrap();
    assert_eq!(pin.len(), 6);
    assert_eq!(display(&mut l, &key, &request(), T + 2000)["pin"], pin);
    assert!(
        l.poll(
            l.policy.host.ip,
            &packet(&SigningKey::from_bytes(&[4; 32]), &request()),
            T + 2000
        )
        .is_err()
    );
    let status = l.owner(json!({"action":"status"}), T + 2000).unwrap();
    assert!(status["computers"][0]["pending"].is_null());
    assert!(status["computers"][0].get("pin").is_none());
    assert!(
        l.owner(
            json!({"action":"confirm","name":"desk","ticket":""}),
            T + 2000
        )
        .is_err()
    );
    let lookup = json!({"action":"lookup","pin":pin});
    let stale = l.owner(lookup.clone(), T + 2000).unwrap();
    let ok = l.owner(lookup, T + 2000).unwrap();
    assert!(l.store.db.accounts.is_empty());
    assert!(
        l.owner(
            json!({"action":"confirm","name":"desk","ticket":stale["ticket"]}),
            T + 2000
        )
        .is_err()
    );
    assert!(
        l.owner(
            json!({"action":"confirm","name":"near","ticket":ok["ticket"]}),
            T + 2000
        )
        .is_err()
    );
    let confirm = json!({"action":"confirm","name":"desk","ticket":ok["ticket"]});
    l.owner(confirm.clone(), T + 2000).unwrap();
    assert!(l.owner(confirm, T + 2000).is_err());
    assert!(
        l.owner(json!({"action":"lookup","pin":pin}), T + 2000)
            .is_err()
    );
    assert_eq!(
        display(&mut l, &key, &request(), T + 3000)["state"],
        "approved"
    );
    assert_eq!(lab(dir.path()).store.db.accounts.len(), 1);
}
#[test]
fn pin_expires_on_disconnect_deadline_or_restart_and_guesses_are_limited() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let key = SigningKey::from_bytes(&[2; 32]);
    let offer = display(&mut l, &key, &request(), T);
    let lookup = json!({"action":"lookup","pin":offer["pin"]});
    let wrong = if offer["pin"] == "000000" {
        "123456"
    } else {
        "000000"
    };
    for _ in 0..5 {
        assert!(l.owner(json!({"action":"lookup","pin":wrong}), T).is_err());
    }
    assert_eq!(l.owner(lookup.clone(), T).unwrap_err(), "rate-limited");
    l.sweep(T + 15000);
    assert!(!l.codes.waiting("desk"));
    let mut l = lab(dir.path());
    assert!(l.owner(lookup, T).is_err());
    let offer = display(&mut l, &key, &request(), T);
    for sec in (10..300).step_by(10) {
        assert_eq!(
            display(&mut l, &key, &request(), T + sec * 1000)["pin"],
            offer["pin"]
        )
    }
    assert!(
        l.owner(json!({"action":"lookup","pin":offer["pin"]}), T + 300000)
            .is_err()
    );
}
#[test]
fn routed_vpn_assignments_accept_host_routes_not_public_ips() {
    let mut p: Value = serde_json::from_str(include_str!("../policy.example.json")).unwrap();
    p["host"]["ip"] = json!("100.72.6.1");
    p["relay"]["ip"] = json!("100.99.4.2");
    let dir = tempdir().unwrap();
    let l = Lab::new(serde_json::from_value(p.clone()).unwrap(), dir.path()).unwrap();
    assert!(l.policy.on_vpn("100.126.3.8".parse().unwrap()));
    p["android_vpn"] = json!(["10.99.1.45"]);
    let l = Lab::new(serde_json::from_value(p.clone()).unwrap(), dir.path()).unwrap();
    assert!(l.policy.on_vpn("10.99.1.45".parse().unwrap()));
    assert!(!l.policy.on_vpn("10.99.1.46".parse().unwrap()));
    p["host"]["ip"] = json!("100.128.0.1");
    assert!(Lab::new(serde_json::from_value(p).unwrap(), dir.path()).is_err());
}

#[test]
fn discovery_only_assigns_the_transport_slot_on_signed_enrollment() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let ip = l.policy.host.ip;
    let key = SigningKey::from_bytes(&[9; 32]);
    let meta = l.owner(json!({"action":"discovery"}), T).unwrap();
    assert_eq!(
        meta,
        json!({"server":l.policy.relay.ip,"key":B64.encode(l.store.signer.verifying_key().as_bytes())})
    );
    let sign = |alias: &str, invite: &str| {
        let mut h: Value =
            serde_json::from_str(packet(&key, invite)["body"].as_str().unwrap()).unwrap();
        h["name"] = json!(alias);
        let body = h.to_string();
        json!({"body":body,"sig":B64.encode(key.sign(format!("rr-worker-v1\n{body}").as_bytes()).to_bytes())})
    };
    let request = format!("code-v1:{}", URL.encode([1; 24]));
    assert!(l.poll(ip, &sign("", ""), T).is_err());
    assert!(l.poll(ip, &sign("another", &request), T).is_err());
    let p = sign("", &request);
    assert!(l.poll(l.policy.introducer.ip, &p, T).is_err());
    let read = |r: Value| serde_json::from_str::<Value>(r["body"].as_str().unwrap()).unwrap();
    let d = read(l.poll(ip, &p, T).unwrap());
    assert_eq!(d["name"], "desk");
    assert_eq!(d["state"], "display");
    assert!(l.poll(ip, &p, T).is_err());
    assert!(l.live.is_empty());
    let review = l
        .owner(json!({"action":"lookup","pin":d["pin"]}), T)
        .unwrap();
    l.owner(
        json!({"action":"confirm","name":"desk","ticket":review["ticket"]}),
        T,
    )
    .unwrap();
    assert!(l.poll(ip, &sign("", ""), T).is_err());
    assert_eq!(
        read(l.poll(ip, &sign("desk", ""), T).unwrap())["state"],
        "approved"
    );
}

fn pairing_job(action: &str, near: &str) -> Value {
    json!({"action":action,"host":"desk","near":near,"id":ID,"claim":"c".repeat(64),"wrap":B64.encode([4;65])})
}

#[test]
fn replacing_is_explicit_host_only_and_requires_a_capable_worker() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let req = pairing_job("replace", "near");
    assert_eq!(
        l.owner(pairing_job("pair", "near"), T).unwrap_err(),
        "already-saved"
    );
    assert!(l.owner(req.clone(), T).is_err());
    l.live.get_mut("desk").unwrap()["canReplace"] = json!(true);
    assert_eq!(l.owner(req.clone(), T).unwrap_err(), "no-nearby");
    let mut near = l.live["desk"].clone();
    near["near"] = json!(true);
    l.live.insert("near".into(), near);
    l.store.db.accounts.insert(
        "near".into(),
        B64.encode(SigningKey::from_bytes(&[2; 32]).verifying_key().as_bytes()),
    );
    for state in ["missing", "blocked", "locked", "unknown", "conflict"] {
        l.live.get_mut("desk").unwrap()["saved"] = json!(state);
        assert!(l.owner(req.clone(), T).is_err());
    }
    l.live.get_mut("desk").unwrap()["saved"] = json!("saved");
    l.owner(req.clone(), T).unwrap();
    let a = l.active().unwrap();
    assert_eq!(a.jobs["desk"]["action"], "replace");
    assert_eq!(a.jobs["near"]["action"], "pair");
    assert_eq!(a.action, "pair");
    l.finish("failed", T);
    assert_eq!(l.owner(req, T).unwrap_err(), "duplicate");
}

#[test]
fn same_wifi_has_one_worker_and_keeps_the_review_guard() {
    for action in ["local-pair", "local-replace"] {
        let dir = tempdir().unwrap();
        let mut l = lab(dir.path());
        enroll(&mut l);
        let req = pairing_job(action, "desk");
        let r = l.live.get_mut("desk").unwrap();
        r["saved"] = json!(if action == "local-pair" {
            "missing"
        } else {
            "saved"
        });
        r["canReplace"] = json!(true);
        r["canLocal"] = json!(true);
        assert!(l.owner(req.clone(), T).is_err());
        l.live.get_mut("desk").unwrap()["near"] = json!(true);
        assert!(l.owner(pairing_job(action, "auto"), T).is_err());
        l.owner(req, T).unwrap();
        let a = l.current.as_mut().unwrap();
        assert_eq!(a.jobs.len(), 1);
        assert!(a.near.is_none());
        let job = a.jobs.remove("desk").unwrap();
        assert_eq!(job["action"], action);
        assert!(job["profile"].get("relay").is_none());
        assert!(job["profile"].get("introducer").is_none());
        for stage in ["ready", "contact", "failed"] {
            l.update("desk", &json!({"id":ID,"stage":stage}), T);
            assert_eq!(
                l.current.as_ref().unwrap().phase,
                if stage == "failed" { "review" } else { stage }
            );
        }
        assert_eq!(
            l.owner(json!({"action":"status"}), T).unwrap()["review"],
            true
        );
    }
}
#[test]
fn adb_setup_needs_consent_and_no_phone_or_url() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let mut req = json!({"action":"install-adb","id":ID,"host":"desk","accepted":true});
    assert!(l.owner(req.clone(), T).is_err());
    let r = l.live.get_mut("desk").unwrap();
    r["canInstall"] = json!(true);
    r["adb"] = json!(false);
    req["accepted"] = json!(false);
    assert!(l.owner(req.clone(), T).is_err());
    req["accepted"] = json!(true);
    let mut bad = req.clone();
    bad["url"] = json!("https://example.invalid");
    assert!(l.owner(bad, T).is_err());
    l.owner(req, T).unwrap();
    let job = l.current.as_mut().unwrap().jobs.remove("desk").unwrap();
    assert!(job.get("device").is_none());
    l.live.get_mut("desk").unwrap()["adb"] = json!(true);
    l.update("desk", &json!({"id":ID,"stage":"done"}), T);
    assert_eq!(l.current.unwrap().phase, "installed");
}

#[test]
fn forwarding_requires_both_capabilities_and_only_host_can_certify_early_close() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let req = pairing_job("forward-replace", "near");
    l.live.get_mut("desk").unwrap()["canReplace"] = json!(true);
    let mut near = l.live["desk"].clone();
    near["near"] = json!(true);
    l.live.insert("near".into(), near);
    l.store.db.accounts.insert(
        "near".into(),
        B64.encode(SigningKey::from_bytes(&[2; 32]).verifying_key().as_bytes()),
    );
    assert!(l.owner(req.clone(), T).is_err());
    l.live.get_mut("desk").unwrap()["canForward"] = json!(true);
    assert!(l.owner(req.clone(), T).is_err());
    l.live.get_mut("near").unwrap()["canForward"] = json!(true);
    l.owner(req.clone(), T).unwrap();
    let a = l.current.as_mut().unwrap();
    assert!(a.forward);
    assert_eq!(a.jobs.remove("desk").unwrap()["action"], "forward-replace");
    assert_eq!(a.jobs.remove("near").unwrap()["action"], "forward");
    a.contact = true;
    a.phase = "contact";
    let closed = json!({"id":ID,"stage":"before-pin-closed"});
    l.update("near", &closed, T);
    assert!(l.active().is_some());
    l.update("desk", &closed, T);
    assert!(l.active().is_none());
    assert!(l.store.db.pending.is_none());
    assert_eq!(l.owner(req.clone(), T).unwrap_err(), "duplicate");
    let mut next = req;
    next["id"] = json!("d".repeat(32));
    l.owner(next, T).unwrap();
    let a = l.current.as_mut().unwrap();
    a.jobs.clear();
    a.contact = true;
    let id = a.id.clone();
    l.update("desk",&json!({"id":id,"stage":"sealed","box":{"pub":B64.encode([4;65]),"iv":B64.encode([0;12]),"data":B64.encode([0;22])}}),T);
    l.update("desk", &json!({"id":id,"stage":"before-pin-closed"}), T);
    assert_eq!(l.active().unwrap().phase, "code");
    l.update("desk", &json!({"id":id,"stage":"failed"}), T);
    assert!(l.store.db.pending.is_some());
}
