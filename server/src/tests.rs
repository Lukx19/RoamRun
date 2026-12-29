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
    let ip = l.policy.host.as_ref().unwrap().ip;
    let r = l
        .owner(json!({"action":"invite","name":"desk"}), T)
        .unwrap();
    let offer: Value =
        serde_json::from_slice(&URL.decode(r["invitation"].as_str().unwrap()).unwrap()).unwrap();
    let p = packet(&key, field(&offer, "token").unwrap());
    assert!(
        l.poll(l.policy.introducer.as_ref().unwrap().ip, &p, T)
            .is_err()
    );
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
    let ip = l.policy.host.as_ref().unwrap().ip;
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
        let r = l
            .poll(l.policy.host.as_ref().unwrap().ip, &packet(&key, ""), T)
            .unwrap();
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
    assert_eq!(
        l.owner(json!({"action":"status"}), T + 12001).unwrap()["attempt"]["phase"],
        "expired"
    );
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
    let out = l.poll(l.policy.host.as_ref().unwrap().ip, &r, t).unwrap();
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
            l.policy.host.as_ref().unwrap().ip,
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
    let ip = l.policy.host.as_ref().unwrap().ip;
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
    assert!(
        l.poll(l.policy.introducer.as_ref().unwrap().ip, &p, T)
            .is_err()
    );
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

fn new_phone(l: &mut Lab) -> String {
    let v = l
        .owner(
            json!({"action":"add-device","kind":"ios","label":"Work phone",
        "ip":"10.77.0.44","lan":"192.168.22.44"}),
            T,
        )
        .unwrap();
    field(&v, "selected").unwrap().into()
}
fn status_for(l: &mut Lab, id: &str) -> Value {
    l.owner(json!({"action":"status","deviceId":id}), T)
        .unwrap()
}

#[test]
fn legacy_registry_is_read_without_rewriting_and_renames_keep_identity() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let account = l.store.db.accounts.clone();
    let saved = json!({"address":"192.168.22.91","connect":32001,"overlay":false});
    l.store.change(|db| {
        db.android.insert("desk".into(), saved.clone());
        db.lan = "192.168.22.7".parse().unwrap();
    });
    let path = dir.path().join("registry.json");
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        serde_json::from_slice::<Value>(&bytes)
            .unwrap()
            .get("iphones")
            .is_none()
    );
    drop(l);
    let mut l = lab(dir.path());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(status_for(&mut l, "ios")["device"]["lan"], "192.168.22.7");
    assert_eq!(
        status_for(&mut l, "android")["computers"][0]["android"],
        saved
    );
    let id = new_phone(&mut l);
    let original = status_for(&mut l, &id)["device"].clone();
    assert_eq!(original["name"], id);
    for (device, label) in [
        ("ios", "My phone"),
        ("android", "Tablet"),
        (&id, "Work iPhone"),
    ] {
        l.owner(
            json!({"action":"rename-device","deviceId":device,"label":label}),
            T,
        )
        .unwrap();
    }
    drop(l);
    let mut l = lab(dir.path());
    let status = status_for(&mut l, &id);
    assert_eq!(status["device"], original);
    assert_eq!(status["profiles"][2]["label"], "Work iPhone");
    assert_eq!(status_for(&mut l, "ios")["device"]["name"], "iphone");
    assert_eq!(l.store.db.accounts, account);
    assert_eq!(l.store.db.android["desk"], saved);
}

#[test]
fn extra_iphone_requires_matching_signed_report_and_scopes_launch_and_recovery() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let key = enroll(&mut l);
    let id = new_phone(&mut l);
    let ip = l.policy.host.as_ref().unwrap().ip;
    let mut req = pairing_job("local-pair", "desk");
    req["deviceId"] = json!(id);
    assert_eq!(l.owner(req.clone(), T).unwrap_err(), "worker-profile");
    let signed = |lan: &str| {
        let mut p = packet(&key, "");
        let mut b: Value = serde_json::from_str(field(&p, "body").unwrap()).unwrap();
        b["canLocal"] = json!(true);
        b["phones"] = json!({"ios":{"near":false,"ip":"10.77.0.4","lan":"192.168.22.3","saved":"saved"},
            (id.as_str()):{"near":true,"ip":"10.77.0.44","lan":lan,"saved":"missing"}});
        p["body"] = json!(b.to_string());
        p["sig"] = json!(B64.encode(key.sign(format!("rr-worker-v1\n{b}").as_bytes()).to_bytes()));
        p
    };
    l.poll(ip, &signed("192.168.22.44"), T).unwrap();
    assert_eq!(status_for(&mut l, "ios")["computers"][0]["saved"], "saved");
    assert_eq!(status_for(&mut l, &id)["computers"][0]["saved"], "missing");
    assert_eq!(
        l.owner(
            json!({"action":"test","deviceId":id,"id":ID,"host":"desk"}),
            T
        )
        .unwrap_err(),
        "no-record"
    );
    l.owner(
        json!({"action":"lan","deviceId":id,"lan":"192.168.22.45"}),
        T,
    )
    .unwrap();
    l.poll(ip, &signed("192.168.22.44"), T).unwrap();
    assert_eq!(l.owner(req.clone(), T).unwrap_err(), "worker-profile");
    l.poll(ip, &signed("192.168.22.45"), T).unwrap();
    l.owner(req.clone(), T).unwrap();
    assert_eq!(status_for(&mut l, "android")["selected"], id);
    assert!(
        l.owner(json!({"action":"cancel","id":ID,"deviceId":"ios"}), T)
            .is_err()
    );
    assert!(
        l.owner(
            json!({"action":"rename-device","deviceId":id,"label":"Other"}),
            T
        )
        .is_err()
    );
    let response = l.poll(ip, &signed("192.168.22.45"), T).unwrap();
    let reply: Value = serde_json::from_str(field(&response, "body").unwrap()).unwrap();
    assert_eq!(reply["phones"][&id]["name"], id);
    assert_eq!(reply["launch"]["device"], reply["phones"][&id]);
    assert_eq!(reply["launch"]["profile"]["device"]["lan"], "192.168.22.45");
    assert_eq!(reply["device"]["name"], "iphone");
    drop(l);
    let mut l = lab(dir.path());
    let review = status_for(&mut l, "ios");
    assert_eq!(review["selected"], id);
    assert!(
        l.owner(json!({"action":"review","confirm":true}), T)
            .is_err()
    );
    assert_eq!(review["review"], true);
    assert!(
        l.owner(
            json!({"action":"review","deviceId":"ios","confirm":true}),
            T
        )
        .is_err()
    );
    l.owner(json!({"action":"review","deviceId":id,"confirm":true}), T)
        .unwrap();
    assert_eq!(l.owner(req, T).unwrap_err(), "duplicate");
}

#[test]
fn separate_android_endpoints_and_results_survive_switching() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let id = l
        .owner(
            json!({"action":"add-device","kind":"android","label":"Work tablet"}),
            T,
        )
        .unwrap()["selected"]
        .clone();
    let job = |device: Value, addr: &str, n: u8| {
        json!({"action":"reconnect","host":"desk","deviceId":device,
        "id":format!("{n:032x}"),"address":addr,"overlay":false,"connect":33001})
    };
    l.owner(job(json!("android"), "192.168.22.17", 1), T)
        .unwrap();
    l.finish("connected", T);
    assert!(l.owner(job(id.clone(), "192.168.22.17", 2), T).is_err());
    assert!(l.owner(job(id.clone(), "192.168.22.3", 2), T).is_err());
    assert!(l.owner(job(json!("ios"), "192.168.22.18", 2), T).is_err());
    l.owner(job(id.clone(), "192.168.22.18", 2), T).unwrap();
    l.finish("connected", T);
    l.owner(job(id.clone(), "192.168.22.19", 3), T).unwrap();
    l.finish("failed", T);
    let extra = id.as_str().unwrap();
    let a = status_for(&mut l, "android");
    let b = status_for(&mut l, extra);
    assert_eq!(a["computers"][0]["lastResult"]["phase"], "connected");
    assert_eq!(b["computers"][0]["lastResult"]["phase"], "failed");
    assert_eq!(a["computers"][0]["android"]["address"], "192.168.22.17");
    assert_eq!(b["computers"][0]["android"]["address"], "192.168.22.18");
    drop(l);
    let mut l = lab(dir.path());
    assert_eq!(
        status_for(&mut l, extra)["computers"][0]["android"]["address"],
        "192.168.22.18"
    );
    l.owner(json!({"action":"revoke","name":"desk"}), T)
        .unwrap();
    assert!(l.store.db.android.is_empty());
    assert!(l.store.db.androids[extra].is_empty());
}

#[test]
fn reject_ambiguous_names_addresses_and_profile_types() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    let id = new_phone(&mut l);
    for (ip, lan) in [
        ("10.77.0.2", "192.168.22.5"),
        ("10.77.0.44", "192.168.22.5"),
        ("10.77.0.26", "192.168.22.3"),
        ("10.77.0.26", "192.168.22.44"),
        ("10.77.0.26", "10.77.0.51"),
        ("10.70.0.26", "192.168.22.9"),
        ("8.8.8.8", "192.168.22.9"),
    ] {
        assert!(
            l.owner(
                json!({"action":"add-device","kind":"ios","label":"Other","ip":ip,"lan":lan}),
                T
            )
            .is_err()
        );
    }
    for name in ["", "../work", "Work PHONE", "iphone", "Bad\nname"] {
        assert!(
            l.owner(
                json!({"action":"add-device","kind":"android","label":name}),
                T
            )
            .is_err()
        );
    }
    assert!(
        l.owner(
            json!({"action":"lan","deviceId":"android","lan":"192.168.22.8"}),
            T
        )
        .is_err()
    );
    assert!(
        l.owner(json!({"action":"status","deviceId":"../test"}), T)
            .is_err()
    );
    assert!(
        l.owner(
            json!({"action":"lan","deviceId":id,"lan":"192.168.22.3"}),
            T
        )
        .is_err()
    );
    assert!(
        l.owner(
            json!({"action":"rename-device","deviceId":id,"label":"Other","ip":"10.77.0.9"}),
            T
        )
        .is_err()
    );
    assert_eq!(l.store.db.iphones.len(), 1);
    assert!(l.store.db.androids.is_empty());
}

#[test]
fn forwarding_binds_both_workers_to_the_same_named_phone() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let id = new_phone(&mut l);
    let mut req = pairing_job("forward", "near");
    req["deviceId"] = json!(id);
    let mut near = l.live["desk"].clone();
    near["near"] = json!(true);
    near["canForward"] = json!(true);
    l.live.insert("near".into(), near);
    l.store.db.accounts.insert(
        "near".into(),
        B64.encode(SigningKey::from_bytes(&[2; 32]).verifying_key().as_bytes()),
    );
    let desk = l.live.get_mut("desk").unwrap();
    desk["canForward"] = json!(true);
    desk["phones"] = json!({"ios":{"near":false,"ip":"10.77.0.4","lan":"192.168.22.3","saved":"saved"},
        (id.as_str()):{"ip":"10.77.0.44","lan":"192.168.22.44","saved":"missing","near":false}});
    assert_eq!(l.owner(req.clone(), T).unwrap_err(), "no-nearby");
    let near = l.live.get_mut("near").unwrap();
    near["phones"] = json!({(id.as_str()):{"ip":"10.77.0.44","lan":"192.168.22.43","saved":"missing","near":true}});
    assert_eq!(l.owner(req.clone(), T).unwrap_err(), "no-nearby");
    l.live.get_mut("near").unwrap()["phones"][&id]["lan"] = json!("192.168.22.44");
    l.owner(req, T).unwrap();
    let a = l.active().unwrap();
    let phone = l.device(&id).unwrap();
    assert_eq!(a.phone_ip, Some(phone.ip));
    for host in ["near", "desk"] {
        let job = &a.jobs[host];
        assert_eq!(job["deviceId"], id);
        assert_eq!(job["profile"]["device"], json!(phone));
        assert_eq!(job["device"], json!(phone));
    }
    assert!(l.owner(json!({"action":"cancel","id":ID}), T).is_err());
    l.owner(json!({"action":"cancel","id":ID,"deviceId":id}), T)
        .unwrap();
    assert_eq!(status_for(&mut l, "ios")["computers"][0]["saved"], "saved");
    l.owner(
        json!({"action":"lan","deviceId":id,"lan":"192.168.22.48"}),
        T,
    )
    .unwrap();
    let updated = status_for(&mut l, &id);
    assert!(updated["attempt"].is_null());
    assert!(updated["computers"][0]["lastResult"].is_null());
}

#[test]
fn explicit_vpn_addresses_and_profile_limits_apply_after_restart() {
    let dir = tempdir().unwrap();
    let policy = || {
        let mut p: registry::Policy =
            serde_json::from_str(include_str!("../policy.example.json")).unwrap();
        p.iphone_vpn = (1..=8).map(|i| Ipv4Addr::new(10, 80, 0, i)).collect();
        p
    };
    let mut l = Lab::new(policy(), dir.path()).unwrap();
    enroll(&mut l);
    assert!(
        l.owner(json!({"action":"lan","lan":"10.80.0.1"}), T)
            .is_err()
    );
    assert!(l.owner(json!({"action":"reconnect","id":ID,"host":"desk","address":"10.80.0.1","overlay":false,"connect":33123}),T).is_err());
    let add = |i: u8| json!({"action":"add-device","kind":"ios","label":format!("Mobile {i}"),"ip":format!("10.80.0.{i}"),"lan":format!("192.168.55.{i}")});
    assert!(l.owner(add(9), T).is_err());
    for i in 1..=7 {
        l.owner(add(i), T).unwrap();
        l.owner(
            json!({"action":"add-device","kind":"android","label":format!("Tablet {i}")}),
            T,
        )
        .unwrap();
    }
    drop(l);
    let mut l = Lab::new(policy(), dir.path()).unwrap();
    assert_eq!(l.store.db.catalog().len(), 16);
    assert_eq!(l.owner(add(8), T).unwrap_err(), "device-limit");
    assert_eq!(
        l.owner(
            json!({"action":"add-device","kind":"android","label":"Tablet 8"}),
            T
        )
        .unwrap_err(),
        "device-limit"
    );
}

#[test]
fn dashboard_adds_a_computer_and_requires_source_pin_and_proof_before_use() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    enroll(&mut l);
    let account = l.store.db.accounts.clone();
    let ip: Ipv4Addr = "10.77.0.83".parse().unwrap();
    let add = json!({"action":"add-computer","name":"studio-mac","ip":ip,"deviceId":"android"});
    let remove = json!({"action":"remove-computer","name":"studio-mac","ip":ip});
    let key = SigningKey::from_bytes(&[8; 32]);
    let signed = |alias: &str, invite: &str| {
        let mut b: Value =
            serde_json::from_str(packet(&key, invite)["body"].as_str().unwrap()).unwrap();
        b["ip"] = json!(ip);
        b["name"] = json!(alias);
        let body = b.to_string();
        json!({"body":body,"sig":B64.encode(key.sign(format!("rr-worker-v1\n{body}").as_bytes()).to_bytes())})
    };
    let code = format!("code-v1:{}", URL.encode([7; 24]));
    assert!(l.poll(ip, &signed("", &code), T).is_err());
    let v = l.owner(add.clone(), T).unwrap();
    assert_eq!(v["computers"][2]["managed"], true);
    assert_eq!(v["computers"][2]["enrollmentIp"], json!(ip));
    assert_eq!(v["selected"], "android");
    assert_eq!(l.store.db.accounts, account);
    assert_eq!(
        l.owner(json!({"action":"profile","name":"studio-mac"}), T)
            .unwrap()["ip"],
        json!(ip)
    );
    assert!(l.owner(add, T).is_err());
    drop(l);
    let mut l = lab(dir.path());
    assert!(
        l.poll("10.77.0.84".parse().unwrap(), &signed("", &code), T)
            .is_err()
    );
    assert!(l.poll(ip, &signed("desk", &code), T).is_err());
    let reply = |v: Value| serde_json::from_str::<Value>(v["body"].as_str().unwrap()).unwrap();
    let display = reply(l.poll(ip, &signed("", &code), T).unwrap());
    assert_eq!(display["state"], "display");
    assert_eq!(display["name"], "studio-mac");
    assert_eq!(l.store.db.accounts, account);
    assert!(l.owner(remove.clone(), T).is_err());
    let proof = l
        .owner(json!({"action":"lookup","pin":display["pin"]}), T)
        .unwrap();
    assert!(
        l.owner(
            json!({"action":"confirm","name":"studio-mac","ticket":"wrong"}),
            T
        )
        .is_err()
    );
    l.owner(
        json!({"action":"confirm","name":"studio-mac","ticket":proof["ticket"]}),
        T,
    )
    .unwrap();
    drop(l);
    let mut l = lab(dir.path());
    assert_eq!(
        reply(l.poll(ip, &signed("studio-mac", ""), T).unwrap())["state"],
        "approved"
    );
    assert!(l.owner(remove.clone(), T).is_err());
    l.owner(json!({"action":"revoke","name":"studio-mac"}), T)
        .unwrap();
    l.owner(remove, T).unwrap();
    assert!(l.poll(ip, &signed("", &code), T).is_err());
    drop(l);
    let l = lab(dir.path());
    assert_eq!(l.store.db.accounts, account);
    assert_eq!(l.policy.computers().count(), 2);
}

#[test]
fn roster_can_start_empty_and_refuses_duplicate_or_invalid_entries() {
    let dir = tempdir().unwrap();
    let mut p: Value = serde_json::from_str(include_str!("../policy.example.json")).unwrap();
    p.as_object_mut().unwrap().remove("host");
    p.as_object_mut().unwrap().remove("introducer");
    let mut l = Lab::new(serde_json::from_value(p).unwrap(), dir.path()).unwrap();
    assert!(
        status_for(&mut l, "ios")["computers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let phone = new_phone(&mut l);
    let add = |name: &str, ip: &str| json!({"action":"add-computer","name":name,"ip":ip});
    for name in ["", "../no", "1", "Big", "mac one", "hub", "iphone", &phone] {
        assert!(l.owner(add(name, "10.77.0.20"), T).is_err());
    }
    for ip in [
        "8.8.8.8",
        "127.0.0.1",
        "10.77.0.1",
        "10.77.0.4",
        "192.168.22.3",
        "10.77.0.44",
        "192.168.22.44",
        "10.77.0.10:123",
    ] {
        assert!(l.owner(add("pc", ip), T).is_err());
    }
    l.owner(add("first", "100.90.4.3"), T).unwrap();
    assert!(l.owner(add("duplicate", "100.90.4.3"), T).is_err());
    assert!(l.owner(add("first", "100.90.4.5"), T).is_err());
    for i in 1..32 {
        l.owner(add(&format!("pc-{i}"), &format!("10.99.0.{i}")), T)
            .unwrap();
    }
    assert_eq!(
        l.owner(add("full", "10.99.0.80"), T).unwrap_err(),
        "computer-limit"
    );
}

#[test]
fn computer_changes_respect_pending_review_and_static_policy() {
    let dir = tempdir().unwrap();
    let mut l = lab(dir.path());
    assert!(
        l.owner(
            json!({"action":"remove-computer","name":"desk","ip":"10.77.0.2"}),
            T
        )
        .is_err()
    );
    enroll(&mut l);
    let add = json!({"action":"add-computer","name":"new","ip":"10.77.0.74"});
    l.owner(json!({"action":"test","host":"desk","id":ID}), T)
        .unwrap();
    assert_eq!(l.owner(add.clone(), T).unwrap_err(), "busy");
    l.finish("review", T);
    assert_eq!(l.owner(add, T).unwrap_err(), "busy");
}
