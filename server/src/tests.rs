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
