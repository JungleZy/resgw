use super::*;
fn sample() -> Value {
    json!({"name":"Edge A","server":"198.51.100.25","port":28463,"kind":"ss","cipher":"aes-128-gcm","password":"sample-key","udp":true,"uot":true})
}
fn db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    init(&db).unwrap();
    db
}
#[test]
fn rejects_unusable_and_unsafe_entries() {
    for (key, v) in [
        ("server", json!("127.0.0.1")),
        ("server", json!("10.0.0.1")),
        ("server", json!("169.254.169.254")),
        ("server", json!("198.19.90.2")),
        ("kind", json!("direct")),
        ("port", json!(65536)),
        ("name", json!("DIRECT")),
        ("cipher", json!("none")),
        ("password", json!("")),
        ("cipher", json!("2022-blake3-aes-256-gcm")),
    ] {
        let mut d = sample();
        d[key] = v;
        assert!(normalize(&d, &Value::Null).is_err(), "{key}");
    }
}
#[test]
fn no_key_disclosure_or_password_reuse_to_new_host() {
    let old = normalize(&sample(), &Value::Null).unwrap();
    let mut edit = summary(3, &old);
    assert!(!edit.to_string().contains("sample-key"));
    edit["keep"] = json!(true);
    assert_eq!(normalize(&edit, &old).unwrap(), old);
    edit["server"] = json!("203.0.113.5");
    assert!(normalize(&edit, &old).is_err());
    let node = proxy(&old);
    assert_eq!(node["udp-over-tcp-version"], 2);
    assert_eq!(node["name"], "ResGW-Managed");
    assert!(node.get("dialer-proxy").is_none());
}
#[test]
fn tls_is_verified_and_modes_do_not_mix() {
    let mut d = sample();
    d["kind"] = json!("trojan");
    d["sni"] = json!("edge.example");
    let s = proxy(&normalize(&d, &Value::Null).unwrap());
    assert_eq!(s["skip-cert-verify"], false);
    assert!(s.get("cipher").is_none() && s.get("udp-over-tcp").is_none());
    d["kind"] = json!("ss");
    d["cipher"] = json!("2022-blake3-aes-256-gcm");
    d["password"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert_eq!(normalize(&d, &Value::Null).unwrap()["sni"], "");
}
#[test]
fn isolated_switch_revision_and_persistence() {
    let mut db = db();
    let orig = state(&db).unwrap();
    let id = change(&mut db, orig, "save", 0, &sample()).unwrap();
    assert_eq!(state(&db).unwrap().generation, 0);
    assert_eq!(
        change(&mut db, orig, "switch", id, &Value::Null),
        Err(STALE)
    );
    let s = state(&db).unwrap();
    assert!(change(&mut db, s, "save", 0, &sample()).is_err());
    change(&mut db, s, "switch", id, &Value::Null).unwrap();
    init(&db).unwrap();
    let s = state(&db).unwrap();
    assert_eq!(s.id, id);
    assert!(change(&mut db, s, "remove", id, &Value::Null).is_err());
    assert!(change(&mut db, s, "remove", 0, &Value::Null).is_err());
    let mut edit = sample();
    edit["name"] = json!("Edge B");
    change(&mut db, s, "save", id, &edit).unwrap();
    let t = state(&db).unwrap();
    assert_eq!(t.generation, s.generation + 1);
    assert_eq!(list(&db).unwrap()[0]["name"], "Edge B");
    assert!(!list(&db).unwrap()[0].to_string().contains("sample-key"));
    change(&mut db, t, "switch", 0, &Value::Null).unwrap();
    let t = state(&db).unwrap();
    change(&mut db, t, "remove", id, &Value::Null).unwrap();
    assert_eq!(state(&db).unwrap().id, 0);
    assert!(list(&db).unwrap().is_empty());
}
