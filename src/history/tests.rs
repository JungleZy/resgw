use super::*;

const MAC: &str = "02:00:00:00:00:01";
const OTHER: &str = "02:00:00:00:00:02";
const TIME: i64 = 1_799_888_888_000;

fn parse(line: &str) -> Option<Event> {
    connection(
        &format!("time=\"2026-12-26T03:22:09Z\" level=info msg=\"{line}\"\r\n"),
        TIME,
        MAC,
        "192.0.2.55:7085",
    )
}
fn memory() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    store::init(&db).unwrap();
    db
}

#[test]
fn only_per_device_dns_redirection_counters() {
    let line = "ether saddr 02:00:00:00:00:01 meta l4proto { tcp, udp } th dport 53 counter packets 902 bytes 50000 redirect to :16473";
    assert_eq!(dns_counter(line), Some((MAC.into(), 902)));
    assert!(dns_counter(&line.replace("redirect to :16473", "drop")).is_none());
    assert!(dns_counter(&line.replace("dport 53", "dport 443")).is_none());
}

#[test]
fn node_is_known_before_first_ip_sample() {
    let initial = Sample {
        node: "Edge A".into(),
        ..Sample::default()
    };
    let mut udp =
        parse("[UDP] 10.0.0.3:4567 --> 192.0.2.1:443 match Network(udp) using UDPViaAirport")
            .unwrap();
    udp.associate(&initial);
    assert_eq!(udp.sample.node, "Edge A");
    assert_eq!(udp.sample.time, 0);
    assert!(udp.sample.ip.is_empty());
    let mut direct =
        parse("[TCP] 10.0.0.3:8888 --> test.example:80 match Domain(test.example) using DIRECT")
            .unwrap();
    direct.associate(&initial);
    assert!(direct.sample.node.is_empty());
}

#[test]
fn routing_and_loopback() {
    let mut e=parse("[TCP] 10.10.0.210:55432 --> api.anthropic.com:443 match Match using Residential[ViaAirport]").unwrap();
    assert_eq!(
        (e.path, e.state, e.port, e.sport),
        ("via", "routed", 443, 55432)
    );
    assert_eq!(
        (e.host.as_str(), e.rule.as_str()),
        ("api.anthropic.com", "Match")
    );
    let mut s = Sample {
        time: TIME - 60000,
        ip: "203.0.113.9".into(),
        wan: "10.0.0.5".into(),
        node: "Edge".into(),
    };
    e.associate(&s);
    assert_eq!(e.sample.ip, s.ip);
    assert!(e.sample.wan.is_empty());
    let mut d=parse("[TCP] 10.10.0.210:8891 --> a.test.example:80 match DomainSuffix(test.example) using DIRECT").unwrap();
    d.associate(&s);
    assert_eq!(d.path, "direct");
    assert_eq!(d.sample.wan, s.wan);
    assert!(d.sample.ip.is_empty() && d.endpoint.is_empty());
    for t in [TIME + 1, TIME - FRESH - 1] {
        s.time = t;
        let mut udp = parse(
            "[UDP] 10.0.0.3:3456 --> [2001:db8::1]:443 match Network(udp) using UDPViaAirport",
        )
        .unwrap();
        udp.associate(&s);
        assert_eq!(udp.path, "via");
        assert!(udp.sample.ip.is_empty());
    }
    assert_eq!(
        parse("[TCP] 10.0.1.1:2 --> 198.18.0.3:443 match IPCIDR(198.18.0.0/15) using REJECT")
            .unwrap()
            .path,
        "block"
    );
    assert!(
        parse("[TCP] 127.0.0.1:2222 --> api.ipify.org:443 using Residential[ViaAirport]").is_none()
    );
    assert!(parse("[Rule] use default rules").is_none());
}

#[test]
fn core_dns_dials_are_visible_without_claiming_a_lan_source() {
    let mut db = memory();
    let mut upstream = parse("[TCP] mihomo --> 1.1.1.1:443 using Residential[ViaAirport]").unwrap();
    assert_eq!(
        (upstream.proto, upstream.path, upstream.sport),
        ("DoH", "via", 0)
    );
    assert!(upstream.source.is_empty());
    upstream.associate(&Sample {
        ip: "203.0.113.1".into(),
        time: TIME - 2500,
        ..Sample::default()
    });
    let failed =
        parse("[TCP] dial Residential mihomo --> 1.1.1.1:443 error: dial timeout").unwrap();
    assert_eq!((failed.proto, failed.state), ("DoH", "timeout"));
    let plain =
        parse("[TCP] 10.0.0.4:2222 --> 1.1.1.1:443 match Match using Residential[ViaAirport]")
            .unwrap();
    assert_eq!(plain.proto, "TCP");
    let core = parse("[UDP] mihomo --> other.example:123 using Residential[ViaAirport]").unwrap();
    assert_eq!(core.proto, "CORE-UDP");
    store::write(&mut db, &[upstream, failed, plain, core], 0, TIME).unwrap();
    let q = store::query(&db, &json!({"category":"dns"}), TIME).unwrap();
    assert_eq!(q["total"], 2);
    assert_eq!(q["rows"][1]["ip"], "203.0.113.1");
    assert_eq!(
        store::query(&db, &json!({"category":"TCP"}), TIME).unwrap()["total"],
        1
    );
    assert_eq!(
        store::query(&db, &json!({"category":"error"}), TIME).unwrap()["total"],
        1
    );
}

#[test]
fn no_freeform_errors_credentials_or_urls() {
    let mut db = memory();
    let v=parse("[TCP] dial Residential (match Match/) 10.10.0.210:2222 --> login.example:443 error: https://user:secret@origin.example/uri?token=abc connection refused").unwrap();
    let x = parse("[UDP] 10.10.0.210:8888 --> secret@dns.test:53 match MATCH using Other").unwrap();
    assert_eq!((v.state, x.path), ("refused", "unknown"));
    store::write(&mut db, &[v, x], 0, TIME).unwrap();
    let result = store::query(&db, &json!({"category":"error"}), TIME).unwrap();
    assert_eq!(result["total"], 2);
    for field in ["secret", "user:", "https:", "token="] {
        assert!(!result.to_string().contains(field));
    }
}

#[test]
fn expiry_is_enforced_during_idle_and_on_read() {
    let mut db = memory();
    let rows = [
        Event::new(TIME - DAY, MAC, "old"),
        Event::new(TIME - DAY + 1, MAC, "live"),
        Event::new(TIME, MAC, "last"),
        Event::new(TIME + 5, MAC, "future"),
    ];
    store::write(&mut db, &rows, TIME - DAY, TIME).unwrap();
    let out = store::query(&db, &json!({"from":0,"until":TIME+55}), TIME).unwrap();
    assert_eq!(out["total"], 2);
    assert_eq!(out["lost"], 0);
    store::clean(&db, TIME + 1).unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM traffic", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    store::clean(&db, TIME + DAY + 5).unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM traffic", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn stable_pages_and_scoping_under_concurrent_inserts() {
    let mut db = memory();
    let mut batch = vec![Event::new(TIME, OTHER, "other")];
    for i in 0..52 {
        let mut e = parse(
            "[TCP] 10.0.0.42:1234 --> host.example:443 match Match using Residential[ViaAirport]",
        )
        .unwrap();
        e.sport = i + 1000;
        batch.push(e);
    }
    store::write(&mut db, &batch, TIME - 5, TIME).unwrap();
    let mut req = json!({"mac":MAC,"q":"HOST.ex","category":"via","from":TIME,"until":TIME});
    let a = store::query(&db, &req, TIME).unwrap();
    assert_eq!(a["lost"], TIME - 5);
    assert_eq!(a["total"], 52);
    assert_eq!(a["rows"].as_array().unwrap().len(), PAGE);
    req["before"] = a["next"].clone();
    store::write(&mut db, &batch, 0, TIME).unwrap();
    let b = store::query(&db, &req, TIME).unwrap();
    assert_eq!(b["rows"].as_array().unwrap().len(), 52 - PAGE);
    assert_eq!(b["next"], Value::Null);
    assert_eq!(
        store::query(&db, &json!({"mac":OTHER}), TIME).unwrap()["total"],
        2
    );
    assert_eq!(
        store::query(&db, &json!({"q":"%' OR 1=1--"}), TIME).unwrap()["total"],
        0
    );
    assert!(store::query(&db, &json!({"mac":"any"}), TIME).is_err());
    assert!(store::query(&db, &json!({"category":"*"}), TIME).is_err());
}

#[test]
fn names_are_specific_to_the_live_connection_not_shared_ip() {
    let raw = "[TCP] 10.0.0.2:1234 --> 203.0.113.1:443 match Match using Residential[ViaAirport]";
    let mut ev = parse(raw).unwrap();
    let metadata = json!({"network":"tcp","sourceIP":"10.0.0.2","sourcePort":"1234","destinationIP":"203.0.113.1","destinationPort":"443","sniffHost":"Api.Example."});
    let snap = |m: &Value| json!({"connections":[{"metadata":m}]});
    for field in [
        "sourceIP",
        "sourcePort",
        "network",
        "destinationIP",
        "destinationPort",
        "sniffHost",
    ] {
        let mut other = metadata.clone();
        other[field] = json!("name:password@bad.test");
        ev.attach_name(&snap(&other), TIME);
        assert!(ev.domain.is_empty());
    }
    ev.attach_name(
        &json!({"connections":[{"metadata":metadata},{"metadata":metadata}]}),
        TIME,
    );
    ev.attach_name(&snap(&metadata), TIME + 1001);
    assert!(ev.domain.is_empty());
    ev.attach_name(&snap(&metadata), TIME + 13);
    assert_eq!(ev.domain, "api.example");
    let mut db = memory();
    store::write(&mut db, &[ev], 0, TIME).unwrap();
    for q in ["203.0.113.1", "api.example"] {
        let list = store::query(&db, &json!({"q":q}), TIME).unwrap();
        assert_eq!(list["rows"][0]["host"], "203.0.113.1");
        assert_eq!(list["rows"][0]["domain"], "api.example");
    }
}

#[test]
fn update_preserves_old_rows_without_inventing_names() {
    let mut db = memory();
    let ev =
        parse("[TCP] 10.0.0.2:1234 --> old.example:443 match Match using Residential[ViaAirport]")
            .unwrap();
    store::write(&mut db, &[ev], TIME - 1, TIME).unwrap();
    db.execute_batch("ALTER TABLE traffic DROP COLUMN domain; PRAGMA user_version=1;")
        .unwrap();
    store::init(&db).unwrap();
    store::init(&db).unwrap();
    let h = store::query(&db, &json!({}), TIME).unwrap();
    assert_eq!(h["rows"][0]["domain"], "");
    assert_eq!(h["rows"][0]["host"], "old.example");
    assert_eq!(h["lost"], TIME - 1);
}

#[test]
fn full_database_evicts_oldest_and_warns() {
    let mut db = memory();
    db.execute_batch("PRAGMA max_page_count=14").unwrap();
    let mut events = Vec::new();
    for i in 0..60 {
        let mut e = Event::new(TIME + i, MAC, "ok");
        e.host = "a".repeat(200);
        events.push(e);
    }
    for i in 0..8 {
        store::write(&mut db, &events, 0, TIME + i).unwrap();
    }
    let out = store::query(&db, &json!({}), TIME + 60).unwrap();
    assert!(out["trimmed"].as_i64().unwrap() > 0);
    assert_eq!(out["rows"][0]["id"], 480);
}
