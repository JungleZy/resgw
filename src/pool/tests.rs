use super::*;
fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    (a, l.accept().unwrap().0)
}

#[test]
fn cloned_budget_lease_releases_only_after_last_owner() {
    let budget = Budget::new_for_test().unwrap();
    let lease = budget.acquire(BudgetKind::Tcp).unwrap();
    let copy = lease.clone();
    drop(lease);
    assert_eq!(budget.total(BudgetKind::Tcp), 1);
    drop(copy);
    assert_eq!(budget.total(BudgetKind::Tcp), 0);
}

fn config() -> Value {
    json!({"proxies":[
        {"name":"ViaAirport","type":"socks5","server":"192.0.2.7","port":1234,"username":"res","password":"secret","udp":false,"dialer-proxy":"OpenClash"},
        {"name":"OpenClash","type":"socks5","server":"127.0.0.1","port":17891,"username":"oc","password":"first","udp":false}
    ],"proxy-groups":[{"name":"Residential","type":"fallback","proxies":["ViaAirport"]}]})
}

#[test]
fn only_openclash_loopback_has_a_queue() {
    let mut cfg = config();
    let lanes = configure(&mut cfg, || Ok([1; 16])).unwrap();
    assert_eq!(lanes.len(), 1);
    let lane = &lanes[0];
    assert_eq!(lane.upstream.first.user, b"oc");
    assert_eq!(lane.upstream.home.user, b"res");
    assert!(lane.listener.local_addr().unwrap().ip().is_loopback());
    assert_eq!(lane.name, "ViaAirport");
    assert!(!cfg.to_string().contains("secret"));
    assert_eq!(cfg["proxies"][0]["type"], "vless");
}

#[test]
fn udp_keeps_openclash_dialer_and_uses_no_extra_probe() {
    let mut cfg = config();
    for i in 0..2 {
        cfg["proxies"][i]["udp"] = json!(true);
    }
    cfg["rules"] = json!([
        "NETWORK,UDP,Residential",
        "NETWORK,UDP,REJECT",
        "MATCH,Residential"
    ]);
    let mut wrong = cfg.clone();
    wrong["rules"][1] = json!("MATCH,DIRECT");
    assert!(configure(&mut wrong, || panic!()).is_err());
    let lanes = configure(&mut cfg, || Ok([1; 16])).unwrap();
    assert_eq!(lanes.len(), 1);
    assert_eq!(cfg["proxies"][0]["udp"], false);
    assert_eq!(cfg["proxies"][2]["name"], "UDPViaAirport");
    #[cfg(not(feature = "udp-prewarm"))]
    assert_eq!(cfg["proxies"][2]["dialer-proxy"], "OpenClash");
    #[cfg(feature = "udp-prewarm")]
    {
        assert!(lanes[0].udp.is_some());
        assert_eq!(cfg["proxies"][2]["server"], "127.0.0.1");
        assert!(cfg["proxies"][2].get("dialer-proxy").is_none());
        assert!(!cfg.to_string().contains("secret"));
    }
    assert_eq!(cfg["proxies"][2]["udp"], true);
    assert_eq!(
        cfg["rules"],
        json!([
            "NETWORK,UDP,UDPViaAirport",
            "NETWORK,UDP,REJECT",
            "MATCH,Residential"
        ])
    );
    assert_eq!(cfg["proxy-groups"].as_array().unwrap().len(), 1);
}

#[test]
fn no_legacy_or_single_hop_configuration_can_start() {
    for (i, k, v) in [
        (0, "name", "Home"),
        (0, "dialer-proxy", "OtherProxy"),
        (0, "dialer-proxy", ""),
        (1, "server", "192.0.2.9"),
        (1, "name", "OtherProxy"),
    ] {
        let mut cfg = config();
        cfg["proxies"][i][k] = json!(v);
        assert!(configure(&mut cfg, || panic!()).is_err());
    }
    let mut c = config();
    c["proxy-groups"][0]["proxies"] = json!(["ViaAirport", "DIRECT"]);
    assert!(configure(&mut c, || panic!()).is_err());
}

#[test]
fn http_and_domain_endpoints_keep_openclash_dialer() {
    for (field, v) in [("type", json!("http")), ("server", json!("gateway.test"))] {
        let mut cfg = config();
        cfg["proxies"][0][field] = v;
        let prev = cfg.clone();
        assert!(configure(&mut cfg, || panic!()).unwrap().is_empty());
        assert_eq!(cfg, prev);
    }
}

#[test]
fn global_budget_lease_is_reclaimed() {
    let budget = Budget::new_for_test().unwrap();
    let lease = budget.acquire(BudgetKind::Tcp).unwrap();
    assert_eq!(budget.total(BudgetKind::Tcp), 1);
    drop(lease);
    assert_eq!(budget.total(BudgetKind::Tcp), 0);
}

#[test]
fn relay_forwards_both_directions_on_one_worker() {
    let (mut left, relay_left) = pair();
    let (relay_right, mut right) = pair();
    left.set_read_timeout(Some(LOCAL)).unwrap();
    right.set_read_timeout(Some(LOCAL)).unwrap();
    let thread = thread::spawn(move || relay_bidirectional(relay_left, relay_right));
    left.write_all(b"left-to-right").unwrap();
    let mut buf = [0; 32];
    let n = right.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"left-to-right");
    right.write_all(b"right-to-left").unwrap();
    let n = left.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"right-to-left");
    left.shutdown(Shutdown::Write).unwrap();
    right.shutdown(Shutdown::Write).unwrap();
    assert!(thread.join().unwrap().is_ok());
}

#[test]
fn epoll_reactor_forwards_multiple_connections() {
    let queue = Arc::new(Queue::default());
    let reactor = Reactor::start(queue.budget.clone()).unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let mut clients = Vec::new();
    let mut peers = Vec::new();
    for index in 0..4 {
        let (mut local, local_relay) = pair();
        let (remote_relay, mut remote) = pair();
        local.set_read_timeout(Some(LOCAL)).unwrap();
        remote.set_read_timeout(Some(LOCAL)).unwrap();
        active.fetch_add(1, Ordering::Relaxed);
        reactor
            .submit(Relay {
                local: local_relay,
                remote: remote_relay,
                lease: queue.budget.acquire(BudgetKind::Tcp).unwrap(),
                active: active.clone(),
            })
            .unwrap();
        local
            .write_all(format!("to-remote-{index}").as_bytes())
            .unwrap();
        let mut buf = [0; 32];
        let n = remote.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], format!("to-remote-{index}").as_bytes());
        remote
            .write_all(format!("to-local-{index}").as_bytes())
            .unwrap();
        let n = local.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], format!("to-local-{index}").as_bytes());
        clients.push(local);
        peers.push(remote);
    }
    for socket in &clients {
        socket.shutdown(Shutdown::Write).unwrap();
    }
    for socket in &peers {
        socket.shutdown(Shutdown::Write).unwrap();
    }
    drop(reactor);
}

#[test]
fn device_budget_owners_do_not_collide_within_one_process() {
    let root = std::env::temp_dir().join(format!(
        "resgw-budget-owner-{}-{}",
        std::process::id(),
        TEST_BUDGET_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let lock = root.with_extension("lock");
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(&lock);
    let first = Budget::at(
        root.to_str().unwrap(),
        lock.to_str().unwrap(),
        "02:aa:00:00:00:01",
    )
    .unwrap();
    let second = Budget::at(
        root.to_str().unwrap(),
        lock.to_str().unwrap(),
        "02:aa:00:00:00:02",
    )
    .unwrap();
    let first_lease = first.acquire(BudgetKind::Tcp).unwrap();
    let second_lease = second.acquire(BudgetKind::Tcp).unwrap();
    assert_eq!(second.owners(), 2);
    assert_eq!(second.total(BudgetKind::Tcp), 2);
    drop(first_lease);
    drop(second_lease);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_file(lock);
}

#[test]
fn concurrent_devices_receive_fair_budget_shares() {
    let root = std::env::temp_dir().join(format!(
        "resgw-budget-pressure-{}-{}",
        std::process::id(),
        TEST_BUDGET_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let lock = root.with_extension("lock");
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(&lock);
    let owners = 128;
    let budgets: Vec<_> = (0..owners)
        .map(|id| {
            Budget::group_for_test(
                &root,
                &lock,
                &format!("02:aa:00:00:{:02x}:{:02x}", id / 256, id % 256),
                id,
            )
            .unwrap()
        })
        .collect();
    for kind in [
        BudgetKind::Tcp,
        BudgetKind::Udp,
        BudgetKind::Prepare,
        BudgetKind::Worker,
    ] {
        let handles: Vec<_> = budgets
            .iter()
            .cloned()
            .map(|budget| {
                thread::spawn(move || {
                    let mut leases = Vec::new();
                    while let Some(lease) = budget.acquire(kind) {
                        leases.push(lease);
                    }
                    leases.len()
                })
            })
            .collect();
        let counts: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let expected = kind.limit().div_ceil(owners).min(kind.device_limit());
        assert!(counts.iter().all(|count| *count == expected));
        assert_eq!(counts.iter().sum::<usize>(), expected * owners);
    }
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_file(lock);
}

#[test]
fn idle_expiry_and_timeout_never_reuse_socket() {
    let q = Queue::default();
    let (old, _far) = pair();
    q.state.lock().unwrap().idle.push_back(Idle::for_test(
        old,
        Instant::now() - MAX_IDLE,
        &q.budget,
    ));
    assert!(q.take(Instant::now() + Duration::from_millis(25)).is_err());
    assert_eq!(q.snapshot()["ready"], 0);
    let (fresh, _far2) = pair();
    q.state
        .lock()
        .unwrap()
        .idle
        .push_back(Idle::for_test(fresh, Instant::now(), &q.budget));
    assert!(q.take(Instant::now() + LOCAL).is_ok());
    assert!(q.take(Instant::now() + Duration::from_millis(25)).is_err());
}

fn frame(key: u8, cmd: u8, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0];
    buf.extend([key; 16]);
    buf.extend([0, cmd, 1, 187, kind]);
    buf.extend(payload);
    buf
}
#[test]
fn reject_wrong_key_udp_and_multiplex() {
    for f in [
        frame(2, 1, 1, &[192, 0, 2, 1]),
        frame(1, 2, 1, &[192, 0, 2, 1]),
        frame(1, 3, 1, &[192, 0, 2, 1]),
        frame(1, 1, 2, &[0]),
    ] {
        let (mut c, mut s) = pair();
        c.write_all(&f).unwrap();
        assert!(receive(&mut s, &[1; 16], Instant::now() + LOCAL).is_err());
    }
}
#[test]
fn translate_only_the_address_and_port() {
    for (kind, typ, data) in [
        (1, 1, vec![192, 0, 2, 1]),
        (3, 4, vec![1; 16]),
        (2, 3, b"\x06x.test".to_vec()),
    ] {
        let (mut c, mut s) = pair();
        c.write_all(&frame(1, 1, kind, &data)).unwrap();
        c.write_all(b"unchanged").unwrap();
        let d = Instant::now() + LOCAL;
        let mut want = vec![5, 1, 0, typ];
        want.extend(data);
        want.extend([1, 187]);
        assert_eq!(receive(&mut s, &[1; 16], d).unwrap(), want);
        assert_eq!(read::<9>(&mut s, d).unwrap(), *b"unchanged");
    }
}
#[test]
fn no_auth_downgrade_or_success_on_rejected_dial() {
    let (mut cli, mut srv) = pair();
    srv.write_all(&[5, 0]).unwrap();
    let ep = Endpoint::parse(&config()["proxies"][0]).unwrap();
    assert!(ep.login(&mut cli, Instant::now() + LOCAL).is_err());
    assert_eq!(
        read::<3>(&mut srv, Instant::now() + LOCAL).unwrap(),
        [5, 1, 2]
    );
    let (mut cli, mut srv) = pair();
    srv.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(
        request(
            &mut cli,
            &[5, 1, 0, 1, 192, 0, 2, 1, 0, 80],
            Instant::now() + LOCAL
        )
        .is_err()
    );
}

#[test]
fn first_hop_completes_before_residential_login() {
    let mut cfg = config();
    let entry = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    cfg["proxies"][1]["port"] = json!(entry.local_addr().unwrap().port());
    let lane = configure(&mut cfg, || Ok([b't'; 16]))
        .unwrap()
        .pop()
        .unwrap();
    let task = thread::spawn(move || lane.upstream.prepare());
    let (mut c, _) = entry.accept().unwrap();
    let deadline = Instant::now() + LOCAL;
    assert_eq!(read::<3>(&mut c, deadline).unwrap(), [5, 1, 2]);
    c.write_all(&[5, 2]).unwrap();
    assert_eq!(
        read::<10>(&mut c, deadline).unwrap(),
        *b"\x01\x02oc\x05first"
    );
    c.write_all(&[1, 0]).unwrap();
    assert_eq!(
        read::<10>(&mut c, deadline).unwrap(),
        [5, 1, 0, 1, 192, 0, 2, 7, 4, 210]
    );
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(read::<3>(&mut c, deadline).unwrap(), [5, 1, 2]);
    c.write_all(&[5, 2]).unwrap();
    assert_eq!(
        read::<12>(&mut c, deadline).unwrap(),
        *b"\x01\x03res\x06secret"
    );
    c.write_all(&[1, 0]).unwrap();
    assert!(task.join().unwrap().is_ok());
}

#[test]
fn preconnected_stream_carries_domain_and_returns_bytes() {
    let mut cfg = config();
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut lanes = configure(&mut cfg, || Ok([b'r'; 16])).unwrap();
    let mut lane = lanes.remove(0);
    lane.upstream.first.addr = l.local_addr().unwrap();
    let addr = lane.listener.local_addr().unwrap();
    let q = lane.start(Budget::new_for_test().unwrap()).unwrap();
    let (mut r, _) = l.accept().unwrap();
    let d = Instant::now() + LOCAL;
    assert_eq!(read::<3>(&mut r, d).unwrap(), [5, 1, 2]);
    r.write_all(&[5, 2]).unwrap();
    assert_eq!(read::<10>(&mut r, d).unwrap(), *b"\x01\x02oc\x05first");
    r.write_all(&[1, 0]).unwrap();
    assert_eq!(
        read::<10>(&mut r, d).unwrap(),
        [5, 1, 0, 1, 192, 0, 2, 7, 4, 210]
    );
    r.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(read::<3>(&mut r, d).unwrap(), [5, 1, 2]);
    r.write_all(&[5, 2]).unwrap();
    assert_eq!(read::<12>(&mut r, d).unwrap(), *b"\x01\x03res\x06secret");
    r.write_all(&[1, 0]).unwrap();
    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(&frame(b'r', 1, 2, b"\x06a.test")).unwrap();
    let domain = b"\x05\x01\x00\x03\x06a.test\x01\xbb";

    assert_eq!(read::<13>(&mut r, d).unwrap(), *domain);
    r.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(read::<2>(&mut c, d).unwrap(), [0, 0]);
    c.write_all(b"test").unwrap();
    assert_eq!(&read::<4>(&mut r, d).unwrap(), b"test");
    r.write_all(b"done").unwrap();
    assert_eq!(&read::<4>(&mut c, d).unwrap(), b"done");
    assert_eq!(q.snapshot()["served"], 1);
}

#[test]
fn prefer_newest_and_reject_a_failed_batch_before_retry() {
    let queue = Arc::new(Queue::default());
    let (old, mut unused) = pair();
    let (newest, mut stale) = pair();
    {
        let mut s = queue.state.lock().unwrap();
        s.idle.push_back(Idle::for_test(
            old,
            Instant::now() - Duration::from_secs(2),
            &queue.budget,
        ));
        s.idle
            .push_back(Idle::for_test(newest, Instant::now(), &queue.budget));
    }
    let (fresh, mut endpoint) = pair();
    let q = queue.clone();
    let deadline = Instant::now() + LOCAL;
    let req = [5, 1, 0, 1, 192, 0, 2, 2, 0, 80];
    let t = thread::spawn(move || q.connect(&req, deadline));
    assert_eq!(read::<10>(&mut stale, deadline).unwrap(), req);
    drop(stale);
    // 首次失败之后必须主动清空原批次。已有的旧隧道不能收到任何目标数据。
    unused.set_read_timeout(Some(LOCAL)).unwrap();
    assert_eq!(unused.read(&mut [0; 1]).unwrap(), 0);
    queue.state.lock().unwrap().idle.push_back(Idle::for_test(
        fresh,
        Instant::now(),
        &queue.budget,
    ));
    queue.wake.notify_all();
    assert_eq!(read::<10>(&mut endpoint, deadline).unwrap(), req);
    endpoint.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(t.join().unwrap().is_ok());
    let stats = queue.snapshot();
    assert_eq!(stats["discarded"], 2);
    assert_eq!(stats["recovered"], 1);
}
