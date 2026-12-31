use super::*;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::unix::fs::OpenOptionsExt,
    process::{ChildStdout, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DB: &str = "/etc/resgw/history.sqlite3";
const GAP: &str = "/var/run/resgw/history-gap";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn database() -> Result<Connection, Error> {
    let err = "无法打开独立历史库";
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(DB)
        .map_err(|_| err)?;
    let db = Connection::open_with_flags(
        DB,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| err)?;
    store::init(&db).map_err(|_| err)?;
    Ok(db)
}

pub fn reply(req: &Value) -> Value {
    let result = (|| {
        let data = text(req, "data");
        if data.len() > 2048 {
            return Err("请求过长");
        }
        let filter: Value = serde_json::from_str(data).map_err(|_| "查询格式无效")?;
        let db = database()?;
        let time = now();
        let mut result = store::query(&db, &filter, time)?;
        let gap = fs::read_to_string(GAP)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);
        if gap > time - DAY && gap > result["lost"].as_i64().unwrap_or(0) {
            result["lost"] = json!(gap);
        }
        Ok(result)
    })();
    result.unwrap_or_else(|e: Error| json!({"ok":false,"error":e}))
}

fn gap() {
    let _ = fs::write(GAP, now().to_string());
}

pub fn retention() -> ! {
    // 即使全部设备已撤销或关闭网关也要清理，防止最后一批记录永久残留。
    let mut last = std::collections::BTreeMap::<String, &'static str>::new();
    let mut dns = std::collections::BTreeMap::<String, u64>::new();
    let mut next_dns = Instant::now();
    let mut cleanup = Instant::now();
    loop {
        let signed = std::path::Path::new("/var/run/resgw/rules.sha").is_file();
        let mut active = std::collections::BTreeMap::new();
        let ts = now();
        let mut events = Vec::new();
        for line in fs::read_to_string("/var/run/resgw/plan")
            .unwrap_or_default()
            .lines()
        {
            let f: Vec<_> = line.split_ascii_whitespace().collect();
            if f.len() != 4 {
                continue;
            }
            let Some(mac) = devices::mac(f[1]) else {
                continue;
            };
            let phase = if !signed || f[2] == "0" {
                "hold"
            } else {
                "active"
            };
            if last.get(&mac) != Some(&phase) {
                events.push(Event::new(ts, &mac, phase));
            }
            active.insert(mac, phase);
        }
        for mac in last.keys() {
            if !active.contains_key(mac) {
                events.push(Event::new(ts, mac, "stop"));
            }
        }
        dns.retain(|mac, _| active.get(mac) == Some(&"active"));
        if !active.is_empty() && signed && Instant::now() >= next_dns {
            next_dns = Instant::now() + Duration::from_secs(60);
            let counters = crate::status::output(
                "/usr/sbin/nft",
                &["list", "chain", "inet", "resgw", "capture"],
            );
            for (id, n) in counters.lines().filter_map(dns_counter) {
                if active.get(&id) != Some(&"active") || dns.insert(id.clone(), n) == Some(n) {
                    continue;
                }
                let mut v = Event::new(ts, &id, "local");
                v.proto = "DNS";
                v.path = "dns";
                v.rule = n.to_string();
                events.push(v);
            }
        }
        last = active;
        if !events.is_empty() {
            if let Ok(mut db) = database() {
                if store::write(&mut db, &events, 0, ts).is_err() {
                    gap();
                }
            } else {
                gap();
            }
        }
        if Instant::now() >= cleanup && fs::exists(DB).unwrap_or(false) {
            cleanup = Instant::now() + Duration::from_secs(60);
            if let Ok(db) = database() {
                if store::clean(&db, now()).is_err() {
                    gap();
                }
                let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
            } else {
                gap();
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}

#[derive(Clone)]
struct Sink {
    tx: SyncSender<Event>,
    lost: Arc<AtomicI64>,
}

impl Sink {
    // 记录线程不得将磁盘延迟传给核心的 stdout 和网络线程。
    fn send(&self, event: Event) {
        if self.tx.try_send(event).is_err() {
            self.lost.store(now(), Ordering::Relaxed);
        }
    }
}

fn writer(rx: Receiver<Event>, lost: Arc<AtomicI64>, dir: String) {
    let mut db = None;
    let mut batch = Vec::with_capacity(128);
    let mut next_lookup = Instant::now();
    while let Ok(first) = rx.recv() {
        batch.push(first);
        let deadline = Instant::now() + Duration::from_millis(600);
        let mut checked = 0;
        loop {
            let needs = batch[checked..].iter().any(Event::needs_domain);
            if needs {
                // 只在有新连接时读取本设备的本地快照，合并同一批并限制轮询频率。
                let due = (Instant::now() + Duration::from_millis(10))
                    .max(next_lookup)
                    .min(deadline);
                while batch.len() < 128 && Instant::now() < due {
                    match rx.recv_timeout(due.saturating_duration_since(Instant::now())) {
                        Ok(v) => batch.push(v),
                        Err(_) => break,
                    }
                }
                if Instant::now() >= next_lookup {
                    if let Some(active) = crate::status::fetch(&dir, "connections") {
                        let ts = now();
                        for event in &mut batch[checked..] {
                            event.attach_name(&active, ts);
                        }
                    }
                    next_lookup = Instant::now() + Duration::from_millis(40);
                }
            }
            checked = batch.len();
            if checked == 128 || Instant::now() >= deadline {
                break;
            }
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(msg) => batch.push(msg),
                Err(_) => break,
            }
        }
        if db.is_none() {
            db = database().ok();
        }
        let missing = lost.swap(0, Ordering::Relaxed);
        if db
            .as_mut()
            .is_none_or(|db| store::write(db, &batch, missing, now()).is_err())
        {
            gap();
            lost.store(now(), Ordering::Relaxed);
            db = None;
            thread::sleep(Duration::from_secs(2));
        }
        batch.clear();
    }
}

pub struct Check {
    port: u16,
    password: String,
}

// 仅在设备核心内部使用的认证回环入口，强制经该设备的住宅组。探测不匹配直连白名单。
pub fn listener(cfg: &mut Value, random: Option<[u8; 16]>) -> Option<Check> {
    let password = format!("{:032x}", u128::from_be_bytes(random?));
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .ok()?
        .local_addr()
        .ok()?
        .port();
    cfg["listeners"] = json!([{"name":"resgw-sample","type":"socks","listen":"127.0.0.1","port":port,
        "proxy":"Residential","users":[{"username":"local","password":password}],"udp":false}]);
    Some(Check { port, password })
}

fn probe(check: &Check) -> Option<String> {
    // 不传用户数据。忽略环境代理和 curlrc，禁用重定向，凭证只走管道。
    let mut cmd = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-q",
            "--silent",
            "--fail",
            "--max-time",
            "9",
            "--connect-timeout",
            "6",
            "--noproxy",
            "",
            "--socks5-hostname",
            &format!("127.0.0.1:{}", check.port),
            "--max-filesize",
            "64",
            "--config",
            "-",
            "https://api.ipify.org/",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = writeln!(
        cmd.stdin.take()?,
        "proxy-user = \"local:{}\"",
        check.password
    )
    .is_ok();
    let res = cmd.wait_with_output().ok()?;
    if !written || !res.status.success() {
        return None;
    }
    let ip: Ipv4Addr = std::str::from_utf8(&res.stdout).ok()?.trim().parse().ok()?;
    (!ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast())
    .then(|| ip.to_string())
}

// connect UDP 只进行本地选路，不发送数据。不能把 WAN 接口地址当作直连公网 IP。
fn wan() -> Option<String> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.connect("1.1.1.1:443").ok()?;
    Some(s.local_addr().ok()?.ip().to_string())
}

fn sampler(
    mac: String,
    endpoint: String,
    check: Option<Check>,
    current: Arc<Mutex<Sample>>,
    sink: Sink,
    managed_label: Option<String>,
) {
    thread::sleep(Duration::from_secs(3));
    let mut previous = database().ok().and_then(|db|db.query_row(
        "SELECT ip FROM traffic WHERE mac=?1 AND proto='CHECK' AND ts>?2 AND ts<=?3 AND ip<>'' ORDER BY id DESC LIMIT 1",
        params![mac,now()-DAY,now()],|r|r.get::<_,String>(0)).ok()).unwrap_or_default();
    loop {
        let due = Instant::now() + Duration::from_secs(60);
        let sample = Sample {
            node: managed_label
                .clone()
                .or_else(crate::first_hop::original_name)
                .unwrap_or_default(),
            wan: wan().unwrap_or_default(),
            ip: check.as_ref().and_then(probe).unwrap_or_default(),
            time: now(),
        };
        let state = if sample.ip.is_empty() {
            "probe_failed"
        } else {
            let changed = !previous.is_empty() && previous != sample.ip;
            previous.clone_from(&sample.ip);
            if changed { "changed" } else { "ok" }
        };
        let mut v = Event::new(sample.time, &mac, state);
        v.proto = "CHECK";
        v.path = "probe";
        v.endpoint = endpoint.clone();
        v.sample = sample.clone();
        *current.lock().unwrap_or_else(|e| e.into_inner()) = sample;
        sink.send(v);
        thread::sleep(due.saturating_duration_since(Instant::now()));
    }
}

pub fn attach(
    output: ChildStdout,
    mac: &str,
    endpoint: String,
    check: Option<Check>,
    managed_label: Option<String>,
) {
    let (tx, rx) = sync_channel(4096);
    let lost = Arc::new(AtomicI64::new(0));
    let sink = Sink {
        tx,
        lost: lost.clone(),
    };
    // 专用节点名跟随本进程使用的那份配置，切换时不向旧进程套用数据库的新选择。
    let initial = Sample {
        node: managed_label
            .clone()
            .or_else(crate::first_hop::original_name)
            .unwrap_or_default(),
        ..Sample::default()
    };
    let current = Arc::new(Mutex::new(initial));
    let dir = format!("/var/run/resgw/{}", crate::profiles::key(mac));
    thread::spawn(move || writer(rx, lost, dir));
    let mut start = Event::new(now(), mac, "start");
    start.endpoint = endpoint.clone();
    sink.send(start);
    let mac = mac.to_owned();
    let (client, address, reading, collector) =
        (mac.clone(), endpoint.clone(), current.clone(), sink.clone());
    thread::spawn(move || sampler(client, address, check, reading, collector, managed_label));
    thread::spawn(move || {
        let mut reader = BufReader::new(output);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                _ => {}
            }
            let s = String::from_utf8_lossy(&line);
            if let Some(mut event) = connection(&s, now(), &mac, &endpoint) {
                event.associate(&current.lock().unwrap_or_else(|e| e.into_inner()));
                sink.send(event);
            } else if s.contains(" --> ")
                && !s.contains("127.0.0.1:")
                && (s.contains("[TCP]") || s.contains("[UDP]"))
            {
                sink.lost.store(now(), Ordering::Relaxed);
            }
        }
    });
}
