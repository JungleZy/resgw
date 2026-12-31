//! 每个启用 UDP 的已放行设备单独预备两个未交付的 UDP ASSOCIATE。
//! 认证和控制通道经现有 TCP 池。数据报仍经本机 OpenClash 封装，绝不向住宅地址直接发包。
use super::*;
use std::net::UdpSocket;

const ASSOCIATE: [u8; 10] = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
const SPARE_TTL: Duration = Duration::from_secs(18);
const REFRESH: Duration = Duration::from_secs(14);
const SPARES: usize = 2;
const UDP_SETUP: Duration = Duration::from_secs(5);
const FIRST_TRY: Duration = Duration::from_millis(1800);
const MAX_DATAGRAM: usize = 65507;
// 每台设备独立进程的 UDP 会话上限，避免控制和转发线程无限增长。
const LIMIT: usize = 32;
const TICK: Duration = Duration::from_millis(200);

#[derive(Default)]
pub(super) struct Stats {
    hits: u64,
    cold: u64,
    recovered: u64,
    failed: u64,
}

impl Stats {
    pub(super) fn attach(&self, mut snapshot: Value) -> Value {
        if self.hits + self.cold + self.recovered + self.failed > 0 {
            snapshot["udp"] = json!({"hits":self.hits,"cold":self.cold,
                "recovered":self.recovered,"failed":self.failed});
        }
        snapshot
    }
}

pub(super) struct Entry {
    listen: TcpListener,
    password: String,
    route: Arc<Route>,
}

struct Route {
    home: SocketAddr,
    first: Endpoint,
}

pub(super) fn configure(
    cfg: &mut Value,
    mut secret: impl FnMut() -> io::Result<[u8; 16]>,
) -> io::Result<Option<Entry>> {
    let udp = &cfg["proxies"][2];
    if udp.is_null() {
        return Ok(None);
    }
    if udp["name"] != "UDPViaAirport"
        || udp["dialer-proxy"] != "OpenClash"
        || udp["udp"] != true
        || cfg["proxies"][1]["name"] != "OpenClash"
        || cfg["proxies"][1]["udp"] != true
    {
        return Err(invalid());
    }
    let home = Endpoint::parse(udp).ok_or_else(invalid)?.addr;
    let first = Endpoint::parse(&cfg["proxies"][1])
        .filter(|x| {
            x.addr.ip() == Ipv4Addr::LOCALHOST
                && (x.addr.port() == crate::first_hop::PORT
                    || (cfg.get("resgw-hop").is_some()
                        && x.addr.port() >= 1024
                        && x.user == b"relay"
                        && x.password.len() == 32))
        })
        .ok_or_else(invalid)?;
    let password = format!("{:032x}", u128::from_be_bytes(secret()?));
    let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    cfg["proxies"][2] = json!({"type":"socks5","name":"UDPViaAirport","server":"127.0.0.1",
        "port":listen.local_addr()?.port(),"udp":true,"username":"udp","password":password});
    Ok(Some(Entry {
        listen,
        password,
        route: Arc::new(Route { home, first }),
    }))
}

// 控制端返回的 0.0.0.0 表示使用该控制连接原有的服务地址。
// 本机入口只允许回环和专用端口。住宅中继可以单独分配公网 IPv4。
fn associate(ctrl: &mut TcpStream, base: SocketAddr, until: Instant) -> io::Result<SocketAddr> {
    send(ctrl, &ASSOCIATE, until)?;
    let [5, 0, 0, 1, a, b, c, d, h, l] = read::<10>(ctrl, until)? else {
        return Err(invalid());
    };
    let mut ip = Ipv4Addr::new(a, b, c, d);
    if ip.is_unspecified() {
        ip = match base.ip() {
            std::net::IpAddr::V4(v) => v,
            _ => return Err(invalid()),
        }
    }
    let port = u16::from_be_bytes([h, l]);
    let addr = SocketAddr::from((ip, port));
    if port == 0
        || if base.ip().is_loopback() {
            addr != base
        } else {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        }
    {
        return Err(invalid());
    }
    ctrl.set_nonblocking(true)?;
    Ok(addr)
}

fn alive(s: &TcpStream) -> bool {
    matches!(s.peek(&mut [0u8;1]),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
}

// 只在交付给应用之前重试一次。拒绝、错误类型或中继地址异常直接失败。
fn home_channel(
    q: &Queue,
    home: SocketAddr,
    until: Instant,
) -> io::Result<(TcpStream, SocketAddr, Lease)> {
    let (mut ctrl, mut lease) = q.take(until)?;
    let started = Instant::now();
    match associate(&mut ctrl, home, until.min(started + FIRST_TRY)) {
        Ok(addr) => Ok((ctrl, addr, lease)),
        Err(e)
            if timeout(&e)
                || matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                ) =>
        {
            drop(ctrl);
            let (mut fresh, fresh_lease) = q.take_since(until, Some(started))?;
            lease = fresh_lease;
            let addr = associate(&mut fresh, home, until)?;
            q.state.lock().unwrap().udp.recovered += 1;
            Ok((fresh, addr, lease))
        }
        Err(e) => Err(e),
    }
}

struct Session {
    home: TcpStream,
    _tcp_lease: Option<Lease>,
    _first_tcp_lease: Option<Lease>,
    first: TcpStream,
    data: UdpSocket,
    envelope: [u8; 10],
    since: Instant,
}

impl Session {
    fn ready(&self) -> bool {
        self.since.elapsed() < SPARE_TTL && alive(&self.home) && alive(&self.first)
    }
    fn open(q: &Queue, r: &Route) -> io::Result<Self> {
        let result = Self::prepare(q, r);
        if result.is_err() {
            q.state.lock().unwrap().udp.failed += 1;
        }
        result
    }
    fn prepare(q: &Queue, r: &Route) -> io::Result<Self> {
        let until = Instant::now() + UDP_SETUP;
        let (home, relay, tcp_lease) = home_channel(q, r.home, until)?;
        let first_tcp_lease = q
            .budget
            .acquire(BudgetKind::Tcp)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局 TCP 预算已满"))?;
        let mut first = TcpStream::connect_timeout(&r.first.addr, remaining(until)?)?;
        first.set_nodelay(true)?;
        r.first.login(&mut first, until)?;
        let addr = associate(&mut first, r.first.addr, until)?;
        let data = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        data.connect(addr)?;
        data.set_read_timeout(Some(TICK))?;
        let std::net::IpAddr::V4(ip) = relay.ip() else {
            return Err(invalid());
        };
        let mut envelope = [0u8; 10];
        envelope[3] = 1;
        envelope[4..8].copy_from_slice(&ip.octets());
        envelope[8..].copy_from_slice(&relay.port().to_be_bytes());
        Ok(Self {
            home,
            _tcp_lease: Some(tcp_lease),
            _first_tcp_lease: Some(first_tcp_lease),
            first,
            data,
            envelope,
            since: Instant::now(),
        })
    }
}

fn open_with_budget(q: &Queue, route: &Route) -> io::Result<Session> {
    let _prepare = q
        .budget
        .acquire(BudgetKind::Prepare)
        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局预热预算已满"))?;
    Session::open(q, route)
}

// 保留内层 SOCKS5 的目的域名和报文边界。拒绝分片、缺失端口及空数据。
fn payload(v: &[u8]) -> bool {
    if !v.starts_with(&[0, 0, 0]) {
        return false;
    }
    let at = match v.get(3) {
        Some(1) => 8,
        Some(3) if v.get(4).is_some_and(|n| *n > 0) => 5 + usize::from(v[4]),
        Some(4) => 20,
        _ => return false,
    };
    v.len() > at + 2 && v[at..at + 2] != [0, 0]
}

fn auth(s: &mut TcpStream, password: &str, until: Instant) -> io::Result<()> {
    let [5, n] = read::<2>(s, until)? else {
        return Err(invalid());
    };
    if n == 0 || !bytes(s, n.into(), until)?.contains(&2) {
        return Err(invalid());
    }
    send(s, &[5, 2], until)?;
    if read::<5>(s, until)? != [1, 3, b'u', b'd', b'p']
        || usize::from(read::<1>(s, until)?[0]) != password.len()
        || bytes(s, password.len(), until)? != password.as_bytes()
    {
        return Err(invalid());
    }
    send(s, &[1, 0], until)?;
    let [5, 3, 0, atyp] = read::<4>(s, until)? else {
        return Err(invalid());
    };
    host_bytes(s, atyp, until)?;
    read::<2>(s, until)?;
    Ok(())
}

fn timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn relay_udp(mut ctrl: TcpStream, session: Session) -> io::Result<()> {
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    local.set_nonblocking(true)?;
    session.data.set_nonblocking(true)?;
    let [hi, lo] = local.local_addr()?.port().to_be_bytes();
    send(
        &mut ctrl,
        &[5, 0, 0, 1, 127, 0, 0, 1, hi, lo],
        Instant::now() + LOCAL,
    )?;
    ctrl.set_nonblocking(true)?;
    let mut peer = None;
    // 留出完整接收空间，避免把截断的报文作为正常载荷发出。
    let mut b = vec![0u8; MAX_DATAGRAM + 10];
    let header = session.envelope;
    while alive(&ctrl) && alive(&session.home) && alive(&session.first) {
        let mut fds = [
            libc::pollfd {
                fd: local.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: session.data.as_raw_fd(),
                events: if peer.is_some() { libc::POLLIN } else { 0 },
                revents: 0,
            },
        ];
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, TICK.as_millis() as _) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if fds[0].revents & libc::POLLIN != 0 {
            if peer.is_none() {
                let (n, src) = match local.recv_from(&mut b[10..]) {
                    Ok(packet) => packet,
                    Err(error) if timeout(&error) => continue,
                    Err(error) => return Err(error),
                };
                if !src.ip().is_loopback() || n + 10 > MAX_DATAGRAM || !payload(&b[10..n + 10]) {
                    continue;
                }
                local.connect(src)?;
                peer = Some(src);
                b[..10].copy_from_slice(&header);
                session.data.send(&b[..n + 10])?;
            } else {
                let n = match local.recv(&mut b[10..]) {
                    Ok(n) => n,
                    Err(error) if timeout(&error) => continue,
                    Err(error) => return Err(error),
                };
                if n + 10 <= MAX_DATAGRAM && payload(&b[10..n + 10]) {
                    session.data.send(&b[..n + 10])?;
                }
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let n = match session.data.recv(&mut b) {
                Ok(n) => n,
                Err(error) if timeout(&error) => continue,
                Err(error) => return Err(error),
            };
            if n >= 10 && b[..n].starts_with(&header) && payload(&b[10..n]) {
                local.send(&b[10..n])?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Spares {
    idle: Mutex<VecDeque<Session>>,
    wake: Condvar,
}
impl Spares {
    fn take(&self) -> Option<Session> {
        let mut idle = self.idle.lock().unwrap();
        idle.retain(Session::ready);
        let item = idle.pop_front();
        self.wake.notify_one();
        item
    }
    fn fill(&self, q: &Queue, route: &Route) {
        loop {
            let mut idle = self.idle.lock().unwrap();
            idle.retain(Session::ready);
            if idle.len() == SPARES && idle[0].since.elapsed() < REFRESH {
                drop(self.wake.wait_timeout(idle, TICK));
                continue;
            }
            // 在锁外建立替换通道，成功前不提前丢弃仍可用的备用连接。
            drop(idle);
            match open_with_budget(q, route) {
                Ok(new) => {
                    let mut idle = self.idle.lock().unwrap();
                    if idle.len() == SPARES {
                        idle.pop_front();
                    }
                    idle.push_back(new);
                }
                Err(_) => thread::sleep(Duration::from_secs(2)),
            }
        }
    }
}

impl Entry {
    pub(super) fn start(&self, q: Arc<Queue>) -> io::Result<()> {
        let spare = Arc::new(Spares::default());
        let (slot, route, queue) = (spare.clone(), self.route.clone(), q.clone());
        let spare_lease = q
            .budget
            .acquire(BudgetKind::Worker)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局工作线程预算已满"))?;
        worker(move || {
            let _spare_lease = spare_lease;
            slot.fill(&queue, &route);
        })?;
        let listener = self.listen.try_clone()?;
        let (route, password) = (self.route.clone(), self.password.clone());
        let listener_lease = q
            .budget
            .acquire(BudgetKind::Worker)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局工作线程预算已满"))?;
        worker(move || {
            let _listener_lease = listener_lease;
            let live = Arc::new(AtomicUsize::new(0));
            for incoming in listener.incoming() {
                let Ok(mut ctrl) = incoming else {
                    thread::sleep(TICK);
                    continue;
                };
                if live.load(Ordering::Relaxed) >= LIMIT {
                    continue;
                }
                let (pw, slot, q, route, active) = (
                    password.clone(),
                    spare.clone(),
                    q.clone(),
                    route.clone(),
                    live.clone(),
                );
                let Some(worker_lease) = q.budget.acquire(BudgetKind::Worker) else {
                    continue;
                };
                live.fetch_add(1, Ordering::Relaxed);
                if worker(move || {
                    let _worker_lease = worker_lease;
                    let _ = ctrl.set_nodelay(true);
                    if auth(&mut ctrl, &pw, Instant::now() + LOCAL).is_ok() {
                        let Some(udp_lease) = q.budget.acquire(BudgetKind::Udp) else {
                            active.fetch_sub(1, Ordering::Relaxed);
                            return;
                        };
                        let s = if let Some(s) = slot.take() {
                            q.state.lock().unwrap().udp.hits += 1;
                            Ok(s)
                        } else {
                            q.state.lock().unwrap().udp.cold += 1;
                            open_with_budget(&q, &route)
                        };
                        if let Ok(s) = s {
                            let _udp_lease = udp_lease;
                            let _ = relay_udp(ctrl, s);
                        }
                    }
                    active.fetch_sub(1, Ordering::Relaxed);
                })
                .is_err()
                {
                    live.fetch_sub(1, Ordering::Relaxed);
                }
            }
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    #[test]
    fn stale_control_retries_once_on_new_authentication() {
        let q = Arc::new(Queue::default());
        let (old, mut older) = pair();
        let (stale, mut upstream) = pair();
        let (new, mut fresh) = pair();
        let deadline = Instant::now() + LOCAL;
        {
            let mut state = q.state.lock().unwrap();
            state
                .idle
                .push_back(Idle::for_test(old, Instant::now(), &q.budget));
            state
                .idle
                .push_back(Idle::for_test(stale, Instant::now(), &q.budget));
        }
        let worker = q.clone();
        let home = "192.0.2.1:1234".parse().unwrap();
        let t = thread::spawn(move || home_channel(&worker, home, deadline));
        assert_eq!(read::<10>(&mut upstream, deadline).unwrap(), ASSOCIATE);
        drop(upstream);
        q.state
            .lock()
            .unwrap()
            .idle
            .push_back(Idle::for_test(new, Instant::now(), &q.budget));
        q.wake.notify_all();
        assert_eq!(read::<10>(&mut fresh, deadline).unwrap(), ASSOCIATE);
        fresh.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 4, 210]).unwrap();
        assert_eq!(t.join().unwrap().unwrap().1, home);
        assert_eq!(q.snapshot()["udp"]["recovered"], 1);
        older.set_nonblocking(true).unwrap();
        assert!(timeout(&older.read(&mut [0]).unwrap_err()));
    }

    #[test]
    fn explicit_rejection_does_not_trigger_retry() {
        let q = Queue::default();
        let (s, mut peer) = pair();
        q.state
            .lock()
            .unwrap()
            .idle
            .push_back(Idle::for_test(s, Instant::now(), &q.budget));
        let server = thread::spawn(move || {
            assert_eq!(
                read::<10>(&mut peer, Instant::now() + LOCAL).unwrap(),
                ASSOCIATE
            );
            peer.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 1]).unwrap();
        });
        let home = "192.0.2.1:1234".parse().unwrap();
        let err = home_channel(&q, home, Instant::now() + LOCAL).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
        assert_eq!(q.state.lock().unwrap().udp.recovered, 0);
    }

    #[test]
    fn partial_reply_times_out_then_uses_only_one_fresh_channel() {
        let q = Arc::new(Queue::default());
        let (stalled, mut server) = pair();
        let (fresh, mut retry) = pair();
        let (untouched, mut third) = pair();
        let deadline = Instant::now() + UDP_SETUP;
        let home = "192.0.2.7:9090".parse().unwrap();
        q.state
            .lock()
            .unwrap()
            .idle
            .push_back(Idle::for_test(stalled, Instant::now(), &q.budget));
        let copy = q.clone();
        let start = Instant::now();
        let thread = thread::spawn(move || home_channel(&copy, home, deadline));
        assert_eq!(read::<10>(&mut server, deadline).unwrap(), ASSOCIATE);
        server.write_all(&[5, 0, 0, 1]).unwrap();
        {
            let mut state = q.state.lock().unwrap();
            state
                .idle
                .push_back(Idle::for_test(untouched, Instant::now(), &q.budget));
            state
                .idle
                .push_back(Idle::for_test(fresh, Instant::now(), &q.budget));
        }
        q.wake.notify_all();
        assert_eq!(read::<10>(&mut retry, deadline).unwrap(), ASSOCIATE);
        assert!(start.elapsed() >= FIRST_TRY.saturating_sub(Duration::from_millis(100)));
        drop(retry);
        assert!(thread.join().unwrap().is_err());
        third.set_nonblocking(true).unwrap();
        assert!(timeout(&third.read(&mut [0]).unwrap_err()));
        assert_eq!(q.state.lock().unwrap().udp.recovered, 0);
    }

    #[test]
    fn spare_is_private_once_and_closed_or_expired_entries_are_skipped() {
        let spares = Spares::default();
        let mut peers = Vec::new();
        let mut expected = None;
        for idx in 0..3 {
            let (home, h) = pair();
            let (first, f) = pair();
            home.set_nonblocking(true).unwrap();
            first.set_nonblocking(true).unwrap();
            if idx == 1 {
                h.shutdown(Shutdown::Both).unwrap();
                // 收到远端 FIN 后再取池，不依赖线程调度顺序。
                home.set_nonblocking(false).unwrap();
                home.set_read_timeout(Some(LOCAL)).unwrap();
                assert_eq!(home.peek(&mut [0]).unwrap(), 0);
                home.set_nonblocking(true).unwrap();
            }
            peers.push((h, f));
            let data = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            if idx == 2 {
                expected = Some(data.local_addr().unwrap());
            }
            spares.idle.lock().unwrap().push_back(Session {
                home,
                _tcp_lease: None,
                _first_tcp_lease: None,
                first,
                data,
                envelope: [0; 10],
                since: if idx == 0 {
                    Instant::now() - SPARE_TTL
                } else {
                    Instant::now()
                },
            });
        }
        let item = spares.take().unwrap();
        assert_eq!(Some(item.data.local_addr().unwrap()), expected);
        assert!(spares.take().is_none());
    }

    #[test]
    fn rejects_wrong_credentials_and_connect() {
        for (password, cmd) in [("no", 3), ("ok", 1), ("ok", 3)] {
            let (mut client, mut local) = pair();
            let mut req = vec![5, 1, 2, 1, 3, b'u', b'd', b'p', 2];
            req.extend(password.as_bytes());
            req.extend([5, cmd, 0, 1, 0, 0, 0, 0, 0, 0]);
            client.write_all(&req).unwrap();
            assert_eq!(
                auth(&mut local, "ok", Instant::now() + LOCAL).is_ok(),
                password == "ok" && cmd == 3
            );
        }
    }

    #[test]
    fn no_public_relay_substitution_for_local_first_hop() {
        let first: SocketAddr = "127.0.0.1:17891".parse().unwrap();
        for (ip, port, ok) in [
            ([127, 0, 0, 1], 17891u16, true),
            ([0, 0, 0, 0], 17891, true),
            ([127, 0, 0, 1], 80, false),
            ([192, 0, 2, 5], 17891, false),
            ([0, 0, 0, 0], 0, false),
        ] {
            let (mut fake, mut ctrl) = pair();
            let mut answer = vec![5, 0, 0, 1];
            answer.extend(ip);
            answer.extend(port.to_be_bytes());
            fake.write_all(&answer).unwrap();
            assert_eq!(
                associate(&mut ctrl, first, Instant::now() + LOCAL).is_ok(),
                ok
            );
        }
    }

    #[test]
    fn two_replies_reuse_one_association_and_ignore_unrelated_sources() {
        let (mut client, control) = pair();
        let (home, _home_peer) = pair();
        let (first, _first_peer) = pair();
        home.set_nonblocking(true).unwrap();
        first.set_nonblocking(true).unwrap();
        let sock = || {
            let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s
        };
        let (app, data, relay) = (sock(), sock(), sock());
        data.set_read_timeout(Some(TICK)).unwrap();
        data.connect(relay.local_addr().unwrap()).unwrap();
        let header = [0, 0, 0, 1, 192, 0, 2, 9, 1, 2];
        let mut s = Session {
            home,
            _tcp_lease: None,
            _first_tcp_lease: None,
            first,
            data,
            envelope: header,
            since: Instant::now() - SPARE_TTL,
        };
        assert!(!s.ready());
        s.since = Instant::now();
        assert!(s.ready());
        let serve = thread::spawn(move || relay_udp(control, s));
        let ack = read::<10>(&mut client, Instant::now() + LOCAL).unwrap();
        assert_eq!(&ack[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
        app.connect((Ipv4Addr::LOCALHOST, u16::from_be_bytes([ack[8], ack[9]])))
            .unwrap();
        let mut last = None;
        for x in [1, 2] {
            let body = [0, 0, 0, 1, 192, 0, 2, 1, 1, 187, x];
            app.send(&body).unwrap();
            let mut b = [0u8; 64];
            let (n, addr) = relay.recv_from(&mut b).unwrap();
            assert_eq!(&b[..10], &header);
            assert_eq!(&b[10..n], &body);
            if let Some(old) = last {
                assert_eq!(addr, old)
            }
            last = Some(addr);
            let mut other = b;
            other[7] ^= 1;
            other[n - 1] = 0;
            relay.send_to(&other[..n], addr).unwrap();
            relay.send_to(&b[..n], addr).unwrap();
            let n = app.recv(&mut b).unwrap();
            assert_eq!(&b[..n], &body);
        }
        drop(client);
        serve.join().unwrap().unwrap();
    }
    #[test]
    fn datagram_boundaries() {
        let mut p = [0, 0, 0, 1, 192, 0, 2, 1, 1, 187, 99];
        assert!(payload(&p));
        for n in 0..p.len() {
            assert!(!payload(&p[..n]));
        }
        p[2] = 1;
        assert!(!payload(&p));
        p[2] = 0;
        p[8] = 0;
        p[9] = 0;
        assert!(!payload(&p));
        assert!(!payload(&[0, 0, 0, 3, 255, 1, 1, 1]));
        assert!(payload(&[0, 0, 0, 3, 1, b'x', 0, 53, 1]));
    }
    #[test]
    fn header_validation() {
        let mut cfg = json!({"proxies":[{}, {"name":"OpenClash","server":"127.0.0.1","type":"socks5","port":17891,"udp":true},{"name":"UDPViaAirport","server":"192.0.2.7","type":"socks5","port":8080,"dialer-proxy":"OpenClash","udp":true}]});
        let mut bad = cfg.clone();
        bad["proxies"][1]["port"] = json!(1080);
        assert!(configure(&mut bad, || Ok([3; 16])).is_err());
        let e = configure(&mut cfg, || Ok([2; 16])).unwrap().unwrap();
        assert_eq!(cfg["proxies"][2]["server"], "127.0.0.1");
        assert_eq!(
            cfg["proxies"][2]["port"],
            e.listen.local_addr().unwrap().port()
        );
        assert!(cfg["proxies"][2].get("dialer-proxy").is_none());
    }
}
