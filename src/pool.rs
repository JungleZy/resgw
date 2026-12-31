//! 每台设备只通过 OpenClash 专用首跳预先完成住宅 SOCKS5 认证。
//! 取得目标地址后才做 CONNECT。一次性取出，永不把用过的隧道放回队列。
#[cfg(target_os = "linux")]
use crate::Error;
use crate::text;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "udp-prewarm")]
mod udp;

const CONNECT: Duration = Duration::from_secs(12);
const LOCAL: Duration = Duration::from_secs(4);
const MAX_IDLE: Duration = Duration::from_secs(10);
const SETUP: Duration = Duration::from_secs(13);
// 每台设备独立进程的活动 TCP 流上限。握手由固定 setup worker 处理，
// 建立后的流进入该 lane 的 epoll 双向转发事件循环。
const MAX_STREAMS: usize = 64;
const RELAY_BUFFER: usize = 64 * 1024;
const WORKERS: usize = 3;
const SETUP_WORKERS: usize = 4;
const MIN_READY: usize = 3;
const BURST_READY: usize = 5;

// 这些是整个网关的预算，不是单个设备的预算。每个设备进程通过
// /var/run/resgw/budget 下的租约计数共享它们，进程异常退出后下次取得租约时
// 会清理已经不存在的进程目录。
const BUDGET_ROOT: &str = "/var/run/resgw/budget";
const BUDGET_LOCK: &str = "/var/run/resgw/budget.lock";
const GLOBAL_TCP: usize = 2048;
const GLOBAL_UDP: usize = 512;
const GLOBAL_PREPARE: usize = 256;
const GLOBAL_WORKERS: usize = 2048;
const DEVICE_TCP: usize = 64;
const DEVICE_UDP: usize = 32;
const DEVICE_PREPARE: usize = 5;
const DEVICE_WORKERS: usize = 128;

#[cfg(test)]
static TEST_BUDGET_ID: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug)]
enum BudgetKind {
    Tcp,
    Udp,
    Prepare,
    Worker,
}

impl BudgetKind {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Prepare => "prepare",
            Self::Worker => "worker",
        }
    }
    fn limit(self) -> usize {
        match self {
            Self::Tcp => GLOBAL_TCP,
            Self::Udp => GLOBAL_UDP,
            Self::Prepare => GLOBAL_PREPARE,
            Self::Worker => GLOBAL_WORKERS,
        }
    }
    fn device_limit(self) -> usize {
        match self {
            Self::Tcp => DEVICE_TCP,
            Self::Udp => DEVICE_UDP,
            Self::Prepare => DEVICE_PREPARE,
            Self::Worker => DEVICE_WORKERS,
        }
    }
}

#[derive(Debug)]
struct Budget {
    root: std::path::PathBuf,
    lock: std::path::PathBuf,
    owner: std::path::PathBuf,
    device: String,
}

#[derive(Debug)]
struct LeaseInner {
    budget: Arc<Budget>,
    kind: BudgetKind,
}

#[derive(Clone, Debug)]
struct Lease {
    _inner: Arc<LeaseInner>,
}

fn budget_lock(path: &std::path::Path) -> Option<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .ok()?;
    (unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0).then_some(file)
}

fn process_exists(pid: u32) -> bool {
    std::path::Path::new("/proc").join(pid.to_string()).is_dir()
}

impl Budget {
    fn new(device: &str) -> io::Result<Arc<Self>> {
        Self::at(BUDGET_ROOT, BUDGET_LOCK, device)
    }

    fn at(root: &str, lock: &str, device: &str) -> io::Result<Arc<Self>> {
        let device = device.to_ascii_lowercase();
        let owner = format!(
            "{}-{}",
            std::process::id(),
            device
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        Self::at_with_owner(root, lock, &device, &owner)
    }

    fn at_with_owner(
        root: &str,
        lock: &str,
        device: &str,
        owner_name: &str,
    ) -> io::Result<Arc<Self>> {
        fs::create_dir_all(root)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        let root = std::path::PathBuf::from(root);
        let owner = root.join(owner_name);
        // 删除同一个 owner 上次崩溃留下的目录，避免重新加载时继续占用预算。
        let _ = fs::remove_dir_all(&owner);
        // 兼容改名前遗留的纯 PID 目录。新目录包含设备键，避免同一进程内
        // 重建不同设备的预算时互相覆盖。
        let legacy = root.join(std::process::id().to_string());
        if legacy != owner {
            let _ = fs::remove_dir_all(legacy);
        }
        fs::create_dir(&owner)?;
        fs::write(owner.join("device"), device.to_ascii_lowercase())?;
        Ok(Arc::new(Self {
            root,
            lock: std::path::PathBuf::from(lock),
            owner,
            device: device.to_ascii_lowercase(),
        }))
    }

    #[cfg(test)]
    fn new_for_test() -> io::Result<Arc<Self>> {
        let id = TEST_BUDGET_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("resgw-budget-{}-{id}", std::process::id()));
        let lock = root.with_extension("lock");
        Self::at(
            root.to_str()
                .ok_or_else(|| io::Error::other("预算路径无效"))?,
            lock.to_str()
                .ok_or_else(|| io::Error::other("锁路径无效"))?,
            &format!("test-{id}"),
        )
    }

    #[cfg(test)]
    fn group_for_test(
        root: &std::path::Path,
        lock: &std::path::Path,
        device: &str,
        id: usize,
    ) -> io::Result<Arc<Self>> {
        Self::at_with_owner(
            root.to_str()
                .ok_or_else(|| io::Error::other("预算路径无效"))?,
            lock.to_str()
                .ok_or_else(|| io::Error::other("锁路径无效"))?,
            device,
            &format!("{}-{id}", std::process::id()),
        )
    }

    fn clean_dead(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|v| v.split('-').next())
                .and_then(|v| v.parse().ok())
            else {
                continue;
            };
            if !process_exists(pid) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    fn total(&self, kind: BudgetKind) -> usize {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return 0;
        };
        entries
            .flatten()
            .filter_map(|entry| fs::read_to_string(entry.path().join(kind.name())).ok())
            .filter_map(|value| value.trim().parse::<usize>().ok())
            .sum()
    }

    fn owners(&self) -> usize {
        fs::read_dir(&self.root)
            .ok()
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|entry| entry.path().join("device").is_file())
                    .count()
                    .max(1)
            })
            .unwrap_or(1)
    }

    fn count(&self, kind: BudgetKind) -> usize {
        fs::read_to_string(self.owner.join(kind.name()))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    }

    fn device_total(&self, kind: BudgetKind) -> usize {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return 0;
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let device = fs::read_to_string(entry.path().join("device")).ok()?;
                if device.trim() != self.device {
                    return None;
                }
                fs::read_to_string(entry.path().join(kind.name()))
                    .ok()?
                    .trim()
                    .parse::<usize>()
                    .ok()
            })
            .sum()
    }

    fn set_count(&self, kind: BudgetKind, count: usize) -> io::Result<()> {
        let path = self.owner.join(kind.name());
        if count == 0 {
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        } else {
            let temporary = path.with_extension("tmp");
            fs::write(&temporary, count.to_string())?;
            fs::rename(temporary, path)
        }
    }

    fn acquire(self: &Arc<Self>, kind: BudgetKind) -> Option<Lease> {
        let _lock = budget_lock(&self.lock)?;
        self.clean_dead();
        let fair = kind.limit().div_ceil(self.owners());
        let limit = fair.min(kind.device_limit());
        if self.total(kind) >= kind.limit() || self.device_total(kind) >= limit {
            return None;
        }
        if self.set_count(kind, self.count(kind) + 1).is_err() {
            return None;
        }
        Some(Lease {
            _inner: Arc::new(LeaseInner {
                budget: self.clone(),
                kind,
            }),
        })
    }

    fn release(&self, kind: BudgetKind) {
        let Some(_lock) = budget_lock(&self.lock) else {
            return;
        };
        let count = self.count(kind);
        let _ = self.set_count(kind, count.saturating_sub(1));
    }
}

impl Drop for LeaseInner {
    fn drop(&mut self) {
        self.budget.release(self.kind);
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 代理响应无效")
}

fn remaining(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

fn read<const N: usize>(s: &mut TcpStream, until: Instant) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    let mut part = &mut buf[..];
    while !part.is_empty() {
        s.set_read_timeout(Some(remaining(until)?))?;
        let n = s.read(part)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        part = &mut part[n..];
    }
    Ok(buf)
}

fn send(s: &mut TcpStream, data: &[u8], until: Instant) -> io::Result<()> {
    s.set_write_timeout(Some(remaining(until)?))?;
    s.write_all(data)
}

fn bytes(s: &mut TcpStream, n: usize, until: Instant) -> io::Result<Vec<u8>> {
    let mut data = Vec::with_capacity(n);
    for _ in 0..n {
        data.push(read::<1>(s, until)?[0]);
    }
    Ok(data)
}

#[derive(Clone)]
struct Endpoint {
    addr: SocketAddr,
    user: Vec<u8>,
    password: Vec<u8>,
}

impl Endpoint {
    fn parse(cfg: &Value) -> Option<Self> {
        let ip = text(cfg, "server").parse::<Ipv4Addr>().ok()?;
        let port = u16::try_from(cfg["port"].as_u64()?).ok()?;
        let user = text(cfg, "username").as_bytes().to_vec();
        let password = text(cfg, "password").as_bytes().to_vec();
        if cfg["type"] != "socks5"
            || port == 0
            || user.len() > 255
            || password.len() > 255
            || user.is_empty() != password.is_empty()
        {
            return None;
        }
        Some(Self {
            addr: (ip, port).into(),
            user,
            password,
        })
    }
    fn login(&self, s: &mut TcpStream, until: Instant) -> io::Result<()> {
        let method = if self.user.is_empty() { 0 } else { 2 };
        send(s, &[5, 1, method], until)?;
        if read::<2>(s, until)? != [5, method] {
            return Err(invalid());
        }
        if method == 2 {
            let mut login = vec![1, self.user.len() as u8];
            login.extend(&self.user);
            login.push(self.password.len() as u8);
            login.extend(&self.password);
            send(s, &login, until)?;
            if read::<2>(s, until)? != [1, 0] {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

struct Upstream {
    home: Endpoint,
    first: Endpoint,
}

impl Upstream {
    fn prepare(&self) -> io::Result<TcpStream> {
        let until = Instant::now() + CONNECT;
        let first = &self.first;
        let mut s = TcpStream::connect_timeout(&first.addr, remaining(until)?)?;
        s.set_nodelay(true)?;
        first.login(&mut s, until)?;
        {
            let std::net::IpAddr::V4(ip) = self.home.addr.ip() else {
                return Err(invalid());
            };
            let mut req = vec![5, 1, 0, 1];
            req.extend(ip.octets());
            req.extend(self.home.addr.port().to_be_bytes());
            request(&mut s, &req, until)?;
            self.home.login(&mut s, until)?;
        }
        Ok(s)
    }
}

// 透传域名原文。只读取 SOCKS5 地址，不在路由器上解析网站域名。
fn host_bytes(s: &mut TcpStream, kind: u8, until: Instant) -> io::Result<Vec<u8>> {
    let mut dst = vec![kind];
    match kind {
        1 => dst.extend(read::<4>(s, until)?),
        4 => dst.extend(read::<16>(s, until)?),
        3 => {
            let n = read::<1>(s, until)?[0];
            if n == 0 {
                return Err(invalid());
            }
            dst.push(n);
            dst.extend(bytes(s, n as usize, until)?);
        }
        _ => return Err(invalid()),
    }
    Ok(dst)
}

fn request(s: &mut TcpStream, req: &[u8], until: Instant) -> io::Result<()> {
    send(s, req, until)?;
    let [5, 0, 0, kind] = read::<4>(s, until)? else {
        return Err(invalid());
    };
    host_bytes(s, kind, until)?;
    read::<2>(s, until)?;
    Ok(())
}

// 仅限进程内生成的回环入口。Mihomo 使用 VLESS 基本 TCP 帧提交目标，
// 上游仍使用 SOCKS5。域名不会交给本地解析。拒绝扩展、UDP 和多路复用。
// 在返回响应帧前必须由住宅端确认 CONNECT 成功，避免把空队列误报为可用。
fn receive(s: &mut TcpStream, token: &[u8; 16], until: Instant) -> io::Result<Vec<u8>> {
    let header = read::<22>(s, until)?;
    if header[0] != 0
        || header[1..17] != token[..]
        || header[17..19] != [0, 1]
        || header[19..21] == [0, 0]
    {
        return Err(invalid());
    }
    let kind = match header[21] {
        1 => 1,
        2 => 3,
        3 => 4,
        _ => return Err(invalid()),
    };
    let mut req = vec![5, 1, 0];
    req.extend(host_bytes(s, kind, until)?);
    req.extend(&header[19..21]);
    Ok(req)
}

fn viable(s: &TcpStream) -> bool {
    if s.set_nonblocking(true).is_err() {
        return false;
    }
    let result = s
        .peek(&mut [0; 1])
        .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock);
    s.set_nonblocking(false).is_ok() && result
}

struct Idle {
    socket: TcpStream,
    since: Instant,
    lease: Lease,
}

#[cfg(test)]
impl Idle {
    fn for_test(socket: TcpStream, since: Instant, budget: &Arc<Budget>) -> Self {
        Self {
            socket,
            since,
            lease: budget.acquire(BudgetKind::Tcp).expect("测试预算不足"),
        }
    }
}

#[derive(Default)]
struct State {
    idle: VecDeque<Idle>,
    pending: usize,
    active: Option<Instant>,
    failed: u64,
    served: u64,
    missed: u64,
    discarded: u64,
    recovered: u64,
    #[cfg(feature = "udp-prewarm")]
    udp: udp::Stats,
}
impl State {
    fn prune(&mut self) {
        self.idle
            .retain(|item| item.since.elapsed() < MAX_IDLE && viable(&item.socket));
    }
    fn target(&self) -> usize {
        if self
            .active
            .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
        {
            BURST_READY
        } else {
            MIN_READY
        }
    }
}

struct Queue {
    state: Mutex<State>,
    wake: Condvar,
    budget: Arc<Budget>,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            budget: {
                #[cfg(test)]
                {
                    Budget::new_for_test().expect("无法创建测试连接预算")
                }
                #[cfg(not(test))]
                {
                    Budget::new("queue").expect("无法创建全局连接预算")
                }
            },
        }
    }
}

impl Queue {
    fn refill(&self, upstream: &Upstream) {
        let mut backoff = 1u64;
        loop {
            let mut state = self.state.lock().unwrap();
            state.prune();
            if state.idle.len() + state.pending >= state.target() {
                drop(self.wake.wait_timeout(state, Duration::from_millis(700)));
                continue;
            }
            state.pending += 1;
            drop(state);
            let result = match (
                self.budget.acquire(BudgetKind::Tcp),
                self.budget.acquire(BudgetKind::Prepare),
            ) {
                (Some(lease), Some(_prepare)) => upstream.prepare().map(|socket| Idle {
                    socket,
                    since: Instant::now(),
                    lease,
                }),
                _ => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "全局连接预算已满",
                )),
            };
            let mut state = self.state.lock().unwrap();
            state.pending -= 1;
            if let Ok(s) = result {
                state.idle.push_back(s);
                backoff = 1;
                self.wake.notify_all();
            } else {
                state.failed += 1;
                drop(state);
                thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(8);
            }
        }
    }

    fn take(&self, until: Instant) -> io::Result<(TcpStream, Lease)> {
        self.take_since(until, None)
    }

    // UDP 握手失败后只取新认证的连接，旧连接仍由 TCP 自己检查。
    fn take_since(&self, until: Instant, after: Option<Instant>) -> io::Result<(TcpStream, Lease)> {
        let mut state = self.state.lock().unwrap();
        state.active = Some(Instant::now());
        loop {
            self.wake.notify_all();
            let left = remaining(until)?;
            state.prune();
            // 上游回收空闲会话的时间不一定相同，先用最近确认认证成功的连接。
            if let Some(t) = after
                && state.idle.back().is_some_and(|item| item.since <= t)
            {
                // 空出一个槽才能触发补充。其他设备的池不受影响。
                if state.idle.len() >= state.target() {
                    state.idle.pop_front();
                    state.discarded += 1;
                    self.wake.notify_all();
                }
            } else if let Some(item) = state.idle.pop_back() {
                return Ok((item.socket, item.lease));
            }
            state = self.wake.wait_timeout(state, left).unwrap().0;
        }
    }

    fn connect(&self, req: &[u8], until: Instant) -> io::Result<(TcpStream, Lease)> {
        // 只在传送应用数据前重试。首次请求失败后不再取同一批甚至更旧的待用连接。
        // 保留其他线程在本次 CONNECT 期间新认证的连接。所有尝试共用同一截止时间。
        for attempt in 0..3 {
            let (mut remote, lease) = self.take(until)?;
            let begin = Instant::now();
            let result = request(&mut remote, req, until.min(begin + Duration::from_secs(6)));
            if result.is_ok() {
                if attempt > 0 {
                    self.state.lock().unwrap().recovered += 1;
                }
                return Ok((remote, lease));
            }
            let mut state = self.state.lock().unwrap();
            let previous = state.idle.len();
            state.idle.retain(|item| item.since > begin);
            state.discarded += (previous - state.idle.len() + 1) as u64;
            self.wake.notify_all();
        }
        Err(invalid())
    }
    fn snapshot(&self) -> Value {
        let st = self.state.lock().unwrap();
        let result = json!({"ready":st.idle.len(),"pending":st.pending,"served":st.served,"failed":st.failed,"missed":st.missed,"discarded":st.discarded,"recovered":st.recovered});
        #[cfg(feature = "udp-prewarm")]
        let result = st.udp.attach(result);
        result
    }
}

struct Relay {
    local: TcpStream,
    remote: TcpStream,
    lease: Lease,
    active: Arc<AtomicUsize>,
}

struct RelayState {
    local: TcpStream,
    remote: TcpStream,
    _lease: Lease,
    active: Arc<AtomicUsize>,
    to_remote: VecDeque<u8>,
    to_local: VecDeque<u8>,
    local_eof: bool,
    remote_eof: bool,
    remote_write_closed: bool,
    local_write_closed: bool,
}

impl RelayState {
    fn new(relay: Relay) -> io::Result<Self> {
        let Relay {
            local,
            remote,
            lease,
            active,
        } = relay;
        local.set_nonblocking(true)?;
        remote.set_nonblocking(true)?;
        Ok(Self {
            local,
            remote,
            _lease: lease,
            active,
            to_remote: VecDeque::with_capacity(RELAY_BUFFER),
            to_local: VecDeque::with_capacity(RELAY_BUFFER),
            local_eof: false,
            remote_eof: false,
            remote_write_closed: false,
            local_write_closed: false,
        })
    }

    fn read_local(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 16 * 1024];
        while !self.local_eof && self.to_remote.len() < RELAY_BUFFER {
            let size = (RELAY_BUFFER - self.to_remote.len()).min(chunk.len());
            match self.local.read(&mut chunk[..size]) {
                Ok(0) => self.local_eof = true,
                Ok(n) => self.to_remote.extend(&chunk[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
                    ) =>
                {
                    self.local_eof = true
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn read_remote(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 16 * 1024];
        while !self.remote_eof && self.to_local.len() < RELAY_BUFFER {
            let size = (RELAY_BUFFER - self.to_local.len()).min(chunk.len());
            match self.remote.read(&mut chunk[..size]) {
                Ok(0) => self.remote_eof = true,
                Ok(n) => self.to_local.extend(&chunk[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
                    ) =>
                {
                    self.remote_eof = true
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn write_local(&mut self) -> io::Result<()> {
        while !self.to_local.is_empty() && !self.local_write_closed {
            let (part, _) = self.to_local.as_slices();
            match self.local.write(part) {
                Ok(0) => self.local_write_closed = true,
                Ok(n) => {
                    self.to_local.drain(..n);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    self.local_write_closed = true;
                    self.to_local.clear();
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn write_remote(&mut self) -> io::Result<()> {
        while !self.to_remote.is_empty() && !self.remote_write_closed {
            let (part, _) = self.to_remote.as_slices();
            match self.remote.write(part) {
                Ok(0) => self.remote_write_closed = true,
                Ok(n) => {
                    self.to_remote.drain(..n);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    self.remote_write_closed = true;
                    self.to_remote.clear();
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn process(&mut self, side: bool, events: u32) -> io::Result<()> {
        if side {
            if events & (libc::EPOLLIN as u32 | libc::EPOLLHUP as u32 | libc::EPOLLERR as u32) != 0
            {
                self.read_remote()?;
            }
            if events & libc::EPOLLOUT as u32 != 0 {
                self.write_remote()?;
            }
        } else {
            if events & (libc::EPOLLIN as u32 | libc::EPOLLHUP as u32 | libc::EPOLLERR as u32) != 0
            {
                self.read_local()?;
            }
            if events & libc::EPOLLOUT as u32 != 0 {
                self.write_local()?;
            }
        }
        if self.local_eof && self.to_remote.is_empty() && !self.remote_write_closed {
            let _ = self.remote.shutdown(Shutdown::Write);
            self.remote_write_closed = true;
        }
        if self.remote_eof && self.to_local.is_empty() && !self.local_write_closed {
            let _ = self.local.shutdown(Shutdown::Write);
            self.local_write_closed = true;
        }
        Ok(())
    }

    fn events(&self, side: bool) -> u32 {
        let mut events = libc::EPOLLRDHUP as u32 | libc::EPOLLERR as u32;
        if side {
            if !self.remote_eof && self.to_local.len() < RELAY_BUFFER {
                events |= libc::EPOLLIN as u32;
            }
            if !self.remote_write_closed && !self.to_remote.is_empty() {
                events |= libc::EPOLLOUT as u32;
            }
        } else {
            if !self.local_eof && self.to_remote.len() < RELAY_BUFFER {
                events |= libc::EPOLLIN as u32;
            }
            if !self.local_write_closed && !self.to_local.is_empty() {
                events |= libc::EPOLLOUT as u32;
            }
        }
        events
    }

    fn done(&self) -> bool {
        self.local_eof && self.remote_eof && self.to_remote.is_empty() && self.to_local.is_empty()
    }
}

impl Drop for RelayState {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Reactor {
    tx: SyncSender<Relay>,
    stop: Arc<AtomicBool>,
}

impl Reactor {
    fn start(budget: Arc<Budget>) -> io::Result<Arc<Self>> {
        let epoll = unsafe { libc::epoll_create1(0) };
        if epoll < 0 {
            return Err(io::Error::last_os_error());
        }
        let (tx, rx) = sync_channel(MAX_STREAMS);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let lease = budget
            .acquire(BudgetKind::Worker)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局工作线程预算已满"))?;
        if worker(move || {
            let _lease = lease;
            reactor_loop(epoll, rx, thread_stop);
        })
        .is_err()
        {
            unsafe {
                libc::close(epoll);
            }
            return Err(io::Error::other("无法启动 TCP epoll 事件循环"));
        }
        Ok(Arc::new(Self { tx, stop }))
    }

    fn submit(&self, relay: Relay) -> io::Result<()> {
        self.tx
            .send(relay)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP epoll 事件循环已停止"))
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn epoll_ctl_add(epoll: libc::c_int, fd: libc::c_int, token: u64, events: u32) -> io::Result<()> {
    let mut event = libc::epoll_event { events, u64: token };
    if unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, fd, &mut event) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn epoll_ctl_mod(epoll: libc::c_int, fd: libc::c_int, token: u64, events: u32) -> io::Result<()> {
    let mut event = libc::epoll_event { events, u64: token };
    if unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_MOD, fd, &mut event) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn epoll_ctl_del(epoll: libc::c_int, fd: libc::c_int) {
    unsafe {
        libc::epoll_ctl(epoll, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut());
    }
}

fn reactor_loop(epoll: libc::c_int, rx: Receiver<Relay>, stop: Arc<AtomicBool>) {
    let mut connections = HashMap::<u64, RelayState>::new();
    let mut next = 1u64;
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; 128];
    loop {
        if stop.load(Ordering::Acquire) {
            connections.clear();
            break;
        }
        while let Ok(relay) = rx.try_recv() {
            let active = relay.active.clone();
            let Ok(state) = RelayState::new(relay) else {
                active.fetch_sub(1, Ordering::Relaxed);
                continue;
            };
            let id = next;
            next = next.wrapping_add(1).max(1);
            let local = state.local.as_raw_fd();
            let remote = state.remote.as_raw_fd();
            if epoll_ctl_add(epoll, local, id << 1, state.events(false)).is_err()
                || epoll_ctl_add(epoll, remote, id << 1 | 1, state.events(true)).is_err()
            {
                epoll_ctl_del(epoll, local);
                epoll_ctl_del(epoll, remote);
                continue;
            }
            connections.insert(id, state);
        }
        let count = unsafe { libc::epoll_wait(epoll, events.as_mut_ptr(), events.len() as _, 100) };
        if count < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        let mut remove = Vec::new();
        for event in events.iter().take(count as usize) {
            let id = event.u64 >> 1;
            let side = event.u64 & 1 != 0;
            let Some(state) = connections.get_mut(&id) else {
                continue;
            };
            if state.process(side, event.events).is_err() || state.done() {
                remove.push(id);
                continue;
            }
            let _ = epoll_ctl_mod(epoll, state.local.as_raw_fd(), id << 1, state.events(false));
            let _ = epoll_ctl_mod(
                epoll,
                state.remote.as_raw_fd(),
                id << 1 | 1,
                state.events(true),
            );
        }
        remove.sort_unstable();
        remove.dedup();
        for id in remove {
            if let Some(state) = connections.remove(&id) {
                epoll_ctl_del(epoll, state.local.as_raw_fd());
                epoll_ctl_del(epoll, state.remote.as_raw_fd());
            }
        }
    }
    unsafe {
        libc::close(epoll);
    }
}

#[cfg(test)]
fn relay_bidirectional(mut local: TcpStream, mut remote: TcpStream) -> io::Result<()> {
    local.set_nonblocking(true)?;
    remote.set_nonblocking(true)?;
    let mut to_remote = VecDeque::with_capacity(RELAY_BUFFER);
    let mut to_local = VecDeque::with_capacity(RELAY_BUFFER);
    let mut local_eof = false;
    let mut remote_eof = false;
    let mut remote_write_closed = false;
    let mut local_write_closed = false;
    let mut chunk = [0u8; 16 * 1024];

    while !(local_eof && remote_eof && to_remote.is_empty() && to_local.is_empty()) {
        if local_eof && to_remote.is_empty() && !remote_write_closed {
            let _ = remote.shutdown(Shutdown::Write);
            remote_write_closed = true;
        }
        if remote_eof && to_local.is_empty() && !local_write_closed {
            let _ = local.shutdown(Shutdown::Write);
            local_write_closed = true;
        }
        let mut fds = [
            libc::pollfd {
                fd: local.as_raw_fd(),
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: remote.as_raw_fd(),
                events: 0,
                revents: 0,
            },
        ];
        if !local_eof && to_remote.len() < RELAY_BUFFER {
            fds[0].events |= libc::POLLIN;
        }
        if !to_local.is_empty() && !local_write_closed {
            fds[0].events |= libc::POLLOUT;
        }
        if !remote_eof && to_local.len() < RELAY_BUFFER {
            fds[1].events |= libc::POLLIN;
        }
        if !to_remote.is_empty() && !remote_write_closed {
            fds[1].events |= libc::POLLOUT;
        }
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 1000) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !local_eof {
            let size = (RELAY_BUFFER - to_remote.len()).min(chunk.len());
            match local.read(&mut chunk[..size]) {
                Ok(0) => local_eof = true,
                Ok(n) => to_remote.extend(&chunk[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
                    ) =>
                {
                    local_eof = true
                }
                Err(error) => return Err(error),
            }
        }
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !remote_eof {
            let size = (RELAY_BUFFER - to_local.len()).min(chunk.len());
            match remote.read(&mut chunk[..size]) {
                Ok(0) => remote_eof = true,
                Ok(n) => to_local.extend(&chunk[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::NotConnected
                    ) =>
                {
                    remote_eof = true
                }
                Err(error) => return Err(error),
            }
        }
        if fds[0].revents & libc::POLLOUT != 0 && !to_local.is_empty() && !local_write_closed {
            let (part, _) = to_local.as_slices();
            match local.write(part) {
                Ok(0) => local_write_closed = true,
                Ok(n) => {
                    to_local.drain(..n);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    local_write_closed = true;
                    to_local.clear();
                }
                Err(error) => return Err(error),
            }
        }
        if fds[1].revents & libc::POLLOUT != 0 && !to_remote.is_empty() && !remote_write_closed {
            let (part, _) = to_remote.as_slices();
            match remote.write(part) {
                Ok(0) => remote_write_closed = true,
                Ok(n) => {
                    to_remote.drain(..n);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    remote_write_closed = true;
                    to_remote.clear();
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn serve(
    mut local: TcpStream,
    queue: &Queue,
    token: &[u8; 16],
    reactor: &Reactor,
    active: &Arc<AtomicUsize>,
) -> io::Result<()> {
    local.set_nodelay(true)?;
    let until = Instant::now() + LOCAL;
    let req = receive(&mut local, token, until)?;
    let until = Instant::now() + SETUP;
    let (remote, lease) = match queue.connect(&req, until) {
        Ok(sock) => sock,
        Err(e) => {
            queue.state.lock().unwrap().missed += 1;
            return Err(e);
        }
    };
    send(&mut local, &[0, 0], until)?;
    queue.state.lock().unwrap().served += 1;
    reactor.submit(Relay {
        local,
        remote,
        lease,
        active: active.clone(),
    })
}

fn worker(job: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(job)
        .map(drop)
}

struct SetupJob {
    socket: TcpStream,
    queue: Arc<Queue>,
    token: [u8; 16],
    reactor: Arc<Reactor>,
    active: Arc<AtomicUsize>,
}

fn setup_workers(queue: &Arc<Queue>) -> io::Result<SyncSender<SetupJob>> {
    let (tx, rx) = sync_channel::<SetupJob>(MAX_STREAMS);
    let shared = Arc::new(Mutex::new(rx));
    for _ in 0..SETUP_WORKERS {
        let worker_rx = shared.clone();
        let thread_lease = queue
            .budget
            .acquire(BudgetKind::Worker)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局工作线程预算已满"))?;
        worker(move || {
            let _thread_lease = thread_lease;
            loop {
                let job = match worker_rx.lock().unwrap().recv() {
                    Ok(job) => job,
                    Err(_) => break,
                };
                let active = job.active.clone();
                if serve(
                    job.socket,
                    &job.queue,
                    &job.token,
                    &job.reactor,
                    &job.active,
                )
                .is_err()
                {
                    active.fetch_sub(1, Ordering::Relaxed);
                }
            }
        })?;
    }
    Ok(tx)
}

struct Lane {
    name: String,
    listener: TcpListener,
    token: [u8; 16],
    upstream: Upstream,
    #[cfg(feature = "udp-prewarm")]
    udp: Option<udp::Entry>,
}
impl Lane {
    fn start(self, budget: Arc<Budget>) -> io::Result<Arc<Queue>> {
        let queue = Arc::new(Queue {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            budget,
        });
        let upstream = Arc::new(self.upstream);
        let reactor = Reactor::start(queue.budget.clone())?;
        let setup_tx = setup_workers(&queue)?;
        for _ in 0..WORKERS {
            let (q, u) = (queue.clone(), upstream.clone());
            let thread_lease = queue
                .budget
                .acquire(BudgetKind::Worker)
                .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局工作线程预算已满"))?;
            worker(move || {
                let _thread_lease = thread_lease;
                q.refill(&u);
            })?;
        }
        let q = queue.clone();
        let reactor_for_listener = reactor.clone();
        let listener_lease = queue
            .budget
            .acquire(BudgetKind::Worker)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "全局工作线程预算已满"))?;
        worker(move || {
            let _listener_lease = listener_lease;
            let count = Arc::new(AtomicUsize::new(0));
            for incoming in self.listener.incoming() {
                let Ok(sock) = incoming else {
                    thread::sleep(Duration::from_millis(100));
                    continue;
                };
                if count.load(Ordering::Relaxed) >= MAX_STREAMS {
                    continue;
                }
                count.fetch_add(1, Ordering::Relaxed);
                let job = SetupJob {
                    socket: sock,
                    queue: q.clone(),
                    token: self.token,
                    reactor: reactor_for_listener.clone(),
                    active: count.clone(),
                };
                if setup_tx.try_send(job).is_err() {
                    count.fetch_sub(1, Ordering::Relaxed);
                }
            }
        })?;
        #[cfg(feature = "udp-prewarm")]
        if let Some(entry) = self.udp {
            entry.start(queue.clone())?;
        }
        Ok(queue)
    }
}

// TCP 和 UDP 共用专用本机首跳。预热模式复用同一设备的认证池，不另建节点测速组。
fn configure(
    cfg: &mut Value,
    mut secret: impl FnMut() -> io::Result<[u8; 16]>,
) -> io::Result<Vec<Lane>> {
    let proxies = cfg["proxies"].as_array().ok_or_else(invalid)?;
    if proxies.len() != 2
        || proxies[0]["name"] != "ViaAirport"
        || proxies[0]["dialer-proxy"] != "OpenClash"
        || proxies[1]["name"] != "OpenClash"
        || proxies[1].get("dialer-proxy").is_some()
        || cfg["proxy-groups"][0]["proxies"] != json!(["ViaAirport"])
    {
        return Err(invalid());
    }
    let first = Endpoint::parse(&proxies[1])
        .filter(|p| p.addr.ip() == Ipv4Addr::LOCALHOST)
        .ok_or_else(invalid)?;
    let Some(home) = Endpoint::parse(&proxies[0]) else {
        return Ok(Vec::new());
    };
    if proxies[0]["udp"] == true {
        if proxies[1]["udp"] != true {
            return Err(invalid());
        }
        let mut udp = proxies[0].clone();
        udp["name"] = json!("UDPViaAirport");
        let rules = cfg["rules"].as_array_mut().ok_or_else(invalid)?;
        let index = rules
            .iter()
            .position(|r| r == "NETWORK,UDP,Residential")
            .ok_or_else(invalid)?;
        if rules.get(index + 1).and_then(Value::as_str) != Some("NETWORK,UDP,REJECT") {
            return Err(invalid());
        }
        rules[index] = json!("NETWORK,UDP,UDPViaAirport");
        cfg["proxies"].as_array_mut().ok_or_else(invalid)?.push(udp);
    }
    let proxy = &mut cfg["proxies"][0];
    let name = "ViaAirport".to_string();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let token = secret()?;
    let id = u128::from_be_bytes(token);
    let uuid = format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        id >> 96,
        (id >> 80) as u16,
        (id >> 64) as u16,
        (id >> 48) as u16,
        id & 0xffff_ffff_ffff
    );
    *proxy = json!({"name":name,"type":"vless","server":"127.0.0.1","port":listener.local_addr()?.port(),
            "uuid":uuid,"tls":false,"network":"tcp","udp":false});
    Ok(vec![Lane {
        name,
        listener,
        token,
        upstream: Upstream { home, first },
        #[cfg(feature = "udp-prewarm")]
        udp: udp::configure(cfg, secret)?,
    }])
}

#[cfg(target_os = "linux")]
fn secret() -> io::Result<[u8; 16]> {
    let mut result = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut result)?;
    result[6] = result[6] & 15 | 0x40;
    result[8] = result[8] & 63 | 0x80;
    Ok(result)
}

#[cfg(target_os = "linux")]
pub fn launch(dir: &str, mac: &str, mut cfg: Value) -> Result<(), Error> {
    use crate::profiles::write_private;
    use std::{
        fs,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };
    let home = &cfg["proxies"][0];
    let endpoint = format!(
        "{}:{}",
        text(home, "server"),
        home["port"].as_u64().unwrap_or(0)
    );
    let budget = Budget::new(mac).map_err(|_| "无法创建全局连接预算")?;
    let _ = fs::remove_file(format!("{dir}/pool.json"));
    let local = crate::hops::attach_vps(&mut cfg, secret)?;
    let lanes = configure(&mut cfg, secret).map_err(|_| "无法建立本机住宅连接池")?;
    cfg["log-level"] = json!("info");
    let sampler = crate::history::listener(&mut cfg, secret().ok());
    let mut managed_label = None;
    if let Some(local) = local {
        managed_label = Some(local.label);
        cfg["proxies"]
            .as_array_mut()
            .ok_or("缺少出站配置")?
            .push(local.outbound);
        if !cfg["listeners"].is_array() {
            cfg["listeners"] = json!([]);
        }
        cfg["listeners"]
            .as_array_mut()
            .ok_or("缺少入口配置")?
            .push(local.listener);
    }
    let live = format!("{dir}/live.json");
    write_private(&live, &cfg.to_string())?;
    let mut core = Command::new("/usr/lib/resgw/mihomo");
    core.args(["-d", dir, "-f", &live]);
    core.stdout(Stdio::piped()).stderr(Stdio::null());
    // procd 管理当前进程。父进程终止时由内核同步收回核心，禁止旧实例继续使用过期入口。
    let pid = std::process::id() as libc::pid_t;
    // SAFETY: fork 后仅调用不分配内存的系统调用。检查父 PID 以覆盖设置 PDEATHSIG 前的退出窗口。
    unsafe {
        core.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    let mut pools = Vec::new();
    for lane in lanes {
        let name = lane.name.clone();
        pools.push((
            name,
            lane.start(budget.clone())
                .map_err(|_| "无法启动住宅连接池")?,
        ));
    }
    let mut child = core.spawn().map_err(|_| "无法启动设备核心")?;
    crate::history::attach(
        child.stdout.take().ok_or("无法读取设备事件")?,
        mac,
        endpoint,
        sampler,
        managed_label,
    );
    let mut last = String::new();
    loop {
        if child
            .try_wait()
            .map_err(|_| "无法读取设备核心状态")?
            .is_some()
        {
            return Err("设备核心已退出");
        }
        let data = Value::Object(
            pools
                .iter()
                .map(|(name, p)| (name.clone(), p.snapshot()))
                .collect(),
        )
        .to_string();
        if last != data
            && write_private(&format!("{dir}/pool.new"), &data).is_ok()
            && fs::rename(format!("{dir}/pool.new"), format!("{dir}/pool.json")).is_ok()
        {
            last = data;
        }
        thread::sleep(Duration::from_millis(700));
    }
}

#[cfg(test)]
mod tests;
