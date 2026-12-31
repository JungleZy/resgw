use crate::devices::discovery;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::PermissionsExt,
    os::unix::net::UnixStream,
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

const SNAPSHOT: &str = "/var/run/resgw/status.json";
// 采集器通常每 5 秒完成一轮。保留较长的最后有效快照，避免高负载时
// 采集周期偶尔超过短 TTL 导致 LuCI 空白，同时在结果中标注延迟状态。
const SNAPSHOT_WARN_AGE: Duration = Duration::from_secs(15);
const SNAPSHOT_MAX_AGE: Duration = Duration::from_secs(120);
const COLLECT_INTERVAL: Duration = Duration::from_secs(5);
const DEVICE_STATUS_WORKERS: usize = 8;
const FIRST_HOP_CACHE_TTL: Duration = Duration::from_secs(5);
type FirstHopResult = Result<crate::first_hop::Entry, crate::Error>;
type FirstHopCache = Option<(Instant, FirstHopResult)>;
static FIRST_HOP_CACHE: OnceLock<Mutex<FirstHopCache>> = OnceLock::new();

fn load_snapshot() -> Option<(Value, Duration)> {
    let age = fs::metadata(SNAPSHOT)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()?;
    Some((serde_json::from_slice(&fs::read(SNAPSHOT).ok()?).ok()?, age))
}

fn save_snapshot(value: &Value) {
    let Ok(data) = serde_json::to_vec(value) else {
        return;
    };
    let temporary = format!("{SNAPSHOT}.tmp-{}", std::process::id());
    if fs::write(&temporary, data).is_err() {
        let _ = fs::remove_file(&temporary);
        return;
    }
    let _ = fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600));
    if fs::rename(&temporary, SNAPSHOT).is_err() {
        let _ = fs::remove_file(&temporary);
    }
}

fn lock_snapshot() -> Option<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open("/var/run/resgw/status.lock")
        .ok()?;
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0;
    locked.then_some(file)
}

pub fn invalidate() {
    let _ = fs::remove_file(SNAPSHOT);
    if let Some(cache) = FIRST_HOP_CACHE.get() {
        *cache.lock().unwrap() = None;
    }
}

// 只返回路径、节点名和探测结果，代理核心的控制接口不暴露给 LAN。
pub(crate) fn fetch(dir: &str, endpoint: &str) -> Option<Value> {
    let mut socket = UnixStream::connect(format!("{dir}/control.sock")).ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(350)))
        .ok()?;
    socket
        .set_write_timeout(Some(Duration::from_millis(350)))
        .ok()?;
    write!(
        socket,
        "GET /{endpoint} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut data = String::new();
    let limit = if endpoint == "connections" { 8 } else { 1 };
    socket
        .take(limit * 1024 * 1024)
        .read_to_string(&mut data)
        .ok()?;
    let (headers, body) = data.split_once("\r\n\r\n")?;
    if !headers.starts_with("HTTP/1.0 200") && !headers.starts_with("HTTP/1.1 200") {
        return None;
    }
    serde_json::from_str(body).ok()
}

fn healthy(node: &Value) -> Option<bool> {
    let last = node["history"].as_array()?.last()?;
    Some(last["delay"].as_u64()? > 0 && node["alive"] == true)
}

fn first_hop() -> Result<crate::first_hop::Entry, crate::Error> {
    let cache = FIRST_HOP_CACHE.get_or_init(|| Mutex::new(None));
    let mut value = cache.lock().unwrap();
    if let Some((at, result)) = *value
        && at.elapsed() < FIRST_HOP_CACHE_TTL
    {
        return result;
    }
    let result = crate::first_hop::probe();
    *value = Some((Instant::now(), result));
    result
}

pub fn output(command: &str, args: &[&str]) -> String {
    std::process::Command::new(command)
        .args(args)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_default()
}

pub fn setting(key: &str) -> String {
    output("/sbin/uci", &["-q", "get", key])
}

pub fn addresses(lan: &str) -> String {
    output("ip", &["-o", "-4", "addr", "show", "dev", lan])
}

fn flag(key: &str) -> bool {
    matches!(
        setting(key).to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on"
    )
}

fn has_udp_route() -> bool {
    fs::metadata("/var/run/resgw/route").is_ok()
        && std::process::Command::new("ip")
            .args(["-4", "rule", "show"])
            .output()
            .is_ok_and(|out| {
                String::from_utf8_lossy(&out.stdout).lines().any(|line| {
                    line.starts_with("16472:")
                        && line.trim_end().ends_with("fwmark 0x4058 lookup 172")
                })
            })
}

pub fn clients(lan: &str, addrs: &str) -> Vec<Value> {
    if lan.is_empty()
        || !lan
            .bytes()
            .all(|n| n.is_ascii_alphanumeric() || b"._-".contains(&n))
        || matches!(lan, "." | "..")
    {
        return vec![];
    }
    let fdb = fs::read(format!("/sys/class/net/{lan}/brforward")).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    discovery::clients(
        &output("ip", &["neigh", "show", "dev", lan]),
        addrs,
        &fs::read_to_string("/tmp/dhcp.leases").unwrap_or_default(),
        &fdb,
        now,
    )
}

pub fn active_devices() -> std::collections::BTreeSet<String> {
    discovery::active(&output(
        "/usr/sbin/nft",
        &["list", "set", "inet", "resgw", "approved"],
    ))
}

pub fn offload() -> bool {
    flag("firewall.@defaults[0].flow_offloading")
        || flag("firewall.@defaults[0].flow_offloading_hw")
}

pub fn intact() -> bool {
    std::process::Command::new("/usr/lib/resgw/firewall")
        .arg("check")
        .status()
        .is_ok_and(|s| s.success())
}

pub fn guarded_devices() -> std::collections::BTreeSet<String> {
    discovery::active(&output(
        "/usr/sbin/nft",
        &["list", "set", "inet", "resgw_guard", "approved"],
    ))
}

// 端口 0 为主动阻断。只在两张表、规则签名和已应用计划一致时对外确认。
pub fn blocked() -> std::collections::BTreeSet<String> {
    fs::read_to_string("/var/run/resgw/plan")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let parts: Vec<_> = line.split_whitespace().collect();
            if parts.len() != 4 || parts[2] != "0" {
                return None;
            }
            let id = crate::devices::mac(parts[1])?;
            (parts[0] == crate::profiles::key(&id)).then_some(id)
        })
        .collect()
}

pub fn capturing() -> bool {
    output(
        "/usr/sbin/nft",
        &["list", "chain", "inet", "resgw", "capture"],
    )
    .contains("redirect to")
        && output(
            "/usr/sbin/nft",
            &["list", "chain", "inet", "resgw", "protect"],
        )
        .contains("drop")
}

struct DeviceStatus {
    id: String,
    error: Option<String>,
    proxies: Value,
    flows: Option<Value>,
    pool: Option<Value>,
}

fn read_device_status(id: &str, capture: bool) -> DeviceStatus {
    let dir = format!("/var/run/resgw/{}", crate::profiles::key(id));
    let error = fs::read_to_string(format!("{dir}/error")).ok();
    let data = if error.is_none() && capture {
        fetch(&dir, "proxies")
    } else {
        None
    };
    let proxies = data.as_ref().unwrap_or(&Value::Null)["proxies"].clone();
    let running = proxies["Residential"].is_object();
    let flows = if running && capture {
        fetch(&dir, "connections")
    } else {
        None
    };
    let pool = if running {
        fs::read(format!("{dir}/pool.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .map(|counts| json!({"via":counts["ViaAirport"]["ready"].as_u64()}))
    } else {
        None
    };
    DeviceStatus {
        id: id.to_owned(),
        error,
        proxies,
        flows,
        pool,
    }
}

fn read_uncached() -> Result<Value, crate::Error> {
    let data = crate::store::snapshot(&mut crate::store::system::connect()?)?;
    use crate::profiles;
    let lan = setting("network.lan.device");
    let addrs = addresses(&lan);
    let oc = crate::openclash::read(&addrs);
    let mut clients = clients(&lan, &addrs);
    let enabled = data.main["enabled"] == "1";
    let active = active_devices();
    let approved = discovery::active(&crate::devices::members(&data.main)?);
    let shield = guarded_devices();
    let guarded = !active.is_empty()
        && shield == active
        && output(
            "/usr/sbin/nft",
            &["list", "chain", "inet", "resgw", "protect"],
        )
        .contains("drop");
    let valid = guarded && intact();
    let capture = valid && capturing();
    let blocked = if valid { blocked() } else { Default::default() };

    let error = if enabled && !approved.is_empty() && (approved != active || shield != active) {
        Some("设备保护与放行名单不一致，正在检查规则，请勿依赖当前出口".to_owned())
    } else {
        fs::read_to_string("/var/run/resgw/error")
            .ok()
            .map(|s| s.trim().to_string())
    };
    let list = data.profiles;
    let mut configured = serde_json::Map::new();
    for (id, p) in list.as_object().unwrap() {
        configured.insert(id.clone(), profiles::summary(p));
    }
    let labels = crate::notes::display(
        &data.notes,
        &clients,
        approved
            .iter()
            .chain(&active)
            .chain(configured.keys())
            .map(String::as_str),
    );
    let mut routes = serde_json::Map::new();
    // 没有活动设备时首跳不会被使用，跳过进程扫描、控制接口和 YAML 核验。
    let first = (!active.is_empty()).then(first_hop);
    let ids: Vec<_> = active.iter().cloned().collect();
    let mut device_status = Vec::with_capacity(ids.len());
    if !ids.is_empty() {
        let workers = DEVICE_STATUS_WORKERS.min(ids.len());
        let chunk = ids.len().div_ceil(workers);
        thread::scope(|scope| {
            let handles: Vec<_> = ids
                .chunks(chunk)
                .map(|part| {
                    scope.spawn(|| {
                        part.iter()
                            .map(|id| read_device_status(id, capture))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            for handle in handles {
                device_status.extend(handle.join().unwrap());
            }
        });
    }
    for status in device_status {
        let proxies = &status.proxies;
        let route = &proxies["Residential"];
        let running = route.is_object();
        let loaded = first.is_some_and(|entry| entry.is_ok_and(|e| e.loaded(proxies)));
        let transit = first
            .and_then(|entry| entry.ok())
            .filter(|_| loaded)
            .map(|e| {
                if e.stamp().is_some() {
                    "VPS"
                } else {
                    "OpenClash"
                }
            });
        if running && let Some(flows) = status.flows {
            crate::flows::attach(
                &mut clients,
                &std::collections::BTreeSet::from([status.id.clone()]),
                &flows,
            );
        }
        routes.insert(
            status.id,
            json!({"running":running,"path":route["now"],"transit":transit,"hop_loaded":loaded,
            "via":healthy(&proxies["ViaAirport"]),"pool":status.pool,"error":status.error}),
        );
    }
    let chain = output(
        "/usr/sbin/nft",
        &["list", "chain", "inet", "fw4", "openclash"],
    );
    let lan_rule = oc.enabled
        && !oc.lan_bypass
        && chain.contains("redirect to")
        && output("/usr/sbin/nft", &["list", "chain", "inet", "fw4", "dstnat"])
            .contains("jump openclash")
        && !output("pidof", &["clash"]).is_empty();
    Ok(json!({
        "enabled":enabled,"guarded":guarded,"lan":lan,"clients":clients,"active":active,
        "approved":approved, "waiting":enabled && approved.is_empty(),
        "labels":labels, "note_types":crate::notes::KINDS,
        "capturing":capture,"blocked":blocked,"offload":offload(),"udp":has_udp_route(),
        "configured":configured,"routes":routes,
        "openclash":{
            "installed":oc.installed,"enabled":oc.enabled,"lan":lan_rule,
            "conflict":oc.conflict
        },"first_hop":{"ready":active.is_empty() || first.is_some_and(|entry| entry.is_ok()),"error":first.and_then(|entry| entry.err())},"error":error
    }))
}

fn refresh_unlocked() -> Result<Value, crate::Error> {
    let value = read_uncached()?;
    save_snapshot(&value);
    Ok(value)
}

pub fn refresh() -> Result<Value, crate::Error> {
    let _lock = lock_snapshot();
    refresh_unlocked()
}

// 重载验证使用较慢的强制采集节奏。中间轮询只读取快照，避免一个配置操作
// 在 6 秒内重复启动几十轮 UCI、nft 和核心控制接口扫描。
pub fn wait_until<F>(timeout: Duration, mut ready: F) -> bool
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut next_refresh = Instant::now();
    while Instant::now() < deadline {
        let now = Instant::now();
        let snapshot = if now >= next_refresh {
            next_refresh = now + Duration::from_secs(1);
            refresh().ok().or_else(|| read().ok())
        } else {
            read().ok()
        };
        if let Some(value) = snapshot.as_ref()
            && ready(value)
        {
            return true;
        }
        thread::sleep(Duration::from_millis(200));
    }
    false
}

pub fn read() -> Result<Value, crate::Error> {
    let (mut value, age) = load_snapshot().ok_or("状态采集尚未就绪，请稍后刷新")?;
    if age > SNAPSHOT_MAX_AGE {
        return Err("状态采集已停止，请检查网关服务");
    }
    if let Some(object) = value.as_object_mut() {
        object.insert("snapshot_age".into(), json!(age.as_secs()));
        object.insert("snapshot_stale".into(), json!(age > SNAPSHOT_WARN_AGE));
    }
    Ok(value)
}

// 由 procd 维护的后台采集器。LuCI 只读取快照，不在请求线程中执行网络、UCI
// 或 nft 查询。采集失败时保留上一份快照，下一轮继续尝试。
pub fn collector() -> Result<(), crate::Error> {
    loop {
        if let Err(error) = refresh() {
            // 数据库暂时不可读时保留最后一份有效状态。首次启动没有快照时
            // 写入最小错误对象，让 LuCI 仍能快速显示故障而不是一直等待。
            let _lock = lock_snapshot();
            if load_snapshot().is_none() {
                save_snapshot(&json!({
                    "enabled": false, "guarded": false, "lan": "",
                    "clients": [], "active": [], "approved": [], "waiting": false,
                    "labels": {}, "note_types": [], "capturing": false, "blocked": [],
                    "offload": false, "udp": false, "configured": {}, "routes": {},
                    "openclash": {"installed": false, "enabled": false, "lan": false, "conflict": []},
                    "first_hop": {"ready": false, "error": error}, "error": error
                }));
            }
        }
        std::thread::sleep(COLLECT_INTERVAL);
    }
}
