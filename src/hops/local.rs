use super::*;
use crate::{first_hop, status, store};
use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const TEMP: Error = "无法启动独立的节点测试，请稍后重试";
const UNAVAILABLE: Error = "节点测试失败，未获得 HTTPS 204 响应，请检查服务器、端口和密钥";
pub fn active() -> Result<Option<(i64, i64, Value)>, Error> {
    let db = store::system::connect()?;
    let s = state(&db)?;
    if s.id == 0 {
        return Ok(None);
    }
    Ok(Some((s.id, s.generation, get(&db, s.id)?)))
}
fn local_port() -> Result<u16, Error> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .map_err(|_| TEMP)
}
fn inbound(port: u16, password: &str, udp: bool) -> Value {
    json!({"type":"socks","name":"resgw-private-hop","listen":"127.0.0.1","port":port,"proxy":"ResGW-Managed","udp":udp,"users":[{"username":"relay","password":password}]})
}
pub struct Managed {
    pub label: String,
    pub outbound: Value,
    pub listener: Value,
}
// 与设备核心共存的专用认证入口。它直接绑定唯一 VPS，不允许经本机全局规则选择出口。
pub fn attach_vps(
    cfg: &mut Value,
    random: impl FnOnce() -> io::Result<[u8; 16]>,
) -> Result<Option<Managed>, Error> {
    let Some(stamp) = cfg.get("resgw-hop") else {
        return Ok(None);
    };
    let (id, generation, node) = active()?.ok_or(STALE)?;
    if *stamp != json!([id, generation]) || cfg["proxies"][1]["port"] != 1 {
        return Err(STALE);
    }
    let port = local_port()?;
    let secret = format!("{:032x}", u128::from_be_bytes(random().map_err(|_| TEMP)?));
    let p = &mut cfg["proxies"][1];
    let udp = p["udp"] == true;
    if udp && node["udp"] != true {
        return Err("首跳不支持 UDP");
    }
    p["port"] = json!(port);
    p["username"] = json!("relay");
    p["password"] = json!(secret);
    let mut outbound = proxy(&node);
    let mut listener = inbound(port, &secret, udp);
    let tag = first_hop::managed_name(id, generation);
    outbound["name"] = json!(tag);
    listener["proxy"] = json!(tag);
    Ok(Some(Managed {
        label: text(&node, "name").to_owned(),
        outbound,
        listener,
    }))
}

struct Tester {
    dir: String,
    child: Option<Child>,
}
impl Drop for Tester {
    fn drop(&mut self) {
        if let Some(c) = &mut self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
        for name in ["config.json", "cache.db"] {
            let _ = fs::remove_file(format!("{}/{name}", self.dir));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}
fn measure(v: Option<&Value>) -> Result<u64, Error> {
    let _lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open("/var/lock/resgw-probe.lock")
        .map_err(|_| TEMP)?;
    _lock.try_lock().map_err(|_| "已有节点在测试，请稍后重试")?;
    if status::setting("openclash.config.router_self_proxy") != "0" {
        return Err("请先关闭 OpenClash 的路由器本机代理，避免重复代理");
    }
    let mut secret = String::new();
    let port;
    let _guard;
    if let Some(cfg) = v {
        let mut bytes = [0u8; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| TEMP)?;
        secret = format!("{:032x}", u128::from_be_bytes(bytes));
        port = local_port()?;
        let dir = format!(
            "/var/run/resgw-test-{}-{}",
            std::process::id(),
            &secret[..8]
        );
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| TEMP)?;
        let mut test = Tester { dir, child: None };
        let path = format!("{}/config.json", test.dir);
        let conf = json!({"mode":"rule","ipv6":false,"log-level":"silent","allow-lan":false,
    "dns":{"enable":false,"enhanced-mode":"normal"},"proxies":[proxy(cfg)],"listeners":[inbound(port,&secret,false)],"rules":["MATCH,REJECT"]});
        crate::profiles::write_private(&path, &conf.to_string())?;
        let mut cmd = Command::new("/usr/lib/resgw/mihomo");
        cmd.args(["-d", &test.dir, "-f", &path])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let pid = std::process::id() as libc::pid_t;
        // SAFETY: 只调用异步信号安全的进程控制函数，不在子进程中分配内存。
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                    || libc::getppid() != pid
                {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        test.child = Some(cmd.spawn().map_err(|_| TEMP)?);
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if test
                .child
                .as_mut()
                .ok_or(TEMP)?
                .try_wait()
                .map_err(|_| TEMP)?
                .is_some()
                || Instant::now() >= until
            {
                return Err(TEMP);
            }
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(35));
        }
        let _ = fs::remove_file(path);
        _guard = test;
    } else {
        first_hop::original()?;
        port = first_hop::PORT;
    }
    // curl 报告经过指定首跳建立独立 TLS 请求的首字节时间。无自动重定向、环境代理或重试。
    let mut child = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-q",
            "--silent",
            "--max-time",
            "5",
            "--connect-timeout",
            "4",
            "--noproxy",
            "",
            "--socks5-hostname",
            &format!("127.0.0.1:{port}"),
            "--config",
            "-",
            "-o",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_starttransfer}",
            crate::TEST,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| TEMP)?;
    if let Some(mut s) = child.stdin.take()
        && !secret.is_empty()
    {
        let _ = writeln!(s, "proxy-user = \"relay:{secret}\"");
    }
    let out = child.wait_with_output().map_err(|_| TEMP)?;
    if !out.status.success() {
        return Err(UNAVAILABLE);
    }
    let ms = String::from_utf8(out.stdout)
        .ok()
        .and_then(|s| s.strip_prefix("204 ")?.parse::<f64>().ok())
        .filter(|x| *x > 0.0 && *x <= 6.0)
        .ok_or(UNAVAILABLE)?;
    Ok((ms * 1000.).round().max(1.) as u64)
}

fn overview(db: &Connection) -> Result<Value, Error> {
    let s = state(db)?;
    let orig = first_hop::original();
    let metadata=first_hop::origin_fields().unwrap_or_else(|_|json!({"name":first_hop::original_name().unwrap_or_else(||"OpenClash 专用入口".into()),"udp":orig.is_ok_and(|r|r.supports_udp())}));
    let mut nodes = vec![summary(0, &metadata)];
    nodes.extend(list(db)?);
    if !nodes.iter().any(|n| n["id"] == s.id) {
        return Err(DB);
    }
    if state(db)? != s {
        return Err(STALE);
    }
    Ok(
        json!({"ok":true,"active":s.id,"rev":s.rev,"nodes":nodes,"origin_ready":orig.is_ok(),"origin_error":orig.err(),
    "origin_port":first_hop::PORT,"group":"ResGW-Auto"}),
    )
}

fn reload(previously_healthy: &[String]) -> bool {
    status::invalidate();
    if !Command::new("/etc/init.d/resgw")
        .arg("reload")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return false;
    }
    status::wait_until(Duration::from_secs(6), |s| {
        s["error"].is_null()
            && (s["enabled"] != true
                || s["waiting"] == true
                || (s["guarded"] == true
                    && s["capturing"] == true
                    && s["blocked"] == json!([])
                    && s["first_hop"]["ready"] == true
                    && s["routes"].as_object().is_some_and(|r| {
                        !r.is_empty()
                            && r.values().all(|p| {
                                p["running"] == true
                                    && p["hop_loaded"] == true
                                    && p["path"] == "ViaAirport"
                            })
                            && previously_healthy
                                .iter()
                                .all(|mac| s["routes"][mac]["via"] == true)
                    })))
    })
}
fn rpc(op: &str, q: &Value) -> Result<Value, Error> {
    let mut db = store::system::connect()?;
    if op == "hop_list" {
        return overview(&db);
    }
    let raw = text(q, "data");
    if raw.len() > 2048 {
        return Err(INVALID);
    }
    let data: Value = serde_json::from_str(raw).map_err(|_| INVALID)?;
    let id = data["id"].as_i64().filter(|x| *x >= 0).ok_or(INVALID)?;
    let s = state(&db)?;
    if data["rev"].as_i64() != Some(s.rev) {
        return Err(STALE);
    }
    let previous = if id == 0 { Value::Null } else { get(&db, id)? };
    if op == "hop_test" {
        let ms = measure((id != 0).then_some(&previous))?;
        if state(&db)? != s {
            return Err(STALE);
        }
        return Ok(json!({"ok":true,"ms":ms}));
    }
    let _lock = store::system::device_lock()?;
    if state(&db)? != s {
        return Err(STALE);
    }
    let updating = id != 0 && id == s.id && op == "hop_save";
    let mut draft = Value::Null;
    let action = match op {
        "hop_remove" => "remove",
        "hop_switch" if id != s.id => "switch",
        "hop_switch" => return Ok(json!({"ok":true,"id":id})),
        "hop_save" => {
            let base = if data["origin"] == true && id == 0 && data["keep"] == true {
                first_hop::origin_fields()?
            } else {
                previous.clone()
            };
            draft = normalize(&data, &base)?;
            if first_hop::original_name().as_deref() == draft["name"].as_str() {
                return Err("该名称由 OpenClash 使用，请更换名称");
            }
            "save"
        }
        _ => return Err(INVALID),
    };
    let switching = action == "switch" || updating;
    let mut ms = None;
    if switching {
        let candidate = if updating { &draft } else { &previous };
        let udp = if id == 0 {
            first_hop::original()?.supports_udp()
        } else {
            candidate["udp"] == true
        };
        let saved = store::snapshot(&mut db)?;
        if !udp
            && saved.main["devices"].as_array().is_some_and(|ids| {
                ids.iter().any(|m| {
                    m.as_str()
                        .is_some_and(|id| text(&saved.profiles[id], "udp") == "1")
                })
            })
        {
            return Err("已放行设备需要 UDP，不能切到仅支持 TCP 的节点");
        }
        ms = Some(measure((id != 0).then_some(candidate))?);
    }
    // 只要求原本健康的设备重新完成双跳探测，避免一个已失效的住宅账号阻止修复首跳。
    let mut healthy = Vec::new();
    if switching {
        let current = status::read()?;
        if let Some(routes) = current["routes"].as_object() {
            for (mac, route) in routes {
                if route["via"] == true {
                    healthy.push(mac.clone());
                }
            }
        }
    }
    let result = change(&mut db, s, action, id, &draft)?;
    if switching && !reload(&healthy) {
        let now = state(&db)?;
        let rollback = if updating {
            change(&mut db, now, "save", id, &previous)
        } else {
            change(&mut db, now, "switch", s.id, &Value::Null)
        };
        if rollback.is_ok() && reload(&healthy) {
            return Err("设备核心未能就绪，已恢复原来的首跳");
        }
        return Err("未能确认恢复，请检查住宅网关的阻断状态");
    }
    Ok(json!({"ok":true,"id":result,"ms":ms}))
}
pub fn reply(op: &str, q: &Value) -> Value {
    rpc(op, q).unwrap_or_else(|e| json!({"ok":false,"error":e}))
}
