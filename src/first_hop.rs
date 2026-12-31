//! 原始入口固定到 OpenClash 专用组。自管 VPS 固定到设备核心中的独立节点。
use crate::Error;
#[cfg(any(unix, test))]
use crate::text;
use serde_json::{Value, json};

pub const PORT: u16 = 17891;
#[derive(Clone, Copy)]
pub struct Entry {
    udp: bool,
    managed: Option<(i64, i64)>,
}
impl Entry {
    #[cfg(target_os = "linux")]
    pub fn supports_udp(self) -> bool {
        self.udp
    }
    pub fn stamp(self) -> Option<Value> {
        self.managed.map(|(id, generation)| json!([id, generation]))
    }
    #[cfg(any(target_os = "linux", test))]
    pub fn loaded(self, proxies: &Value) -> bool {
        // 读取运行中核心的代理名，避免把重新加载前的旧进程判作新配置。
        if !proxies["OpenClash"].is_object() {
            return false;
        }
        match self.managed {
            Some((id, generation)) => proxies[managed_name(id, generation)].is_object(),
            None => proxies
                .as_object()
                .is_some_and(|p| !p.keys().any(|key| key.starts_with("ResGW-Managed-"))),
        }
    }
    pub fn proxy(self, udp: bool) -> Result<Value, Error> {
        if udp && !self.udp {
            return Err("首跳不支持 UDP，请关闭该设备的 UDP 转发或更换节点");
        }
        // 本地管理的 VPS 稍后绑定随机认证入口。占位符不能指向另一个可用节点。
        let port = if self.managed.is_some() { 1 } else { PORT };
        Ok(json!({"name":"OpenClash","type":"socks5","server":"127.0.0.1","port":port,"udp":udp}))
    }
}
#[cfg(any(target_os = "linux", test))]
pub fn managed_name(id: i64, generation: i64) -> String {
    format!("ResGW-Managed-{id}-{generation}")
}
#[cfg(test)]
pub fn fixture() -> Entry {
    Entry {
        udp: true,
        managed: None,
    }
}
#[cfg(not(unix))]
pub fn probe() -> Result<Entry, Error> {
    Err("仅可在装有 OpenClash 的路由器上启动")
}

#[cfg(any(unix, test))]
fn selected(map: &Value) -> Result<Entry, Error> {
    let bad = "请核对 OpenClash 的 ResGW-Auto 组，只含机场节点且 empty-fallback 为 REJECT";
    let group = &map["ResGW-Auto"];
    if !matches!(text(group, "type"), "URLTest" | "Fallback" | "Selector")
        || text(group, "emptyFallback") != "REJECT"
        || !text(group, "dialer-proxy").is_empty()
    {
        return Err(bad);
    }
    let chosen = text(group, "now");
    let list = group["all"].as_array().ok_or(bad)?;
    if chosen.is_empty() || !list.iter().any(|n| n == chosen) {
        return Err(bad);
    }
    let mut udp = group["udp"] == true;
    for name in list {
        let name = name.as_str().ok_or(bad)?;
        let node = &map[name];
        if matches!(
            name.to_ascii_uppercase().as_str(),
            "DIRECT" | "REJECT" | "PASS" | "GLOBAL" | "COMPATIBLE"
        ) || !text(node, "dialer-proxy").is_empty()
            || !matches!(
                text(node, "type"),
                "Trojan"
                    | "Shadowsocks"
                    | "ShadowsocksR"
                    | "Vmess"
                    | "VLESS"
                    | "Hysteria"
                    | "Hysteria2"
                    | "Tuic"
                    | "WireGuard"
                    | "AnyTLS"
            )
        {
            return Err(bad);
        }
        udp &= node["udp"] == true;
    }
    if map[chosen]["alive"] != true {
        return Err("OpenClash 当前机场节点不在线，已阻断");
    }
    Ok(Entry { udp, managed: None })
}

#[cfg(unix)]
mod local {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        net::{Ipv4Addr, TcpStream},
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    const FAILED: Error = "无法核实 OpenClash 首跳，请检查运行状态、控制端口和本机专用入口";
    const LISTENER: Error = "请在 OpenClash 为 ResGW-Auto 配置 127.0.0.1:17891 专用 SOCKS5 入口";

    // 两个监听都必须属于同一个 OpenClash 实例，首跳不接受 LAN 或通配绑定。
    fn socket(port: u16, private: bool) -> Result<PathBuf, Error> {
        let mut found = None;
        for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(table) = fs::read_to_string(f) else {
                continue;
            };
            for row in table.lines().skip(1) {
                let fields: Vec<_> = row.split_whitespace().collect();
                if fields.len() < 10 || fields[3] != "0A" {
                    continue;
                }
                let Some((addr, p)) = fields[1].split_once(':') else {
                    continue;
                };
                if u16::from_str_radix(p, 16) != Ok(port) {
                    continue;
                }
                if found.is_some()
                    || (addr != "0100007F" && (private || !addr.bytes().all(|c| c == b'0')))
                {
                    return Err(FAILED);
                }
                found = Some(PathBuf::from(format!("socket:[{}]", fields[9])));
            }
        }
        found.ok_or(if private { LISTENER } else { FAILED })
    }

    fn instance(port: u16) -> Result<(PathBuf, PathBuf), Error> {
        let socks = socket(PORT, true)?;
        let ctl = socket(port, false)?;
        for e in fs::read_dir("/proc").map_err(|_| FAILED)?.flatten() {
            if e.file_name().to_string_lossy().parse::<u32>().is_err() {
                continue;
            }
            let dir = e.path();
            let Ok(exe) = fs::read_link(dir.join("exe")) else {
                continue;
            };
            if !matches!(
                exe.to_str(),
                Some("/etc/openclash/core/clash_meta" | "/tmp/etc/openclash/core/clash_meta")
            ) {
                continue;
            }
            let Ok(handles) = fs::read_dir(dir.join("fd")) else {
                continue;
            };
            let mut both = (false, false);
            for fd in handles.flatten() {
                if let Ok(path) = fs::read_link(fd.path()) {
                    both.0 |= path == socks;
                    both.1 |= path == ctl;
                    if both.0 && both.1 {
                        break;
                    }
                }
            }
            if both != (true, true) {
                continue;
            }
            let raw = fs::read_to_string(dir.join("cmdline")).map_err(|_| FAILED)?;
            let mut cmd = raw.split('\0');
            if cmd.next() != Some("/etc/openclash/clash") {
                return Err(FAILED);
            }
            cmd.find(|v| *v == "-f").ok_or(FAILED)?;
            let file = PathBuf::from(cmd.next().ok_or(FAILED)?);
            if !matches!(
                file.parent().and_then(Path::to_str),
                Some("/etc/openclash" | "/tmp/etc/openclash")
            ) {
                return Err(FAILED);
            }
            return Ok((dir, file));
        }
        Err(FAILED)
    }

    // 控制接口不返回自定义监听。用 OpenClash 已安装的 Ruby 解析在用 YAML，
    // 仅缓存通过核验的文件身份和 UDP 能力，不保存订阅内容或密码。
    fn listener(pid: &Path, file: &Path) -> Result<bool, Error> {
        let id = || -> Result<String, Error> {
            let st = fs::metadata(file).map_err(|_| LISTENER)?;
            if !st.is_file() || st.len() > 32 * 1024 * 1024 {
                return Err(LISTENER);
            }
            Ok(format!(
                "{}:{}:{}:{}:{}:{}:{}",
                pid.display(),
                st.dev(),
                st.ino(),
                st.len(),
                st.ctime(),
                st.ctime_nsec(),
                file.display()
            ))
        };
        let stamp = id()?;
        let cache = "/var/run/resgw/first-hop";
        if let Ok(s) = fs::read_to_string(cache)
            && let Some((feature, saved)) = s.split_once('\n')
            && saved == stamp
            && matches!(feature, "tcp" | "udp")
        {
            return Ok(feature == "udp");
        }
        let mode = {
            use std::process::{Command, Stdio};
            let mut child = Command::new("/usr/bin/ruby")
                .args(["-ryaml", "-e", include_str!("first_hop.rb")])
                .arg(file)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| LISTENER)?;
            let until = Instant::now() + Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(30))
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(LISTENER);
                    }
                }
            }
            let out = child.wait_with_output().map_err(|_| LISTENER)?;
            if !out.status.success() {
                return Err(LISTENER);
            }
            String::from_utf8(out.stdout).map_err(|_| LISTENER)?
        };
        if !matches!(mode.as_str(), "tcp" | "udp") || id()? != stamp {
            return Err(LISTENER);
        }
        let _ = crate::profiles::write_private(cache, &format!("{mode}\n{stamp}"));
        Ok(mode == "udp")
    }

    fn api(port: u16, token: &str, path: &str, until: Instant) -> Result<Value, Error> {
        let left = || until.checked_duration_since(Instant::now()).ok_or(FAILED);
        let mut c = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), left()?)
            .map_err(|_| FAILED)?;
        c.set_write_timeout(Some(left()?)).map_err(|_| FAILED)?;
        write!(c,"GET /{path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").map_err(|_|FAILED)?;
        let mut msg = vec![];
        let mut block = [0u8; 4096];
        loop {
            c.set_read_timeout(Some(left()?)).map_err(|_| FAILED)?;
            let n = c.read(&mut block).map_err(|_| FAILED)?;
            if n == 0 {
                break;
            }
            if msg.len() + n > 4 * 1024 * 1024 {
                return Err(FAILED);
            }
            msg.extend_from_slice(&block[..n]);
        }
        if !(msg.starts_with(b"HTTP/1.1 200 ") || msg.starts_with(b"HTTP/1.0 200 ")) {
            return Err(FAILED);
        }
        let pos = msg
            .windows(4)
            .position(|b| b == b"\r\n\r\n")
            .ok_or(FAILED)?;
        serde_json::from_slice(&msg[pos + 4..]).map_err(|_| FAILED)
    }
    pub fn original_name() -> Option<String> {
        let port = crate::status::setting("openclash.config.cn_port")
            .parse::<u16>()
            .ok()?;
        let token = crate::status::setting("openclash.config.dashboard_password");
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let v = api(
            port,
            &token,
            "proxies/ResGW-Auto",
            Instant::now() + Duration::from_secs(2),
        )
        .ok()?;
        let name = v["now"].as_str()?;
        (!name.is_empty()
            && name.len() <= 80
            && !name.contains(['@', '/', '?'])
            && !name.chars().any(char::is_control))
        .then(|| name.to_owned())
    }

    pub fn origin_fields() -> Result<Value, Error> {
        let port = crate::status::setting("openclash.config.cn_port")
            .parse::<u16>()
            .map_err(|_| FAILED)?;
        let (pid, path) = instance(port)?;
        listener(&pid, &path)?;
        let name = original_name().ok_or(FAILED)?;
        let out = std::process::Command::new("/usr/bin/ruby")
            .args(["-ryaml", "-e", include_str!("origin.rb"), "--"])
            .arg(path)
            .arg(&name)
            .output()
            .map_err(|_| FAILED)?;
        if !out.status.success() || out.stdout.len() > 2048 {
            return Err(FAILED);
        }
        let raw = String::from_utf8(out.stdout).map_err(|_| FAILED)?;
        let fields: Vec<_> = raw.split('\0').collect();
        let [kind, server, port, cipher, sni, udp, uot, password] = fields.as_slice() else {
            return Err(FAILED);
        };
        Ok(
            json!({"name":name,"kind":kind,"server":server,"port":port.parse::<u16>().map_err(|_|FAILED)?,"cipher":cipher,"sni":sni,"udp":*udp=="true","uot":*uot=="true","password":password}),
        )
    }
    pub fn probe() -> Result<Entry, Error> {
        if let Some((id, generation, v)) = crate::hops::active()? {
            if crate::status::setting("openclash.config.router_self_proxy") != "0" {
                return Err("请关闭 OpenClash 的路由器本机代理");
            }
            return Ok(Entry {
                udp: v["udp"] == true,
                managed: Some((id, generation)),
            });
        }
        original()
    }
    pub fn original() -> Result<Entry, Error> {
        use crate::status::setting;
        if setting("openclash.config.enable") != "1" {
            return Err("请启用 OpenClash 并载入机场订阅");
        }
        let port = setting("openclash.config.cn_port")
            .parse::<u16>()
            .ok()
            .filter(|p| *p >= 1024 && *p != PORT)
            .ok_or(FAILED)?;
        let (pid, path) = instance(port)?;
        let udp = listener(&pid, &path)?;
        let key = setting("openclash.config.dashboard_password");
        if key.is_empty() || key.len() > 256 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("请设置 OpenClash 控制面板密码");
        }
        let until = Instant::now() + Duration::from_secs(3);
        if api(port, &key, "configs", until)?["mode"] != "rule" {
            return Err("请将 OpenClash 运行策略设为规则模式，禁止全局直连");
        }
        let data = api(port, &key, "proxies", until)?;
        let mut first = selected(&data["proxies"])?;
        first.udp &= udp;
        Ok(first)
    }

    fn matches(cfg: &Value, first: Entry) -> Result<(), Error> {
        let p = &cfg["proxies"];
        let port = cfg["tproxy-port"].as_u64().ok_or(FAILED)?;
        if cfg.get("resgw-hop") != first.stamp().as_ref()
            || p.as_array().is_none_or(|v| v.len() != 2)
            || p[1] != first.proxy(port != 0)?
            || p[0]["name"] != "ViaAirport"
            || p[0]["dialer-proxy"] != "OpenClash"
            || cfg["proxy-groups"][0]["proxies"] != json!(["ViaAirport"])
        {
            return Err(FAILED);
        }
        Ok(())
    }
    pub fn check_config(cfg: &Value) -> Result<(), Error> {
        matches(cfg, probe()?)
    }
    pub fn check_running() -> Result<(), Error> {
        let plan = fs::read_to_string("/var/run/resgw/plan").map_err(|_| FAILED)?;
        let mut checked = None;
        for row in plan.lines() {
            let fields: Vec<_> = row.split_whitespace().collect();
            if fields.len() != 4 {
                return Err(FAILED);
            }
            if fields[2] == "0" {
                continue;
            }
            let k = crate::profiles::key(&crate::devices::mac(fields[1]).ok_or(FAILED)?);
            if fields[0] != k {
                return Err(FAILED);
            }
            let first = match checked {
                Some(r) => r,
                None => {
                    let r = probe()?;
                    checked = Some(r);
                    r
                }
            };
            let bytes = fs::read(format!("/var/run/resgw/{k}/config.json")).map_err(|_| FAILED)?;
            matches(&serde_json::from_slice(&bytes).map_err(|_| FAILED)?, first)?;
        }
        Ok(())
    }
}
#[cfg(unix)]
pub use local::{check_config, check_running, origin_fields, original, original_name, probe};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activation_requires_live_core_to_match_the_selected_revision() {
        let entry = Entry {
            udp: true,
            managed: Some((2, 7)),
        };
        let original = json!({"OpenClash":{}});
        let old = json!({"OpenClash":{}, "ResGW-Managed-2-6":{}});
        let live = json!({"OpenClash":{}, "ResGW-Managed-2-7":{}});
        assert!(fixture().loaded(&original));
        assert!(!fixture().loaded(&old));
        assert!(!entry.loaded(&original));
        assert!(!entry.loaded(&old));
        assert!(entry.loaded(&live));
    }
    fn sample() -> Value {
        json!({"ResGW-Auto":{"type":"URLTest","now":"edge","all":["edge"],"udp":true,"emptyFallback":"REJECT"},"edge":{"type":"Trojan","udp":true,"alive":true}})
    }
    #[test]
    fn reject_direct_even_when_not_selected() {
        for node in ["DIRECT", "PASS", "GLOBAL", "REJECT", "missing", "subgroup"] {
            let mut map = sample();
            map["ResGW-Auto"]["all"] = json!(["edge", node]);
            map["subgroup"] = json!({"type":"Selector","now":"DIRECT"});
            assert!(selected(&map).is_err());
        }
    }
    #[test]
    fn empty_missing_or_changed_selection_is_not_an_exit() {
        for v in [json!([]), json!(["other"]), Value::Null] {
            let mut map = sample();
            map["ResGW-Auto"]["all"] = v;
            assert!(selected(&map).is_err());
        }
        for (k, v) in [
            ("alive", json!(false)),
            ("type", json!("Direct")),
            ("dialer-proxy", json!("proxy")),
        ] {
            let mut map = sample();
            map["edge"][k] = v;
            assert!(selected(&map).is_err());
        }
        let mut map = sample();
        for invalid in [json!("DIRECT"), json!(""), Value::Null] {
            map["ResGW-Auto"]["emptyFallback"] = invalid;
            assert!(selected(&map).is_err());
        }
    }
    #[test]
    fn only_loopback_and_udp_must_cover_every_candidate() {
        let mut map = sample();
        let s = selected(&map).unwrap().proxy(true).unwrap();
        assert_eq!(s["port"], PORT);
        assert_eq!(s["server"], "127.0.0.1");
        map["ResGW-Auto"]["all"] = json!(["edge", "backup"]);
        map["backup"] = json!({"type":"Trojan","udp":false});
        let entry = selected(&map).unwrap();
        assert!(entry.proxy(false).is_ok());
        assert!(entry.proxy(true).is_err());
    }
}
