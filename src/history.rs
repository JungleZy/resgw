//! 每台已放行设备的连接事件。只把固定字段写入日志库，不存核心的原始输出。
use crate::{Error, devices, text};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};

#[cfg(target_os = "linux")]
mod runtime;
mod store;
#[cfg(target_os = "linux")]
pub use runtime::{attach, listener, reply, retention};

const DAY: i64 = 86_400_000;
const FRESH: i64 = 120_000;
const PAGE: usize = 40;

#[derive(Default, Clone, Debug)]
struct Sample {
    time: i64,
    ip: String,
    node: String,
    wan: String,
}

#[derive(Default, Debug)]
struct Event {
    time: i64,
    mac: String,
    source: String,
    sport: u16,
    proto: &'static str,
    host: String,
    domain: String,
    port: u16,
    path: &'static str,
    state: &'static str,
    rule: String,
    endpoint: String,
    sample: Sample,
}

impl Event {
    fn needs_domain(&self) -> bool {
        self.state == "routed"
            && matches!(self.proto, "TCP" | "UDP")
            && matches!(self.port, 80 | 443 | 8000..=8090 | 8443 | 8888 | 9443)
            && self.host.parse::<IpAddr>().is_ok()
    }

    // 同 CDN 地址可以同时服务多个域名。只在同一设备核心按完整五元组关联，
    // 已关闭、短时间重用、来源不明或有歧义的连接宁可只记实际目标 IP。
    fn attach_name(&mut self, snapshot: &Value, now: i64) {
        if !self.needs_domain() || !(0..=1000).contains(&(now - self.time)) {
            return;
        }
        let Some(entries) = snapshot["connections"].as_array() else {
            return;
        };
        let sport = self.sport.to_string();
        let port = self.port.to_string();
        let mut matches = entries.iter().map(|c| &c["metadata"]).filter(|m| {
            text(m, "network").eq_ignore_ascii_case(self.proto)
                && text(m, "sourceIP") == self.source
                && text(m, "sourcePort") == sport
                && text(m, "destinationIP") == self.host
                && text(m, "destinationPort") == port
        });
        let Some(metadata) = matches.next() else {
            return;
        };
        if matches.next().is_some() {
            return;
        }
        let name = text(metadata, "sniffHost").trim_end_matches('.');
        if crate::host(name) {
            self.domain = name.to_ascii_lowercase();
        }
    }

    fn new(time: i64, mac: &str, state: &'static str) -> Self {
        Self {
            time,
            mac: mac.into(),
            proto: "SYS",
            path: "system",
            state,
            ..Self::default()
        }
    }

    // 探测使用独立连接，结果只在同一设备进程内向后关联。不得用未来的读数回填旧连接。
    fn associate(&mut self, sample: &Sample) {
        if self.path == "via" && sample.time == 0 {
            self.sample.node.clone_from(&sample.node);
            return;
        }
        if sample.time <= 0 || !(0..=FRESH).contains(&(self.time - sample.time)) {
            return;
        }
        if self.path == "via" {
            self.sample = sample.clone();
            self.sample.wan.clear();
        } else if self.path == "direct" {
            self.sample.time = sample.time;
            self.sample.wan.clone_from(&sample.wan);
        }
    }
}

fn failure(msg: &str) -> &'static str {
    let s = msg.to_ascii_lowercase();
    if s.contains("timeout") || s.contains("deadline exceeded") {
        "timeout"
    } else if s.contains("refused") {
        "refused"
    } else if s.contains("resolve") || s.contains("lookup ") || s.contains("no such host") {
        "dns_error"
    } else if s.contains("reset by peer") || s.contains("broken pipe") || s.contains("eof") {
        "reset"
    } else if s.contains("unreachable") || s.contains("no route") {
        "unreachable"
    } else if s.contains("authentication") || s.contains("unauthorized") {
        "auth"
    } else {
        "failed"
    }
}

fn route(tag: &str) -> &'static str {
    match tag.split('[').next().unwrap_or("") {
        "ViaAirport" | "UDPViaAirport" | "Residential" => "via",
        "DIRECT" => "direct",
        "REJECT" | "REJECT-DROP" => "block",
        _ => "unknown",
    }
}

// Mihomo 1.19.35 的非终端 info 和 warning 行。完全不保留 error 后的文本，
// 其中可能出现代理地址甚至认证信息。源端口可以区分同一秒内的并发连接。
fn connection(line: &str, now: i64, mac: &str, endpoint: &str) -> Option<Event> {
    let msg = line
        .trim_end()
        .split_once(" msg=\"")?
        .1
        .trim_end_matches('"');
    let (net, msg) = msg.split_once("] ")?;
    let proto = match net {
        "[TCP" => "TCP",
        "[UDP" => "UDP",
        _ => return None,
    };
    let (left, right) = msg.split_once(" --> ")?;
    let sender = left.split_ascii_whitespace().last()?.split('(').next()?;
    let (target, tail) = right.split_once(' ')?;
    let (host, port) = target.rsplit_once(':')?;
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let valid = host.parse::<IpAddr>().is_ok() || crate::host(&host);
    let (tag, rule, state) = if let Some(dial) = left.strip_prefix("dial ") {
        let rule = dial
            .split_once("(match ")
            .and_then(|(_, s)| s.split_once(')'))
            .map_or("", |v| v.0);
        (dial.split_ascii_whitespace().next()?, rule, failure(tail))
    } else {
        let (r, used) = tail.rsplit_once("using ")?;
        (
            used.split_ascii_whitespace().next()?,
            r.trim().strip_prefix("match ").unwrap_or(""),
            "routed",
        )
    };
    let path = route(tag);
    let mut ev = Event::new(now, mac, if path == "block" { "blocked" } else { state });
    ev.host = if valid { host } else { "[invalid]".into() };
    ev.port = port.parse().ok()?;
    // 核心为 UDP 目标解析域名时，上游 DoH 连接的来源写作 mihomo。
    // 它属于这台设备的独立核心，不能当作 LAN 客户端或解析缺口。
    if sender == "mihomo" {
        ev.proto = match (proto, ev.host.as_str(), ev.port) {
            ("TCP", "1.1.1.1" | "223.5.5.5", 443) => "DoH",
            ("TCP", _, _) => "CORE-TCP",
            _ => "CORE-UDP",
        };
    } else {
        let source: SocketAddr = sender.parse().ok()?;
        // 健康检查和回环探测不冒充客户请求。
        let ip = source.ip().to_canonical();
        if ip.is_loopback() || ip.is_unspecified() {
            return None;
        }
        ev.proto = proto;
        ev.source = ip.to_string();
        ev.sport = source.port();
    }
    ev.path = path;
    if path == "via" {
        ev.endpoint = endpoint.into();
    }
    if rule.len() <= 275
        && rule
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"()-._/:".contains(&b))
    {
        ev.rule = rule.into();
    }
    Some(ev)
}

// NAT 计数只覆盖建立 DNS 转发的首包，不能用它推算逐条 DNS 应答或上游 IP。
fn dns_counter(line: &str) -> Option<(String, u64)> {
    let rest = line.trim().strip_prefix("ether saddr ")?;
    let (id, rest) = rest.split_once(" meta l4proto { tcp, udp } th dport 53 counter packets ")?;
    if !rest.contains(" redirect to :") {
        return None;
    }
    Some((
        devices::mac(id)?,
        rest.split_ascii_whitespace().next()?.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests;
