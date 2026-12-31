use crate::{subnet, text};
use serde_json::Value;
use std::net::Ipv4Addr;

// 不把 OpenClash 的订阅、控制器密码或其他 UCI 字段带到 LuCI。
pub struct OpenClash {
    pub installed: bool,
    pub enabled: bool,
    pub conflict: Vec<String>,
    pub lan_bypass: bool,
}

fn covers(entry: &str, local: &str) -> bool {
    fn range(s: &str) -> Option<(u32, u32)> {
        let (ip, bits) = s.split_once('/').unwrap_or((s, "32"));
        let bits = bits.parse::<u32>().ok()?;
        let mask = u32::MAX.checked_shl(32u32.checked_sub(bits)?)?;
        Some((u32::from(ip.parse::<Ipv4Addr>().ok()?) & mask, mask))
    }
    matches!((range(entry),range(local)),(Some((base, mask)),Some((lan, prefix))) if mask <= prefix && (lan & mask) == base)
}

impl OpenClash {
    pub fn inspect(settings: Option<&Value>, addrs: &str) -> Self {
        let opts = settings.unwrap_or(&Value::Null);
        let mut oc = Self {
            installed: settings.is_some(),
            enabled: text(opts, "enable") == "1",
            conflict: Vec::new(),
            lan_bypass: false,
        };
        if !oc.installed {
            return oc;
        }
        if !matches!(text(opts, "enable"), "0" | "1") {
            oc.conflict
                .push("无法读取 OpenClash 启用状态，请检查配置".into());
            return oc;
        }
        if !oc.enabled {
            return oc;
        }
        let mut fixes: Vec<String> = Vec::new();
        if text(opts, "en_mode") != "redir-host" {
            fixes.push("运行模式选 Redir-Host 普通模式，关闭 TUN 和混合模式".into());
        }
        for (key, label) in [
            ("router_self_proxy", "路由器本机代理"),
            ("disable_udp_quic", "禁止 QUIC"),
            ("ipv6_enable", "IPv6 代理"),
            ("enable_udp_proxy", "UDP 代理"),
        ] {
            if text(opts, key) != "0" {
                fixes.push(format!("关闭「{label}」"));
            }
        }
        if !matches!(text(opts, "enable_redirect_dns"), "0" | "2") {
            fixes.push("DNS 劫持选防火墙重定向或关闭，避免更改路由器自身解析".into());
        }
        let bypass = opts["lan_ac_black_ips"].as_array();
        let networks = addrs
            .lines()
            .filter_map(|line| subnet(line.split_once(" inet ")?.1.split_whitespace().next()?))
            .collect::<Vec<_>>();
        if networks.is_empty() {
            fixes.push("无法确认 LAN 网段，请检查 LAN 地址".into());
        } else {
            oc.lan_bypass = text(opts, "lan_ac_mode") == "1"
                || networks.iter().any(|lan| {
                    bypass.is_some_and(|list| {
                        list.iter()
                            .any(|ip| ip.as_str().is_some_and(|s| covers(s, lan)))
                    })
                });
        }
        for key in [
            "socks_port",
            "mixed_port",
            "http_port",
            "proxy_port",
            "tproxy_port",
            "dns_port",
            "cn_port",
        ] {
            if matches!(text(opts, key).parse::<u16>(), Ok(16471..=17238)) {
                fixes.push(format!("调整 {key}，避开 16471 至 17238"));
            }
        }
        oc.conflict = fixes;
        oc
    }
}

#[cfg(unix)]
pub fn read(addrs: &str) -> OpenClash {
    if !std::path::Path::new("/etc/config/openclash").exists() {
        return OpenClash::inspect(None, addrs);
    }
    let data = crate::status::output(
        "/bin/ubus",
        &[
            "call",
            "uci",
            "get",
            r#"{"config":"openclash","section":"config"}"#,
        ],
    );
    let config: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
    OpenClash::inspect(Some(&config["values"]), addrs)
}
