use serde_json::{Value, json};
use std::{io, net::Ipv4Addr, process::ExitCode};

#[cfg(unix)]
mod approval;
mod devices;
mod first_hop;
#[cfg(any(unix, test))]
mod flows;
#[cfg(any(target_os = "linux", test))]
mod history;
#[cfg(any(target_os = "linux", test))]
mod hops;
#[cfg(any(unix, test))]
mod launch;
#[cfg(any(unix, test))]
mod notes;
mod openclash;
#[cfg(any(target_os = "linux", test))]
mod pool;
#[cfg(any(unix, test))]
mod profiles;
#[cfg(any(unix, test))]
mod store;
use openclash::OpenClash;

type Error = &'static str;
const TEST: &str = "https://www.gstatic.com/generate_204";

fn host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && value.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn subnet(value: &str) -> Option<String> {
    let (ip, mask) = value.split_once('/').unwrap_or((value, "32"));
    let ip = ip.parse::<Ipv4Addr>().ok()?;
    let mask = mask.parse::<u32>().ok()?;
    if !(1..=32).contains(&mask) {
        return None;
    }
    let network = Ipv4Addr::from(u32::from(ip) & (u32::MAX << (32 - mask)));
    Some(format!("{network}/{mask}"))
}

fn text<'a>(opts: &'a Value, key: &str) -> &'a str {
    opts[key].as_str().unwrap_or_default()
}

// 只校验设备自身的字段。未设置首跳也可保存，但不能生成可运行的单跳配置。
fn residential_proxy(opts: &Value) -> Result<Value, Error> {
    let server = text(opts, "server").trim();
    if !host(server) && server.parse::<Ipv4Addr>().is_err() {
        return Err("住宅服务器需要填写域名或 IPv4 地址");
    }
    if server.eq_ignore_ascii_case("localhost")
        || server
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
    {
        return Err("请填写实际住宅服务器，本机端口只能作为首跳");
    }
    let port = text(opts, "port")
        .parse::<u16>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or("住宅代理端口应在 1 到 65535 之间")?;
    let kind = text(opts, "protocol");
    if !matches!(kind, "socks5" | "http" | "https") {
        return Err("不支持的住宅代理协议");
    }
    let user = text(opts, "username");
    let password = text(opts, "password");
    if user.is_empty() != password.is_empty()
        || [user, password]
            .iter()
            .any(|s| s.chars().any(char::is_control) || (kind == "socks5" && s.len() > 255))
    {
        return Err("请检查住宅账号和密码，免认证时两项均留空");
    }
    let udp = kind == "socks5" && text(opts, "udp") == "1";
    let mut home = json!({
        "type":if kind == "socks5" { "socks5" } else { "http" },
        "name":"ViaAirport", "server":server, "port":port,
        "tls":kind == "https", "udp":udp
    });
    if !user.is_empty() {
        home["username"] = json!(user);
        home["password"] = json!(password);
    }
    Ok(home)
}

fn build_config(opts: &Value, oc: &OpenClash, relay: first_hop::Entry) -> Result<Value, Error> {
    if !oc.conflict.is_empty() {
        return Err("OpenClash 设置可能改变本机或 LAN 出口。请按提示调整，然后重新应用");
    }
    let mut home = residential_proxy(opts)?;
    let udp = home["udp"] == true;
    home["dialer-proxy"] = json!("OpenClash");
    let proxies = vec![home, relay.proxy(udp)?];
    let providers = json!({});
    let groups = vec![json!({
        "name":"Residential", "type":"fallback", "proxies":["ViaAirport"], "empty-fallback":"REJECT",
        "url":TEST, "interval":20, "timeout":15000, "max-failed-times":1,
        "lazy":false, "expected-status":"204"
    })];

    // 不让缺少 UDP 能力的节点跳过代理规则后落到白名单。
    // 升级前缓存的临时地址必须先于白名单拒绝，不能交给宽带、住宅或首跳。
    let mut rules: Vec<String> = vec!["IP-CIDR,198.18.0.0/15,REJECT,no-resolve".into()];
    if udp {
        rules.push("NETWORK,UDP,Residential".into());
    }
    rules.push("NETWORK,UDP,REJECT".into());
    rules.extend(bypass_rules(opts)?);
    rules.push("MATCH,Residential".into());
    let mut cfg = build_output(rules, udp, proxies, providers, groups)?;
    if let Some(stamp) = relay.stamp() {
        cfg["resgw-hop"] = stamp;
    }
    Ok(cfg)
}

fn bypass_rules(opts: &Value) -> Result<Vec<String>, Error> {
    let mut rules = Vec::new();
    let mut networks = Vec::new();
    if let Some(entries) = opts.get("bypass") {
        for entry in entries.as_array().ok_or("白名单应为列表")? {
            let s = entry.as_str().unwrap_or_default().trim();
            if let Some(net) = subnet(s) {
                networks.push(format!("IP-CIDR,{net},DIRECT,no-resolve"));
            } else if let Some(suffix) = s.strip_prefix("+.").or_else(|| s.strip_prefix("*.")) {
                if !host(suffix) {
                    return Err("白名单域名后缀无效");
                }
                rules.push(format!("DOMAIN-SUFFIX,{suffix},DIRECT"));
            } else if host(s) {
                rules.push(format!("DOMAIN,{s},DIRECT"));
            } else {
                return Err("白名单只接受域名、+.域名、IPv4 或 IPv4 网段");
            }
        }
    }
    rules.extend(networks);
    Ok(rules)
}

fn build_output(
    rules: Vec<String>,
    udp: bool,
    proxies: Vec<Value>,
    providers: Value,
    groups: Vec<Value>,
) -> Result<Value, Error> {
    let bootstrap = "https://223.5.5.5/dns-query";
    Ok(json!({
        "mode":"rule", "allow-lan":true, "bind-address":"*", "ipv6":false,
        "find-process-mode":"off", "log-level":"silent",
        "external-controller-unix":"/var/run/resgw/control.sock",
        "redir-port":16471, "tproxy-port":if udp { 16472 } else { 0 },
        "profile":{"store-selected":false},
        // 仅使用本连接中的明文域名作分流依据。共享 IP 不继承其他域名的白名单。
        "sniffer":{"enable":true,"parse-pure-ip":true,"override-destination":false,
          "sniff":{"HTTP":{"ports":[80,8080,"8000-8090",8888],"override-destination":false},
                   "TLS":{"ports":[443,8443,9443],"override-destination":false},
                   "QUIC":{"ports":[443,8443],"override-destination":false}}},
        "dns":{
            "enable":true, "listen":":16473", "ipv6":false,
            "enhanced-mode":"normal",
            "use-hosts":false, "use-system-hosts":false,
            "default-nameserver":[bootstrap],"proxy-server-nameserver":[bootstrap],
            "direct-nameserver":["https://1.1.1.1/dns-query#Residential"],
            "nameserver":["https://1.1.1.1/dns-query#Residential"]
        },
        "proxies":proxies, "proxy-providers":providers, "proxy-groups":groups, "rules":rules
    }))
}

fn run() -> Result<(), Error> {
    #[cfg(unix)]
    match std::env::args().nth(1).as_deref() {
        Some("disable") => {
            let mut main = store::public_settings(&store::main_config(&store::system::connect()?)?);
            main["enabled"] = json!("0");
            return approval::change("settings", &json!({"data":main.to_string()}));
        }
        Some("migrate") => {
            store::system::migrate()?;
            return hops::init(&store::system::connect()?);
        }
        Some("settings") => {
            println!(
                "{}",
                store::public_settings(&store::main_config(&store::system::connect()?)?)
            );
            return Ok(());
        }
        Some("plan") => {
            let main = store::main_config(&store::system::connect()?)?;
            if main["enabled"] == "1" {
                devices::check_approval_limit(&main)?;
                println!("{}", devices::members(&main)?);
            }
            return Ok(());
        }
        Some("prepare") => {
            let data = store::snapshot(&mut store::system::connect()?)?;
            if data.main["enabled"] != "1"
                || devices::members(&data.main)? != std::env::args().nth(2).unwrap_or_default()
            {
                return Err("放行名单正在变更，请重新载入");
            }
            let oc = openclash::read(&status::addresses(&status::setting("network.lan.device")));
            return profiles::prepare(&data, &oc);
        }
        Some("check-relay") => return first_hop::check_running(),
        #[cfg(target_os = "linux")]
        Some("retention") => history::retention(),
        Some("launch") => return launch::run(&std::env::args().nth(2).unwrap_or_default()),
        Some("status") => {
            println!("{}", status::read()?);
            return Ok(());
        }
        Some("status-collector") => return status::collector(),
        Some("rpc") => {
            let mut line = String::new();
            io::stdin()
                .read_line(&mut line)
                .map_err(|_| "无法读取请求")?;
            let request: Value = serde_json::from_str(&line).unwrap_or_default();
            let action = std::env::args().nth(2).unwrap_or_default();
            #[cfg(target_os = "linux")]
            if action.starts_with("hop_") {
                println!("{}", hops::reply(&action, &request));
                return Ok(());
            }
            #[cfg(target_os = "linux")]
            if action == "history" {
                println!("{}", history::reply(&request));
                return Ok(());
            }
            let result = approval::change(&action, &request);
            println!("{}", json!({"ok":result.is_ok(),"error":result.err()}));
            return Ok(());
        }
        _ => {}
    }
    let data: Value =
        serde_json::from_reader(io::stdin().lock()).map_err(|_| "无法读取 UCI 配置")?;
    if std::env::args().nth(1).as_deref() == Some("devices") {
        println!("{}", devices::members(&data["values"]["main"])?);
        return Ok(());
    }
    #[cfg(unix)]
    let oc = openclash::read(&status::addresses(&status::setting("network.lan.device")));
    #[cfg(not(unix))]
    let oc = OpenClash::inspect(None, "");
    let output = build_config(&data["values"]["main"], &oc, first_hop::probe()?)?;
    serde_json::to_writer(io::stdout().lock(), &output).map_err(|_| "无法写入代理配置")
}

#[cfg(unix)]
mod status;

#[cfg(test)]
mod tests;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
