use crate::devices;
use crate::{Error, OpenClash, build_config, text};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[cfg(unix)]
pub fn write_private(path: &str, data: &str) -> Result<(), Error> {
    use std::{fs::File, io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "无法打开设备配置")?;
    file.write_all(data.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| "无法保存设备配置")
}

pub const FIELDS: [&str; 6] = ["protocol", "server", "port", "username", "password", "udp"];

pub fn validate(data: &Value) -> Result<(), Error> {
    let mut slots = BTreeSet::new();
    for (id, p) in data.as_object().ok_or("设备配置必须为对象")? {
        if devices::mac(id).as_ref() != Some(id) || !slots.insert(port(p)?) {
            return Err("设备标识或端口分配异常");
        }
    }
    Ok(())
}

pub fn key(id: &str) -> String {
    format!("d{}", id.replace(':', ""))
}

fn port(p: &Value) -> Result<u64, Error> {
    p["slot"]
        .as_u64()
        .filter(|&n| n < 256)
        .map(|n| 16471 + 3 * n)
        .ok_or("设备端口编号异常")
}

pub fn summary(p: &Value) -> Value {
    if text(p, "server").is_empty() {
        return Value::Null;
    }
    json!({"protocol":p["protocol"],"server":p["server"],"port":p["port"],
        "auth":!text(p,"username").is_empty(),"udp":p["protocol"]=="socks5" && p["udp"]=="1"})
}

pub fn edit(profiles: &Value, id: &str, input: &Value) -> Result<Value, Error> {
    let old = &profiles[id];
    let slot = (0..256).find(|i| {
        !profiles
            .as_object()
            .unwrap()
            .iter()
            .any(|(k, v)| k != id && v["slot"] == *i)
    });
    let mut p = json!({"slot":old["slot"].as_u64().or(slot).ok_or("没有可用的设备端口")?});
    if input.get("import").is_some() {
        return Err("请单独填写该设备的住宅代理");
    }
    for field in FIELDS {
        p[field] = json!(text(input, field));
    }
    if input["keep"] == true {
        if old.is_null()
            || ["protocol", "server", "port"]
                .iter()
                .any(|key| p[*key] != old[*key])
        {
            return Err("更换代理地址、协议或端口后请重新填写账号密码");
        }
        for field in ["username", "password"] {
            p[field] = old[field].clone();
        }
    }
    if p["protocol"] != "socks5" || p["udp"] != "1" {
        p["udp"] = json!("0");
    }
    crate::residential_proxy(&p)?;
    Ok(p)
}

// 配置由每台设备的六个住宅字段和全局首跳、白名单组合。绝不使用旧的全局住宅参数兜底。
pub fn render(
    main: &Value,
    p: &Value,
    id: &str,
    oc: &OpenClash,
    first: crate::first_hop::Entry,
) -> Result<(Value, u64), Error> {
    let base = port(p)?;
    let mut opts = main.clone();
    for field in FIELDS {
        opts[field] = p[field].clone();
    }
    let mut cfg = build_config(&opts, oc, first)?;
    cfg["redir-port"] = json!(base);
    if cfg["tproxy-port"] != 0 {
        cfg["tproxy-port"] = json!(base + 1);
    }
    cfg["dns"]["listen"] = json!(format!(":{}", base + 2));
    cfg["external-controller-unix"] = json!(format!("/var/run/resgw/{}/control.sock", key(id)));
    Ok((cfg, base))
}

// 只生成规范化的 IPv4 地址和端口，防火墙无需读取含密码的设备配置。
fn endpoint(p: &Value) -> Option<(std::net::Ipv4Addr, u16)> {
    let server = text(p, "server")
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .ok()?;
    let port = text(p, "port").parse::<u16>().ok()?;
    (!server.is_loopback() && !server.is_unspecified() && port > 0).then_some((server, port))
}

#[cfg(unix)]
pub fn prepare(data: &crate::store::Snapshot, oc: &OpenClash) -> Result<(), Error> {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let main = &data.main;
    let profiles = &data.profiles;
    let first = crate::first_hop::probe();
    let mut endpoints = BTreeSet::new();
    for id in devices::discovery::active(&devices::members(main)?) {
        let k = key(&id);
        let folder = format!("/var/run/resgw/{k}");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&folder)
            .map_err(|_| "无法创建设备运行目录")?;
        let profile = &profiles[&id];
        if let Some(pair) = endpoint(profile) {
            endpoints.insert(pair);
        }
        let result = if profile.is_null() {
            Err("请先配置这台设备的住宅代理")
        } else {
            first.and_then(|relay| render(main, profile, &id, oc, relay))
        };
        match result {
            Err(msg) => {
                fs::write(format!("{folder}/error"), msg).map_err(|_| "无法记录设备配置错误")?;
                println!("{k} {id} 0 0");
            }
            Ok((cfg, base)) => {
                fs::write(format!("{folder}/new.json"), cfg.to_string())
                    .map_err(|_| "无法写入设备运行配置")?;
                println!("{k} {id} {base} {}", u8::from(cfg["tproxy-port"] != 0));
            }
        }
    }
    let addresses = endpoints
        .iter()
        .map(|(ip, port)| format!("{ip} {port}\n"))
        .collect::<String>();
    write_private("/var/run/resgw/endpoints.new", &addresses)?;
    fs::rename("/var/run/resgw/endpoints.new", "/var/run/resgw/endpoints")
        .map_err(|_| "无法保存住宅端点保护清单")
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "02:ab:00:00:00:01";
    const B: &str = "02:ab:00:00:00:02";
    #[test]
    fn guard_list_only_contains_literal_addresses_and_valid_ports() {
        let mut p = json!({"server":" 192.0.2.1 ","port":"1080","password":"private"});
        assert_eq!(endpoint(&p), Some(("192.0.2.1".parse().unwrap(), 1080)));
        for s in ["0.0.0.0", "127.0.0.1", "home.example", "192.0.2.1\naccept"] {
            p["server"] = json!(s);
            assert!(endpoint(&p).is_none());
        }
        p["server"] = json!("192.0.2.1");
        for s in ["0", "65536", "1080;accept"] {
            p["port"] = json!(s);
            assert!(endpoint(&p).is_none());
        }
    }
    #[test]
    fn separate_credentials_ports_dns_and_controls() {
        let main = crate::tests::sample();
        let mut list = json!({});
        let oc = OpenClash::inspect(None, "");
        assert!(edit(&list, A, &json!({"import":true})).is_err());
        list[A] = edit(&list, A, &main).unwrap();
        list[B] = edit(
            &list,
            B,
            &json!({"protocol":"http","port":"8080","server":"second.example.org"}),
        )
        .unwrap();
        let (a, _) = render(&main, &list[A], A, &oc, crate::first_hop::fixture()).unwrap();
        let (b, _) = render(&main, &list[B], B, &oc, crate::first_hop::fixture()).unwrap();
        for field in ["redir-port", "external-controller-unix"] {
            assert_ne!(a[field], b[field]);
        }
        assert_ne!(a["dns"]["listen"], b["dns"]["listen"]);
        assert_eq!(b["tproxy-port"], 0);
        assert_eq!(b["proxies"][0]["server"], "second.example.org");
        assert!(b["proxies"][0].get("password").is_none());
        assert!(b["proxies"][0].get("username").is_none());
        assert_eq!(a["proxies"][0]["username"], "account");
        assert!(render(&main, &Value::Null, A, &oc, crate::first_hop::fixture()).is_err());
        assert!(summary(&list[A]).get("password").is_none());
        assert!(summary(&list[A]).get("username").is_none());
        let mut request = list[A].clone();
        request["keep"] = json!(true);
        request["server"] = json!("changed.example.org");
        assert!(edit(&list, A, &request).is_err());
    }
}
