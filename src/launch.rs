//! 设备只接受返回真实地址的 DNS 配置，拒绝继续运行旧版运行目录中的临时地址配置。
use crate::Error;
use serde_json::Value;

fn check_dns(cfg: &Value) -> Result<(), Error> {
    if cfg["dns"]["enable"] != true
        || cfg["dns"]["enhanced-mode"] != "normal"
        || cfg["dns"]
            .as_object()
            .is_none_or(|dns| dns.keys().any(|key| key.starts_with("fake-ip")))
        || cfg["profile"]["store-fake-ip"] == true
    {
        return Err("设备 DNS 配置需要重新生成，已阻断旧配置");
    }
    Ok(())
}

#[cfg(unix)]
pub fn run(mac: &str) -> Result<(), Error> {
    let id = crate::devices::mac(mac).ok_or("错误的设备标识")?;
    let dir = format!("/var/run/resgw/{}", crate::profiles::key(&id));
    let cfg: Value = serde_json::from_slice(
        &std::fs::read(format!("{dir}/config.json")).map_err(|_| "无法读取设备配置")?,
    )
    .map_err(|_| "无效的设备配置")?;
    check_dns(&cfg)?;
    crate::first_hop::check_config(&cfg)?;
    crate::pool::launch(&dir, &id, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn old_dialer_configuration_cannot_be_reused() {
        let mut cfg = json!({"dns":{"enable":true,"enhanced-mode":"normal"}});
        check_dns(&cfg).unwrap();
        for mode in ["fake-ip", "redir-host", ""] {
            cfg["dns"]["enhanced-mode"] = json!(mode);
            assert!(check_dns(&cfg).is_err());
        }
        cfg["dns"]["enhanced-mode"] = json!("normal");
        cfg["dns"]["fake-ip-range"] = json!("198.18.0.1/16");
        assert!(check_dns(&cfg).is_err());
    }
    #[test]
    fn every_device_protocol_uses_the_same_real_dns() {
        for proto in ["socks5", "http", "https"] {
            let mut input = crate::tests::sample();
            input["protocol"] = json!(proto);
            let cfg = crate::build_config(
                &input,
                &crate::OpenClash::inspect(None, ""),
                crate::first_hop::fixture(),
            )
            .unwrap();
            check_dns(&cfg).unwrap();
            assert_eq!(
                cfg["dns"]["nameserver"],
                json!(["https://1.1.1.1/dns-query#Residential"])
            );
            assert!(!cfg.to_string().contains("fake-ip"));
        }
    }
}
