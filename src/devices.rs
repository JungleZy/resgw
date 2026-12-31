use crate::Error;
use serde_json::Value;
use std::collections::BTreeSet;

pub const MAX_APPROVED: usize = 128;

fn approved_set(main: &Value) -> Result<BTreeSet<String>, Error> {
    let main = main.as_object().ok_or("无法读取设备放行配置")?;
    let Some(list) = main.get("devices") else {
        return Ok(BTreeSet::new());
    };
    let mut approved = BTreeSet::new();
    for item in list.as_array().ok_or("设备放行项应为列表")? {
        approved.insert(item.as_str().and_then(mac).ok_or("设备 MAC 地址无效")?);
    }
    Ok(approved)
}

pub fn check_approval_limit(main: &Value) -> Result<(), Error> {
    if approved_set(main)?.len() > MAX_APPROVED {
        return Err("已放行设备超过 128 台，请先取消部分设备");
    }
    Ok(())
}

// 只把规范化后的单播以太网地址交给 nft，不接受前缀、范围或通配符。
pub fn mac(s: &str) -> Option<String> {
    if s.len() != 17
        || !s.bytes().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                c == b':'
            } else {
                c.is_ascii_hexdigit()
            }
        })
        || s == "00:00:00:00:00:00"
        || u8::from_str_radix(&s[..2], 16).ok()? & 1 != 0
    {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

pub fn members(main: &Value) -> Result<String, Error> {
    Ok(approved_set(main)?
        .into_iter()
        .collect::<Vec<_>>()
        .join(", "))
}

#[cfg(any(unix, test))]
pub mod discovery {
    use super::mac;
    use serde_json::{Value, json};
    use std::{
        collections::{BTreeMap, BTreeSet},
        net::{IpAddr, Ipv4Addr},
    };

    pub fn active(set: &str) -> BTreeSet<String> {
        set.split(|c: char| !c.is_ascii_hexdigit() && c != ':')
            .filter_map(mac)
            .collect()
    }

    #[derive(Default)]
    struct Client {
        name: String,
        addresses: BTreeSet<IpAddr>,
        neighbor: bool,
        recent: bool,
        learned: bool,
    }

    // 只读指定 LAN 的邻居。dnsmasq 租约可能包含访客网，先按 LAN 网段过滤。
    pub fn clients(neighbors: &str, addrs: &str, leases: &str, fdb: &[u8], now: u64) -> Vec<Value> {
        let mut clients = BTreeMap::<String, Client>::new();
        // Linux brforward 的 __fdb_entry 为 16 字节，跳过本桥端口、广播和组播。
        for row in fdb.as_chunks::<16>().0 {
            if row[7] == 0 && row[..6] != [0; 6] && row[0] & 1 == 0 {
                let id = row[..6]
                    .iter()
                    .map(|n| format!("{n:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
                clients.entry(id).or_default().learned = true;
            }
        }
        for row in neighbors.lines() {
            let mut fields = row.split_whitespace();
            let Some(ip) = fields.next().and_then(|v| v.parse::<IpAddr>().ok()) else {
                continue;
            };
            if fields.find(|&key| key == "lladdr").is_none() {
                continue;
            }
            let Some(id) = fields.next().and_then(mac) else {
                continue;
            };
            let recent = fields
                .clone()
                .any(|s| matches!(s, "REACHABLE" | "DELAY" | "PROBE"));
            if fields.any(|s| matches!(s, "FAILED" | "INCOMPLETE" | "NOARP")) {
                continue;
            }
            let device = clients.entry(id).or_default();
            device.neighbor = true;
            device.recent |= recent;
            device.addresses.insert(ip);
        }
        let nets: Vec<_> = addrs
            .lines()
            .filter_map(|row| {
                let (ip, bits) = row
                    .split_once(" inet ")?
                    .1
                    .split_whitespace()
                    .next()?
                    .split_once('/')?;
                let mask = u32::MAX.checked_shl(32u32.checked_sub(bits.parse().ok()?)?)?;
                Some((u32::from(ip.parse::<Ipv4Addr>().ok()?) & mask, mask))
            })
            .collect();
        for row in leases.lines() {
            let mut fields = row.split_whitespace();
            let Some(expiry) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            if expiry != 0 && expiry <= now {
                continue;
            }
            let Some(id) = fields.next().and_then(mac) else {
                continue;
            };
            let Some(ip) = fields.next().and_then(|v| v.parse::<Ipv4Addr>().ok()) else {
                continue;
            };
            if !nets.iter().any(|(net, mask)| u32::from(ip) & mask == *net) {
                continue;
            }
            let device = clients.entry(id).or_default();
            if !device.addresses.iter().any(IpAddr::is_ipv4) {
                device.addresses.insert(IpAddr::V4(ip));
            }
            if let Some(name) = fields.next().filter(|&name| name != "*") {
                device.name = name.chars().take(128).collect();
            }
        }
        clients
            .into_iter()
            .map(|(id, device)| {
                json!({
                    "mac": id, "name": device.name, "neighbor": device.neighbor,
                    "ip": device.addresses.first(), "addresses": device.addresses,
                    "presence": if device.recent { "online" } else if device.learned { "bridge" }
                        else if device.neighbor { "stale" } else { "lease" }
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn no_implicit_approvals_or_wildcards() {
        assert_eq!(members(&json!({"enabled":"1"})).unwrap(), "");
        assert_eq!(members(&json!({"devices":[]})).unwrap(), "");
        assert!(members(&json!(null)).is_err());
        for bad in [
            "*",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:02:03:04:05:06",
            "10.0.0.1",
            "02:ab:00:00:00:01\n}",
            "02:ab:00:00:00",
            "00:11:22:33:44:xx",
        ] {
            assert!(members(&json!({"devices":[bad]})).is_err());
        }
        let list = json!({"devices":["02:AB:00:00:00:01","02:ab:00:00:00:01","02:ab:00:00:00:02"]});
        let rendered = members(&list).unwrap();
        assert_eq!(rendered, "02:ab:00:00:00:01, 02:ab:00:00:00:02");
        assert_eq!(
            discovery::active(&format!("elements = {{ {rendered} }}")).len(),
            2
        );
    }

    #[test]
    fn discovery_merges_by_mac_and_filters_other_subnets() {
        let neighbors = "192.0.2.32 lladdr 02:ab:00:00:00:01 ref 1 REACHABLE\n\
            fe80::1234 lladdr 02:AB:00:00:00:01 STALE\n\
            192.0.2.33 lladdr 02:ab:00:00:00:02 FAILED";
        let addrs = "6: br-lan inet 192.0.2.1/24 brd 192.0.2.255";
        let leases = "99 02:AB:00:00:00:01 192.0.2.31 workstation *\n\
            15 02:ab:00:00:00:02 192.0.2.33 expired *\n\
            99 02:ab:00:00:00:03 198.51.100.33 guest *\n\
            0 02:ab:00:00:00:04 192.0.2.34 * *";
        let found = discovery::clients(neighbors, addrs, leases, &[], 20);
        assert_eq!(
            found,
            vec![
                json!({"name":"workstation","mac":"02:ab:00:00:00:01","ip":"192.0.2.32","addresses":["192.0.2.32","fe80::1234"],"presence":"online","neighbor":true}),
                json!({"name":"","mac":"02:ab:00:00:00:04","ip":"192.0.2.34","addresses":["192.0.2.34"],"presence":"lease","neighbor":false})
            ]
        );
    }

    #[test]
    fn bridge_filters_local_and_multicast_and_keeps_no_ip_peers() {
        let mut data = vec![];
        for (first, last, local) in [(2, 1, 0), (2, 2, 1), (1, 3, 0), (2, 4, 0)] {
            data.extend([first, 0, 0, 0, 0, last, 1, local, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        let found = discovery::clients("fe80::1 lladdr 02:00:00:00:00:04 STALE", "", "", &data, 0);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["presence"], "bridge");
        assert_eq!(found[0]["mac"], "02:00:00:00:00:01");
        assert!(found[0]["ip"].is_null());
        assert_eq!(found[1]["ip"], "fe80::1");
    }
}
