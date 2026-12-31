//! 仅在路由器内按来源和实际出站归类，不把连接明细、目标地址或域名送到 LuCI。
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

fn source(value: &Value) -> Option<IpAddr> {
    match value.as_str()?.parse::<IpAddr>().ok()? {
        IpAddr::V6(v) => Some(v.to_canonical()),
        ip => Some(ip),
    }
}

// IP 重复、租约交接时宁可暂不归属，也不把一台设备的连接算到另一台。
pub fn attach(clients: &mut [Value], active: &BTreeSet<String>, snapshot: &Value) -> bool {
    // Mihomo 在没有连接时会将空切片序列化为 null。
    let connections = match snapshot.get("connections") {
        Some(Value::Array(items)) => items.as_slice(),
        Some(Value::Null) => &[],
        _ => return false,
    };
    let mut owners = BTreeMap::new();
    let mut counts = vec![[0usize; 3]; clients.len()];
    let mut ambiguous = BTreeSet::new();
    for (i, c) in clients.iter().enumerate() {
        for ip in c["addresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(source)
        {
            if let Some(other) = owners.insert(ip, i) {
                ambiguous.extend([other, i]);
            }
        }
    }
    for conn in connections {
        let Some(ip) = source(&conn["metadata"]["sourceIP"]) else {
            continue;
        };
        let Some(&i) = owners.get(&ip) else { continue };
        let has = |tag: &str| {
            conn["chains"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == tag))
        };
        let path = if has("ViaAirport") || has("UDPViaAirport") {
            0
        } else if has("DIRECT") {
            1
        } else {
            // 旧版单跳或未识别的路径要在卡片上可见。
            2
        };
        counts[i][path] += 1;
    }
    for (i, c) in clients.iter_mut().enumerate() {
        if !c["mac"].as_str().is_some_and(|m| active.contains(m)) {
            continue;
        }
        if ambiguous.contains(&i) {
            c["ambiguous"] = json!(true);
        } else if c["ip"].is_string() {
            let [via, direct, unknown] = counts[i];
            c["flows"] = json!({"via":via,"direct":direct,"unknown":unknown});
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_actual_mixed_paths_without_returning_destinations() {
        let mut clients = vec![
            json!({"mac":"a","ip":"192.0.2.2","addresses":["192.0.2.2","192.0.2.3"]}),
            json!({"mac":"b","ip":"192.0.2.4","addresses":["192.0.2.4"]}),
            json!({"mac":"c","ip":"192.0.2.5","addresses":["192.0.2.5"]}),
        ];
        let snapshot = json!({"connections":[
            {"metadata":{"sourceIP":"192.0.2.2","host":"hidden.example"},"chains":["Home","Residential"]},
            {"metadata":{"sourceIP":"192.0.2.3"},"chains":["Residential","ViaAirport","OpenClash"]},
            {"metadata":{"sourceIP":"::ffff:192.0.2.3"},"chains":["DIRECT"]},
            {"metadata":{"sourceIP":"192.0.2.4"},"chains":["Other"]},
            {"metadata":{"sourceIP":"192.0.2.5"},"chains":["ViaAirport"]},
            {"metadata":{"sourceIP":"127.0.0.1"},"chains":["Home"]},
            {"metadata":{}}
        ]});
        let active = BTreeSet::from(["a".into(), "b".into()]);
        assert!(attach(&mut clients, &active, &snapshot));
        assert_eq!(clients[0]["flows"], json!({"via":1,"direct":1,"unknown":1}));
        assert_eq!(clients[1]["flows"]["unknown"], 1);
        assert!(clients[2]["flows"].is_null());
        assert!(!json!(clients).to_string().contains("hidden"));
    }

    #[test]
    fn reports_native_udp_routes_separately_from_unrelated_connections() {
        let mut clients = vec![json!({"mac":"a","ip":"192.0.2.2","addresses":["192.0.2.2"]})];
        let approved = BTreeSet::from(["a".into()]);
        let snapshot = json!({"connections":[
            {"metadata":{"sourceIP":"192.0.2.2","network":"udp"},"chains":["UDPHome","ResidentialUDP"]},
            {"metadata":{"sourceIP":"192.0.2.2","network":"udp"},"chains":["OpenClash","UDPViaAirport","ResidentialUDP"]},
            {"metadata":{"sourceIP":"192.0.2.2","network":"udp"},"chains":["ResidentialUDP"]},
            {"metadata":{"sourceIP":"192.0.2.9","network":"udp"},"chains":["UDPHome"]}
        ]});
        assert!(attach(&mut clients, &approved, &snapshot));
        assert_eq!(clients[0]["flows"], json!({"via":1,"direct":0,"unknown":2}));
    }

    #[test]
    fn distinguishes_idle_missing_and_ambiguous_sources() {
        let mut clients = vec![
            json!({"mac":"a","ip":"192.0.2.4","addresses":["192.0.2.4"]}),
            json!({"mac":"b","ip":"192.0.2.4","addresses":["192.0.2.4"]}),
            json!({"mac":"c","ip":"192.0.2.6","addresses":["192.0.2.6"]}),
        ];
        let active = BTreeSet::from(["a".into(), "b".into(), "c".into()]);
        assert!(!attach(&mut clients, &active, &Value::Null));
        assert!(clients[2]["flows"].is_null());
        assert!(attach(&mut clients, &active, &json!({"connections":null})));
        assert_eq!(clients[2]["flows"]["unknown"], 0);
        assert!(attach(&mut clients, &active, &json!({"connections":[]})));
        for c in &clients[0..2] {
            assert!(c["flows"].is_null());
            assert_eq!(c["ambiguous"], true);
        }
        assert_eq!(clients[2]["flows"]["via"], 0);
    }
}
