//! 住宅专用节点。0 始终表示原 OpenClash 专用入口。管理操作只写网关库。
use crate::{Error, text};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
mod local;
#[cfg(target_os = "linux")]
pub use local::{active, attach_vps, reply};

const DB: Error = "无法读取住宅首跳配置，请核对网关数据库";
const STALE: Error = "节点列表已变化，请刷新后重试";
const INVALID: Error = "节点不存在或参数无效";
pub fn init(db: &Connection) -> Result<(), Error> {
    db.execute_batch("BEGIN IMMEDIATE;
 CREATE TABLE IF NOT EXISTS hop_nodes(id INTEGER PRIMARY KEY AUTOINCREMENT, cfg TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS hop_state(id INTEGER PRIMARY KEY CHECK(id=1),active INTEGER NOT NULL,rev INTEGER NOT NULL,generation INTEGER NOT NULL);
 INSERT OR IGNORE INTO hop_state VALUES(1,0,1,0);COMMIT;").map_err(|_|DB)
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct State {
    id: i64,
    rev: i64,
    generation: i64,
}
fn state(db: &Connection) -> Result<State, Error> {
    db.query_row(
        "SELECT active,rev,generation FROM hop_state WHERE id=1",
        [],
        |r| {
            Ok(State {
                id: r.get(0)?,
                rev: r.get(1)?,
                generation: r.get(2)?,
            })
        },
    )
    .map_err(|_| DB)
}
fn get(db: &Connection, id: i64) -> Result<Value, Error> {
    let cfg: String = db
        .query_row("SELECT cfg FROM hop_nodes WHERE id=?1", [id], |r| r.get(0))
        .map_err(|_| INVALID)?;
    normalize(&serde_json::from_str(&cfg).map_err(|_| DB)?, &Value::Null)
}
fn summary(id: i64, v: &Value) -> Value {
    json!({"id":id,"name":v["name"],"server":v["server"],"port":v["port"],"kind":v["kind"],
 "cipher":v["cipher"],"sni":v["sni"],"udp":v["udp"],"uot":v["uot"],"auth":!text(v,"password").is_empty()})
}

fn normalize(v: &Value, old: &Value) -> Result<Value, Error> {
    let name = text(v, "name").trim();
    if name.is_empty()
        || name.len() > 72
        || name
            .chars()
            .any(|c| c.is_control() || "@/?#\\<>".contains(c))
        || matches!(
            name.to_ascii_uppercase().as_str(),
            "DIRECT" | "PASS" | "REJECT" | "GLOBAL" | "RESGW-AUTO" | "OPENCLASH" | "RESIDENTIAL"
        )
    {
        return Err("请输入有效的节点名称，最长 72 字节");
    }
    let host = text(v, "server").trim();
    let ip = host
        .parse::<Ipv4Addr>()
        .map_err(|_| "请填写 VPS 的公网 IPv4 地址")?;
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.octets()[0] == 0
        || ip.octets()[0] >= 224
        || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        || (ip.octets()[0] == 198 && matches!(ip.octets()[1], 18 | 19))
    {
        return Err("VPS 不能使用本机、内网或保留地址");
    }
    let port = v["port"]
        .as_u64()
        .filter(|x| (1..=65535).contains(x))
        .ok_or("端口应在 1 到 65535 之间")?;
    let kind = text(v, "kind");
    let mut password = text(v, "password");
    let cipher = if kind == "ss" { text(v, "cipher") } else { "" };
    let sni = if kind == "trojan" {
        text(v, "sni").trim()
    } else {
        ""
    };
    if password.is_empty() && v["keep"] == true {
        if old["server"] != host
            || old["kind"] != kind
            || old["cipher"] != cipher
            || old["port"] != port
            || old["sni"] != sni
        {
            return Err("连接地址、协议或加密参数已修改，请重新输入密码");
        }
        password = text(old, "password");
    }
    if password.is_empty() || password.len() > 256 || password.chars().any(char::is_control) {
        return Err("请输入有效的 VPS 密码或密钥");
    }
    if kind == "ss" {
        let len = match cipher {
            "2022-blake3-aes-128-gcm" => 24,
            "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 44,
            "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" => 0,
            _ => return Err("不支持的 Shadowsocks 加密方式"),
        };
        if len != 0 {
            let suffix = if len == 24 { "==" } else { "=" };
            if password.len() != len
                || password.strip_suffix(suffix).is_none_or(|s| {
                    !s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                })
            {
                return Err("请核对 Shadowsocks 2022 的 Base64 密钥长度和格式");
            }
        }
    } else if kind != "trojan" || !crate::host(sni) {
        return Err("Trojan 需要填写证书对应的 SNI 域名");
    }
    let udp = v["udp"] == true;
    Ok(
        json!({"name":name,"server":host,"port":port,"kind":kind,"cipher":cipher,"sni":sni,
 "password":password,"udp":udp,"uot":udp&&kind=="ss"&&v["uot"]==true}),
    )
}

fn proxy(cfg: &Value) -> Value {
    let mut node = json!({"name":"ResGW-Managed","type":cfg["kind"],"server":cfg["server"],"port":cfg["port"],
                     "udp":cfg["udp"],"password":cfg["password"]});
    if cfg["kind"] == "ss" {
        node["cipher"] = cfg["cipher"].clone();
        if cfg["uot"] == true {
            node["udp-over-tcp"] = json!(true);
            node["udp-over-tcp-version"] = json!(2);
        }
    } else {
        node["sni"] = cfg["sni"].clone();
        node["skip-cert-verify"] = json!(false);
    }
    node
}

fn list(db: &Connection) -> Result<Vec<Value>, Error> {
    let mut stmt = db
        .prepare("SELECT id FROM hop_nodes ORDER BY id")
        .map_err(|_| DB)?;
    let mut out = Vec::new();
    for r in stmt
        .query_map([], |row| row.get::<_, i64>(0))
        .map_err(|_| DB)?
    {
        let id = r.map_err(|_| DB)?;
        out.push(summary(id, &get(db, id)?));
    }
    Ok(out)
}

// 只有切换动作才更新 generation，新增与修改备用节点不能重启运行中的核心。
fn change(
    db: &mut Connection,
    expected: State,
    op: &str,
    id: i64,
    cfg: &Value,
) -> Result<i64, Error> {
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| DB)?;
    if state(&tx)? != expected {
        return Err(STALE);
    }
    if id != 0 {
        get(&tx, id)?;
    }
    let mut result = id;
    match op {
        "save" => {
            let entry = normalize(cfg, &Value::Null)?;
            let nodes = list(&tx)?;
            if id == 0 && nodes.len() >= 48 {
                return Err("最多保留 48 个专用节点");
            }
            if nodes.iter().any(|n| {
                n["id"] != id && text(n, "name").eq_ignore_ascii_case(text(&entry, "name"))
            }) {
                return Err("该名称已被使用，请更换名称");
            }
            if id == 0 {
                tx.execute("INSERT INTO hop_nodes(cfg) VALUES(?1)", [entry.to_string()])
                    .map_err(|_| DB)?;
                result = tx.last_insert_rowid();
            } else {
                tx.execute(
                    "UPDATE hop_nodes SET cfg=?1 WHERE id=?2",
                    params![entry.to_string(), id],
                )
                .map_err(|_| DB)?;
                if id == expected.id {
                    tx.execute(
                        "UPDATE hop_state SET generation=generation+1 WHERE id=1",
                        [],
                    )
                    .map_err(|_| DB)?;
                }
            }
        }
        "remove" if id > 0 && id != expected.id => {
            tx.execute("DELETE FROM hop_nodes WHERE id=?1", [id])
                .map_err(|_| DB)?;
        }
        "switch" => {
            tx.execute(
                "UPDATE hop_state SET active=?1,generation=generation+1 WHERE id=1",
                [id],
            )
            .map_err(|_| DB)?;
        }
        _ => return Err("原始入口和当前使用的节点不能删除"),
    }
    tx.execute("UPDATE hop_state SET rev=rev+1 WHERE id=1", [])
        .map_err(|_| DB)?;
    tx.commit().map_err(|_| DB)?;
    Ok(result)
}

#[cfg(test)]
mod tests;
