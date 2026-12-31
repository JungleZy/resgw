//! 设备备注不占用代理槽位。始终按完整 MAC 关联，DHCP 名称只用于显示。
use crate::{Error, devices, text};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub type Book = BTreeMap<String, Value>;
pub const KINDS: &[&str] = &[
    "电脑",
    "手机",
    "平板",
    "苹果设备",
    "安卓设备",
    "电视",
    "机顶盒",
    "游戏机",
    "音箱",
    "手表",
    "打印机",
    "摄像头",
    "路由器",
    "NAS",
    "智能家居",
    "其他设备",
];

fn entry(input: &Value) -> Result<Option<Value>, Error> {
    let value = input["note"].as_str().ok_or("请填写设备备注，留空可清除")?;
    let kind = input["kind"].as_str().ok_or("请选择设备类型")?;
    if !kind.is_empty() && !KINDS.contains(&kind) {
        return Err("不支持该设备类型");
    }
    if value.chars().any(|c| {
        c.is_control()
            || matches!(c,
        '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}' | '\u{feff}')
    }) {
        return Err("备注不能包含换行、控制符或隐形方向符");
    }
    let note = value.trim();
    if note.chars().count() > 48 {
        return Err("设备备注最多 48 个字符");
    }
    Ok((!note.is_empty() || !kind.is_empty()).then(|| json!({"note":note,"kind":kind})))
}

pub fn parse(bytes: &[u8]) -> Result<Book, Error> {
    let bad = "设备备注文件格式异常，原文件已保留";
    let book: Book = serde_json::from_slice(bytes).map_err(|_| bad)?;
    validate(&book)?;
    Ok(book)
}

pub fn validate(book: &Book) -> Result<(), Error> {
    let bad = "设备备注格式异常，请核对备份";
    for (mac, v) in book {
        if devices::mac(mac).as_ref() != Some(mac) || entry(v).ok().flatten().as_ref() != Some(v) {
            return Err(bad);
        }
    }
    Ok(())
}

fn update(book: &mut Book, id: &str, input: &Value, known: bool) -> Result<bool, Error> {
    let id = devices::mac(id).ok_or("无效的设备 MAC 地址")?;
    if !book.contains_key(&id) && !known {
        return Err("设备已不在列表，请刷新后重试");
    }
    match entry(input)? {
        Some(value) if book.get(&id) == Some(&value) => Ok(false),
        Some(value) => {
            book.insert(id, value);
            Ok(true)
        }
        None => Ok(book.remove(&id).is_some()),
    }
}

#[cfg(unix)]
pub fn save(
    db: &rusqlite::Connection,
    mut data: crate::store::Snapshot,
    id: &str,
    request: &Value,
) -> Result<(), Error> {
    use crate::status;
    let lan = status::setting("network.lan.device");
    let known = data.notes.contains_key(id)
        || !data.profiles[id].is_null()
        || devices::discovery::active(&devices::members(&data.main)?).contains(id)
        || status::active_devices().contains(id)
        || status::clients(&lan, &status::addresses(&lan))
            .iter()
            .any(|d| d["mac"] == id);
    if update(&mut data.notes, id, request, known)? {
        crate::store::put_note(db, id, data.notes.get(id))?;
    }
    Ok(())
}

// 仅使用原主机名里明确的设备标识，不从用户备注推断机型。
fn guess(host: &str) -> &'static str {
    let name = host.to_ascii_lowercase();
    let prefix = name.split(['-', '_', ' ', '.']).next().unwrap_or("");
    match prefix {
        "iphone" => "手机",
        "ipad" => "平板",
        "macbook" | "macbookpro" | "macbookair" | "macmini" | "imac" | "macpro" | "desktop"
        | "laptop" | "thinkpad" => "电脑",
        "android" => "安卓设备",
        "appletv" => "机顶盒",
        "applewatch" => "手表",
        "printer" => "打印机",
        "router" | "openwrt" | "immortalwrt" => "路由器",
        "nas" | "diskstation" => "NAS",
        _ => "",
    }
}

fn suffix(mac: &str) -> String {
    mac.replace(':', "")
        .chars()
        .skip(8)
        .collect::<String>()
        .to_ascii_uppercase()
}

/// 对整个设备集合判重，搜索、切换筛选和轮询不会改变同一行的称呼。
pub fn display<'a>(
    book: &'a Book,
    clients: &'a [Value],
    saved: impl Iterator<Item = &'a str>,
) -> Book {
    let mut hosts = BTreeMap::new();
    for mac in saved.chain(book.keys().map(String::as_str)) {
        hosts.insert(mac, "");
    }
    for c in clients {
        hosts.insert(text(c, "mac"), text(c, "name"));
    }
    let mut result = Book::new();
    let mut counts = BTreeMap::new();
    let mut typed = BTreeMap::new();
    for (mac, host) in hosts {
        let stored = book.get(mac).unwrap_or(&Value::Null);
        let note = text(stored, "note");
        let kind = text(stored, "kind");
        let base = if !note.is_empty() {
            note.to_owned()
        } else if !host.trim().is_empty() {
            host.trim().to_owned()
        } else {
            format!("设备 {}", suffix(mac))
        };
        let inferred = guess(host);
        let label = if kind.is_empty() { inferred } else { kind };
        let key = base.to_lowercase();
        *counts.entry(key.clone()).or_insert(0usize) += 1;
        *typed.entry((key, label.to_owned())).or_insert(0usize) += 1;
        result.insert(
            mac.to_owned(),
            json!({
                "display":base, "note":note, "kind":kind, "inferred":inferred
            }),
        );
    }
    let mut used = std::collections::BTreeSet::new();
    for (mac, info) in &mut result {
        let mut title = text(info, "display").to_owned();
        let key = title.to_lowercase();
        if counts[&key] > 1 {
            let mut kind = text(info, "kind");
            if kind.is_empty() {
                kind = text(info, "inferred");
            }
            if kind.is_empty() {
                title.push_str(&format!("（设备 {}）", suffix(mac)));
            } else if typed[&(key, kind.to_owned())] > 1 {
                title.push_str(&format!("（{kind} · {}）", suffix(mac)));
            } else {
                title.push_str(&format!("（{kind}）"));
            }
        }
        // 末四位也可能重复，或用户恰好填写了拼接后的名称。
        while !used.insert(title.to_lowercase()) {
            title.push_str(&format!(" [{}]", mac.to_ascii_uppercase()));
        }
        info["display"] = Value::String(title);
    }
    result
}

#[cfg(test)]
mod tests;
