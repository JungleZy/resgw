//! SQLite 是持久配置的唯一读写源。设备操作只更新对应的行。
//! 状态读取使用同一事务，网络、ubus 和核心控制请求均在事务外执行。
use crate::{Error, devices, notes, profiles, text};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

#[cfg(unix)]
pub mod system;
#[cfg(test)]
mod tests;

const BAD: Error = "住宅网关数据库异常，请核对文件及备份";
const WRITE: Error = "数据库写入失败，请检查权限和剩余空间";
const STALE: Error = "网关设置已被更新，请刷新后重新编辑";
const FIELDS: [&str; 7] = [
    "enabled",
    "relay",
    "oc_port",
    "oc_user",
    "oc_password",
    "subscription",
    "filter",
];

trait Sql<T> {
    fn checked(self) -> Result<T, Error>;
}
impl<T> Sql<T> for rusqlite::Result<T> {
    fn checked(self) -> Result<T, Error> {
        self.map_err(|err| match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                "数据库正在写入，请稍后重试"
            }
            Some(
                rusqlite::ErrorCode::DiskFull
                | rusqlite::ErrorCode::ReadOnly
                | rusqlite::ErrorCode::SystemIoFailure,
            ) => WRITE,
            _ => BAD,
        })
    }
}

#[derive(Debug, PartialEq)]
pub struct Snapshot {
    pub main: Value,
    pub profiles: Value,
    pub notes: notes::Book,
}

pub fn open(path: &Path) -> Result<Connection, Error> {
    // 不带 CREATE。丢失数据库时严禁用默认空名单继续工作。
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .checked()?;
    db.busy_timeout(Duration::from_secs(3)).checked()?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;",
    )
    .checked()?;
    if db
        .pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
        .checked()?
        != 1
    {
        return Err(BAD);
    }
    Ok(db)
}

fn strings(db: &Connection, sql: &str) -> Result<Vec<String>, Error> {
    db.prepare(sql)
        .checked()?
        .query_map([], |r| r.get(0))
        .checked()?
        .collect::<rusqlite::Result<_>>()
        .checked()
}

pub fn main_config(db: &Connection) -> Result<Value, Error> {
    let mut main=db.query_row("SELECT enabled,relay,oc_port,oc_user,oc_password,subscription,filter,revision FROM gateway WHERE id=1",[],|r|{
        let mut main=json!({"revision":r.get::<_,i64>(7)?});
        for (i,field) in FIELDS.iter().enumerate(){main[*field]=Value::String(r.get(i)?);}
        Ok(main)
    }).checked()?;
    main["bypass"] = json!(strings(db, "SELECT rule FROM bypass ORDER BY position")?);
    main["devices"] = json!(strings(db, "SELECT mac FROM approvals ORDER BY mac")?);
    devices::members(&main)?;
    Ok(main)
}

pub fn snapshot(db: &mut Connection) -> Result<Snapshot, Error> {
    let tx = db.transaction().checked()?;
    let main = main_config(&tx)?;
    let mut book = notes::Book::new();
    let mut list = json!({});
    {
        let mut stmt = tx.prepare("SELECT mac,note,kind FROM notes").checked()?;
        let mut rows = stmt.query([]).checked()?;
        while let Some(r) = rows.next().checked()? {
            let mac: String = r.get(0).checked()?;
            book.insert(mac,json!({"note":r.get::<_,String>(1).checked()?,"kind":r.get::<_,String>(2).checked()?}));
        }
    }
    {
        let mut stmt = tx
            .prepare("SELECT mac,slot,protocol,server,port,username,password,udp FROM profiles")
            .checked()?;
        let mut rows = stmt.query([]).checked()?;
        while let Some(r) = rows.next().checked()? {
            let mac: String = r.get(0).checked()?;
            let mut p = json!({"slot":r.get::<_,u32>(1).checked()?});
            for (i, key) in profiles::FIELDS.iter().enumerate() {
                p[*key] = Value::String(r.get(i + 2).checked()?);
            }
            list[mac] = p;
        }
    }
    tx.commit().checked()?;
    notes::validate(&book)?;
    profiles::validate(&list)?;
    Ok(Snapshot {
        main,
        profiles: list,
        notes: book,
    })
}

fn validate_mac(mac: &str) -> Result<(), Error> {
    if devices::mac(mac).as_deref() != Some(mac) {
        return Err("设备 MAC 地址无效");
    }
    Ok(())
}

pub fn put_note(db: &Connection, mac: &str, p: Option<&Value>) -> Result<(), Error> {
    validate_mac(mac)?;
    if let Some(p) = p {
        db.execute("INSERT INTO notes VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET note=excluded.note,kind=excluded.kind",
          params![mac,text(p,"note"),text(p,"kind")]).checked()?;
    } else {
        db.execute("DELETE FROM notes WHERE mac=?1", [mac])
            .checked()?;
    }
    Ok(())
}

pub fn put_profile(db: &Connection, mac: &str, p: Option<&Value>) -> Result<(), Error> {
    validate_mac(mac)?;
    if let Some(p) = p {
        db.execute("INSERT INTO profiles VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(mac) DO UPDATE SET slot=excluded.slot,protocol=excluded.protocol,server=excluded.server,port=excluded.port,
         username=excluded.username,password=excluded.password,udp=excluded.udp",
        params![
            mac, p["slot"].as_i64(), text(p,"protocol"), text(p,"server"),
            text(p,"port"), text(p,"username"), text(p,"password"), text(p,"udp")
        ],
        ).checked()?;
    } else {
        db.execute("DELETE FROM profiles WHERE mac=?1", [mac])
            .checked()?;
    }
    Ok(())
}

pub fn approve(db: &Connection, mac: &str, allow: bool) -> Result<(), Error> {
    validate_mac(mac)?;
    if allow {
        let changed = db
            .execute(
                "INSERT OR IGNORE INTO approvals(mac)
                 SELECT ?1
                 WHERE (SELECT COUNT(*) FROM approvals) < ?2",
                params![mac, devices::MAX_APPROVED as i64],
            )
            .checked()?;
        if changed == 0
            && db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM approvals WHERE mac=?1)",
                    [mac],
                    |row| row.get::<_, i64>(0),
                )
                .checked()?
                == 0
        {
            return Err("最多同时放行 128 台设备，请先取消一台设备");
        }
        return Ok(());
    }
    db.execute("DELETE FROM approvals WHERE mac=?1", [mac])
        .checked()?;
    Ok(())
}

fn put_epoch(db: &Connection, mac: &str, p: &Value) -> Result<(), Error> {
    validate_mac(mac)?;
    db.execute("INSERT INTO epochs VALUES(?1,?2,?3) ON CONFLICT(mac) DO UPDATE SET active=excluded.active,retired=excluded.retired",
        params![mac,p["active"].as_i64(),p["retired"].to_string()]).checked()?;
    Ok(())
}

fn put_settings(db: &Connection, main: &Value) -> Result<(), Error> {
    let n = db.execute(
       "INSERT INTO gateway (id,enabled,relay,oc_port,oc_user,oc_password,subscription,filter,revision)
       VALUES(1,?1,?2,?3,?4,?5,?6,?7,1)
       ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,relay=excluded.relay,oc_port=excluded.oc_port,
       oc_user=excluded.oc_user,oc_password=excluded.oc_password,subscription=excluded.subscription,
       filter=excluded.filter,revision=gateway.revision+1 WHERE gateway.revision=?8",
       params![
            text(main,"enabled"), text(main,"relay"), text(main,"oc_port"),
            text(main,"oc_user"), text(main,"oc_password"), text(main,"subscription"),
            text(main,"filter"), main["revision"].as_i64()
        ],
    ).checked()?;
    if n == 0 {
        return Err(STALE);
    }
    db.execute("DELETE FROM bypass", []).checked()?;
    let mut stmt = db.prepare("INSERT INTO bypass VALUES(?1,?2)").checked()?;
    for (i, rule) in main["bypass"]
        .as_array()
        .ok_or("白名单应为列表")?
        .iter()
        .enumerate()
    {
        stmt.execute(params![i as i64, rule.as_str().ok_or("白名单格式异常")?])
            .checked()?;
    }
    Ok(())
}

pub fn save_settings(db: &mut Connection, main: &Value) -> Result<(), Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .checked()?;
    put_settings(&tx, main)?;
    tx.commit().checked()
}

pub fn public_settings(main: &Value) -> Value {
    // 保留旧库中的配置用于回滚，当前版本绝不读取它们作为首跳。
    json!({"revision":main["revision"],"enabled":main["enabled"],"bypass":main["bypass"],"relay":"openclash"})
}

pub fn settings_input(old: &Value, input: &Value) -> Result<Value, Error> {
    if input["revision"] != old["revision"] {
        return Err(STALE);
    }
    if text(input, "relay") != "openclash"
        || FIELDS[2..].iter().any(|key| input.get(*key).is_some())
    {
        return Err("首跳只使用 OpenClash 专用入口，请刷新控制页");
    }
    if !matches!(text(input, "enabled"), "0" | "1") {
        return Err("网关开关无效");
    }
    let mut main = old.clone();
    main["enabled"] = input["enabled"].clone();
    main["bypass"] = input["bypass"].clone();
    crate::bypass_rules(&main)?;
    Ok(main)
}

pub fn initialize(
    db: &mut Connection,
    old: &Value,
    list: &Value,
    book: &notes::Book,
    ledger: &Value,
) -> Result<(), Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .checked()?;
    tx.execute_batch(include_str!("store/schema.sql"))
        .checked()?;
    if !old.is_object()
        || old.get("storage").is_some()
        || !matches!(text(old, "enabled"), "0" | "1")
    {
        return Err("旧网关配置缺失或已迁移，请核对备份");
    }
    let mut main = old.clone();
    if main["relay"].is_null() {
        main["relay"] = json!(if text(old, "subscription").is_empty() {
            "none"
        } else {
            "subscription"
        });
    }
    if main["bypass"].is_null() {
        main["bypass"] = json!([]);
    }
    crate::bypass_rules(&main)?;
    put_settings(&tx, &main)?;
    for (i, field) in FIELDS.iter().enumerate() {
        if i > 1 && main.get(*field).is_some_and(|v| !v.is_string()) {
            return Err("首跳设置格式异常，已保留原配置");
        }
    }
    for id in devices::discovery::active(&devices::members(old)?) {
        // 保留旧配置中的全部放行项。启用服务时由 `plan` 拒绝超过 128 台，
        // 这样迁移不会丢失旧设备配置，且启动时会进入保护模式。
        tx.execute("INSERT OR IGNORE INTO approvals VALUES(?1)", [&id])
            .checked()?;
    }
    profiles::validate(list)?;
    for (mac, p) in list.as_object().ok_or(BAD)? {
        put_profile(&tx, mac, Some(p))?;
    }
    notes::validate(book)?;
    for (mac, p) in book {
        put_note(&tx, mac, Some(p))?;
    }
    for (mac, p) in ledger.as_object().ok_or("地址池格式错误")? {
        if !p.is_object() {
            return Err("地址池记录异常");
        }
        if !(p["active"].is_null() || p["active"].as_u64().is_some_and(|n| n < 16))
            || !p["retired"]
                .as_array()
                .is_some_and(|items| items.len() == 16 && items.iter().all(Value::is_u64))
        {
            return Err("旧地址池记录异常");
        }
        put_epoch(&tx, mac, p)?;
    }
    tx.commit().checked()
}
