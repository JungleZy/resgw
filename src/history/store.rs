use super::*;
use rusqlite::{ErrorCode, OptionalExtension, Result as DbResult};
use std::time::Duration;

const DDL: &str = "
CREATE TABLE IF NOT EXISTS traffic (
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, mac TEXT NOT NULL,
 src TEXT NOT NULL, sport INTEGER NOT NULL, proto TEXT NOT NULL, host TEXT NOT NULL,
 port INTEGER NOT NULL, path TEXT NOT NULL, result TEXT NOT NULL, rule TEXT NOT NULL,
 endpoint TEXT NOT NULL, node TEXT NOT NULL, ip TEXT NOT NULL, sampled INTEGER NOT NULL,
 wan TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS traffic_time ON traffic(ts);
CREATE TABLE IF NOT EXISTS notice (id INTEGER PRIMARY KEY CHECK(id=1), trimmed INTEGER DEFAULT 0, lost INTEGER DEFAULT 0);
INSERT OR IGNORE INTO notice(id) VALUES(1);";

pub(super) fn init(db: &Connection) -> DbResult<()> {
    db.busy_timeout(Duration::from_secs(2))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
       PRAGMA secure_delete=ON; PRAGMA wal_autocheckpoint=128; PRAGMA journal_size_limit=1048576;",
    )?;
    let size: i64 = db.pragma_query_value(None, "page_size", |r| r.get(0))?;
    let _: i64 =
        db.pragma_update_and_check(None, "max_page_count", 32 * 1024 * 1024 / size, |r| {
            r.get(0)
        })?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? < 2 {
        let tx =
            rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
        if tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? < 2 {
            tx.execute_batch(DDL)?;
            tx.execute_batch("ALTER TABLE traffic ADD COLUMN domain TEXT NOT NULL DEFAULT ''")?;
            tx.pragma_update(None, "user_version", 2)?;
        }
        tx.commit()?;
    }
    Ok(())
}

pub(super) fn clean(db: &Connection, now: i64) -> DbResult<()> {
    db.execute("DELETE FROM traffic WHERE ts<=?1", [now - DAY])?;
    db.execute(
        "UPDATE notice SET trimmed=CASE WHEN trimmed<=?1 THEN 0 ELSE trimmed END,
        lost=CASE WHEN lost<=?1 THEN 0 ELSE lost END
        WHERE (trimmed>0 AND trimmed<=?1) OR (lost>0 AND lost<=?1)",
        [now - DAY],
    )?;
    Ok(())
}

fn insert(db: &mut Connection, batch: &[Event], lost: i64) -> DbResult<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO traffic
            (ts,mac,src,sport,proto,host,port,path,result,rule,endpoint,node,ip,sampled,wan,domain)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        for v in batch {
            stmt.execute(params![
                v.time,
                v.mac,
                v.source,
                v.sport,
                v.proto,
                v.host,
                v.port,
                v.path,
                v.state,
                v.rule,
                v.endpoint,
                v.sample.node,
                v.sample.ip,
                v.sample.time,
                v.sample.wan,
                v.domain
            ])?;
        }
    }
    if lost > 0 {
        tx.execute("UPDATE notice SET lost=max(lost,?1)", [lost])?;
    }
    tx.commit()
}

pub(super) fn write(db: &mut Connection, batch: &[Event], lost: i64, now: i64) -> DbResult<()> {
    match insert(db, batch, lost) {
        Err(e) if e.sqlite_error_code() == Some(ErrorCode::DiskFull) => {
            // 回收最早的一小批，绝不压缩或改写网关配置库。不得静默截短调查窗口。
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM traffic WHERE id IN (SELECT id FROM traffic ORDER BY ts LIMIT 4096)",
                [],
            )?;
            tx.execute("UPDATE notice SET trimmed=?1", [now])?;
            tx.commit()?;
            insert(db, batch, lost)
        }
        v => v,
    }
}

fn parse_bound(req: &Value, key: &str, default: i64) -> Result<i64, Error> {
    match req.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v.as_i64().filter(|n| *n >= 0).ok_or("时间或游标无效"),
    }
}

const READ: Error = "无法读取历史库，请核对剩余空间和文件权限";
pub(super) fn query(db: &Connection, req: &Value, now: i64) -> Result<Value, Error> {
    if !req.is_object() {
        return Err("查询格式无效");
    }
    let mac = text(req, "mac");
    let mac = if mac.is_empty() {
        String::new()
    } else {
        devices::mac(mac).ok_or("设备标识无效")?
    };
    let q = text(req, "q").trim().to_ascii_lowercase();
    if q.len() > 253 || q.chars().any(char::is_control) {
        return Err("搜索内容无效");
    }
    let category = text(req, "category");
    let group = match category {
        "" | "all" => "1",
        "via" => "path='via'",
        "direct" => "path='direct'",
        "error" => {
            "(result NOT IN ('routed','ok','start','active','stop','revoked','changed','local','answer') OR path='unknown')"
        }
        "system" => "proto='SYS'",
        "probe" => "proto='CHECK'",
        "changed" => "result='changed'",
        "dns" => "proto IN ('DNS','DoH')",
        "TCP" => "proto='TCP'",
        "UDP" => "proto='UDP'",
        _ => return Err("筛选条件无效"),
    };
    let range = match req.get("hours").and_then(Value::as_f64) {
        None | Some(24.0) => DAY,
        Some(6.0) => 21_600_000,
        Some(1.0) => 3_600_000,
        Some(0.25) => 900_000,
        _ => return Err("时间范围无效"),
    };
    let from = parse_bound(req, "from", 0)?.max(now - range + 1);
    let until = parse_bound(req, "until", now)?.min(now);
    let cursor = parse_bound(req, "before", i64::MAX)?;
    if from > until {
        return Err("时间范围需位于最近 24 小时");
    }
    let base = format!(
        "FROM traffic WHERE ts BETWEEN ?1 AND ?2 AND (?3='' OR mac=?3) AND {group}
        AND (?4='' OR instr(host,?4) OR instr(domain,?4) OR instr(src,?4) OR instr(mac,?4) OR instr(ip,?4)
            OR instr(lower(endpoint),?4) OR instr(lower(node),?4) OR instr(wan,?4))"
    );
    let sql = format!(
        "SELECT id,ts,mac,src,sport,proto,host,port,path,result,rule,endpoint,node,ip,sampled,wan,domain
                {base} AND id<?5 ORDER BY id DESC LIMIT ?6"
    );
    let mut stmt = db.prepare(&sql).map_err(|_| READ)?;
    let mut results=stmt.query_map(params![from,until,mac,q,cursor,(PAGE+1) as i64],|r|{
        let s=|i|r.get::<_,String>(i);
        let n=|i|r.get::<_,i64>(i);
        Ok(json!({"id":n(0)?,"ts":n(1)?,"mac":s(2)?,"src":s(3)?,"sport":n(4)?,"proto":s(5)?,
            "host":s(6)?,"port":n(7)?,"path":s(8)?,"result":s(9)?,"rule":s(10)?,
            "endpoint":s(11)?,"node":s(12)?,"ip":s(13)?,"sampled":n(14)?,"wan":s(15)?,"domain":s(16)?}))
    }).map_err(|_|READ)?.collect::<DbResult<Vec<_>>>().map_err(|_|READ)?;
    let more = results.len() > PAGE;
    results.truncate(PAGE);
    let next = if more {
        results.last().and_then(|r| r["id"].as_i64())
    } else {
        None
    };
    let (trimmed, lost): (i64, i64) = db
        .query_row("SELECT trimmed,lost FROM notice WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(|_| READ)?
        .unwrap_or_default();
    let total = if cursor == i64::MAX {
        Some(
            db.query_row(
                &format!("SELECT count(*) {base}"),
                params![from, until, mac, q],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|_| READ)?,
        )
    } else {
        None
    };
    Ok(
        json!({"ok":true,"rows":results,"next":next,"now":now,"from":from,"until":until,"total":total,
        "trimmed":if trimmed>now-DAY {trimmed} else {0},"lost":if lost>now-DAY {lost} else {0}}),
    )
}
