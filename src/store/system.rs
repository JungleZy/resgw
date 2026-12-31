//! 仅安装脚本可以创建数据库。运行中数据库缺失或版本异常时保留保护。
use super::*;
use crate::status;
use std::{
    fs::{self, File, Permissions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    process::Command,
};

const DIR: &str = "/etc/resgw";
const DB: &str = "/etc/resgw/gateway.sqlite3";
const CONFIG: &str = "/etc/config/resgw";
const STAGING: &str = "/etc/resgw/gateway.migrating";
const SOURCES: [&str; 3] = [
    "/etc/resgw/devices.json",
    "/etc/resgw/notes.json",
    "/etc/resgw/epochs.json",
];

pub fn connect() -> Result<Connection, Error> {
    open(Path::new(DB))
}
pub fn device_lock() -> Result<File, Error> {
    let lock = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open("/var/lock/resgw-devices.lock")
        .map_err(|_| "无法锁定设备名单")?;
    lock.try_lock()
        .map_err(|_| "其他设备操作正在进行，请稍后重试")?;
    Ok(lock)
}
fn read_source(path: &str) -> Result<Vec<u8>, Error> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(b"{}".to_vec()),
        Err(_) => Err("无法读取旧版设备文件"),
    }
}
fn sync_dir(path: &str) -> Result<(), Error> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| WRITE)
}

// 此副本只在数据库无法读取时给防火墙提供阻断名单，绝不用于恢复授权或代理参数。
pub fn protect(enabled: bool, ids: &std::collections::BTreeSet<String>) -> Result<(), Error> {
    let mut value = format!(
        "config gateway 'main'\n\toption storage 'sqlite-v1'\n\toption enabled '{}'\n",
        u8::from(enabled)
    );
    for id in ids {
        validate_mac(id)?;
        value.push_str(&format!("\tlist devices '{id}'\n"));
    }
    if fs::read(CONFIG).ok().as_deref() == Some(value.as_bytes()) {
        return Ok(());
    }
    let tmp = "/etc/config/.resgw.guard";
    profiles::write_private(tmp, &value)?;
    fs::set_permissions(tmp, Permissions::from_mode(0o600)).map_err(|_| WRITE)?;
    fs::rename(tmp, CONFIG).map_err(|_| WRITE)?;
    sync_dir("/etc/config")
}

pub fn migrate() -> Result<(), Error> {
    let _lock = device_lock()?;
    let changes = Command::new("/sbin/uci")
        .args(["-q", "changes", "resgw"])
        .output()
        .map_err(|_| BAD)?;
    if !changes.status.success() || !changes.stdout.is_empty() {
        return Err("请先处理住宅网关待提交的配置");
    }
    fs::create_dir_all(DIR)
        .and_then(|_| fs::set_permissions(DIR, Permissions::from_mode(0o700)))
        .map_err(|_| WRITE)?;
    let storage = status::setting("resgw.main.storage");
    if !matches!(storage.as_str(), "" | "sqlite-v1") {
        return Err("数据库版本不兼容，请核对安装包");
    }
    let migrated = storage == "sqlite-v1";
    if !Path::new(DB).try_exists().map_err(|_| BAD)? {
        if migrated {
            return Err("数据库丢失，请从备份恢复，已停止新建");
        }
        let raw = status::output(
            "/bin/ubus",
            &[
                "call",
                "uci",
                "get",
                r#"{"config":"resgw","section":"main"}"#,
            ],
        );
        let old: Value = serde_json::from_str(&raw).map_err(|_| "无法读取旧网关设置")?;
        let list =
            serde_json::from_slice(&read_source(SOURCES[0])?).map_err(|_| "旧代理文件格式错误")?;
        let notes = notes::parse(&read_source(SOURCES[1])?)?;
        let ledger =
            serde_json::from_slice(&read_source(SOURCES[2])?).map_err(|_| "旧地址池格式错误")?;
        for name in [STAGING, &format!("{STAGING}-journal")] {
            if let Err(e) = fs::remove_file(name)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(WRITE);
            }
        }
        File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(STAGING)
            .map_err(|_| WRITE)?;
        let mut db = Connection::open(STAGING).checked()?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE;")
            .checked()?;
        initialize(&mut db, &old["values"], &list, &notes, &ledger)?;
        let saved = snapshot(&mut db)?;
        let source = &old["values"];
        if FIELDS
            .iter()
            .any(|&field| source.get(field).is_some() && source[field] != saved.main[field])
            || (source.get("bypass").is_some() && saved.main["bypass"] != source["bypass"])
        {
            return Err(BAD);
        }
        if saved.profiles != list
            || saved.notes != notes
            || devices::members(&saved.main)? != devices::members(&old["values"])?
            || db
                .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .checked()?
                != "ok"
        {
            return Err(BAD);
        }
        db.close().map_err(|_| WRITE)?;
        fs::rename(STAGING, DB).map_err(|_| WRITE)?;
        sync_dir(DIR)?;
    }
    fs::set_permissions(DB, Permissions::from_mode(0o600)).map_err(|_| WRITE)?;
    let data = snapshot(&mut connect()?)?;
    protect(
        data.main["enabled"] == "1",
        &devices::discovery::active(&devices::members(&data.main)?),
    )?;
    if !migrated {
        for file in SOURCES {
            if let Err(e) = fs::remove_file(file)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err("数据库已完成迁移，请核对旧文件权限");
            }
        }
        sync_dir(DIR)?;
    }
    Ok(())
}
