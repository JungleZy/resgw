//! LuCI 即时放行只处理一个 MAC，独立于页面的代理设置表单。
use crate::{Error, devices, profiles, status, store};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    process::{Command, Stdio},
    time::Duration,
};

fn success(command: &mut Command) -> bool {
    command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn guard(wanted: &std::collections::BTreeSet<String>) -> Result<(), Error> {
    if !wanted.is_empty()
        && !success(Command::new("/usr/lib/resgw/firewall").args([
            "guard",
            &status::setting("network.lan.device"),
            "0",
            &wanted.iter().cloned().collect::<Vec<_>>().join(", "),
        ]))
    {
        return Err("安装设备保护失败，未放行");
    }
    Ok(())
}

pub fn change(action: &str, request: &Value) -> Result<(), Error> {
    let _lock = store::system::device_lock()?;
    let mut db = store::system::connect()?;
    let data = store::snapshot(&mut db)?;
    let main = &data.main;
    let mut wanted = devices::discovery::active(&devices::members(main)?);
    let enabled = main["enabled"] == "1";
    if action == "settings" {
        let values: Value =
            serde_json::from_str(crate::text(request, "data")).map_err(|_| "无法读取网关设置")?;
        let next = store::settings_input(main, &values)?;
        let turn_on = next["enabled"] == "1";
        if turn_on {
            devices::check_approval_limit(&next)?;
        }
        if turn_on && status::offload() {
            return Err("请先关闭防火墙流量分载");
        }
        if turn_on && !enabled {
            guard(&wanted)?;
            store::system::protect(true, &wanted)?;
        }
        if let Err(e) = store::save_settings(&mut db, &next) {
            if turn_on && !enabled {
                let _ = store::system::protect(false, &wanted);
                let _ = reload(&Default::default());
            }
            return Err(e);
        }
        if !turn_on {
            store::system::protect(false, &wanted)?;
            wanted.clear();
        }
        return reload(&wanted);
    }
    let id = devices::mac(crate::text(request, "mac")).ok_or("无效的设备 MAC 地址")?;
    if action == "note" {
        return crate::notes::save(&db, data, &id, request);
    }
    let allow = action == "allow";
    let list = &data.profiles;
    if allow || action == "save" {
        if allow && !enabled {
            return Err("请先在网关设置里启用住宅代理并保存应用");
        }
        if allow && status::offload() {
            return Err("请先关闭防火墙流量分载");
        }
        let lan = status::setting("network.lan.device");
        let addrs = status::addresses(&lan);
        if list[&id].is_null()
            && !wanted.contains(&id)
            && !status::clients(&lan, &addrs).iter().any(|d| d["mac"] == id)
        {
            return Err("设备已不在 LAN 列表，请刷新后重试");
        }
        if allow {
            if list[&id].is_null() {
                return Err("请先为该设备设置住宅代理");
            }
            // 即使官方插件故障也先承接放行名单，由 prepare 为该设备安装阻断规则。
            crate::residential_proxy(&list[&id])?;
        }
    }
    if action == "save" || action == "remove" {
        if action == "remove" {
            if wanted.contains(&id) || status::active_devices().contains(&id) {
                return Err("请先取消放行再清除配置");
            }
            store::put_profile(&db, &id, None)?;
        } else {
            let p = profiles::edit(list, &id, request)?;
            store::put_profile(&db, &id, Some(&p))?;
        }
        if !wanted.contains(&id) || !enabled {
            return Ok(());
        }
        return reload(&wanted);
    }
    if !matches!(action, "allow" | "revoke") {
        return Err("不支持的设备操作");
    }
    if allow && !wanted.contains(&id) && wanted.len() >= devices::MAX_APPROVED {
        return Err("最多同时放行 128 台设备，请先取消一台设备");
    }
    let changed = if allow {
        wanted.insert(id.clone())
    } else {
        wanted.remove(&id)
    };
    if changed {
        // 先保护新增设备，撤销则先提交数据库。故障窗口内保护名单只会更严格。
        if allow {
            guard(&wanted)?;
            store::system::protect(true, &wanted)?;
        }
        if let Err(err) = store::approve(&db, &id, allow) {
            if allow {
                wanted.remove(&id);
                let _ = store::system::protect(enabled, &wanted);
                let _ = reload(&wanted);
            }
            return Err(err);
        }
        if !allow {
            store::system::protect(enabled, &wanted)?;
        }
    }
    if !enabled {
        wanted.clear();
    }
    reload(&wanted)
}

fn reload(wanted: &std::collections::BTreeSet<String>) -> Result<(), Error> {
    status::invalidate();
    if !success(Command::new("/etc/init.d/resgw").arg("reload")) {
        return Err("配置已保存，但服务重载失败，请检查网关状态");
    }
    if status::wait_until(Duration::from_secs(6), |snapshot| {
        snapshot_ready(snapshot, wanted)
    }) {
        return Ok(());
    }
    Err("配置已保存，防火墙尚未按名单接管，请检查网关状态")
}

fn snapshot_ready(snapshot: &Value, wanted: &BTreeSet<String>) -> bool {
    let expected = json!(wanted);
    if snapshot["active"] != expected {
        return false;
    }
    wanted.is_empty()
        || (snapshot["guarded"] == true
            && (snapshot["capturing"] == true || snapshot["blocked"] == expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: &str = "02:00:00:00:00:01";

    fn wanted() -> BTreeSet<String> {
        [MAC.to_owned()].into_iter().collect()
    }

    #[test]
    fn reload_accepts_capture_or_complete_blocking() {
        let wanted = wanted();
        let active = json!([MAC]);
        assert!(snapshot_ready(
            &json!({"active":active.clone(),"guarded":true,"capturing":true,"blocked":[]}),
            &wanted
        ));
        assert!(snapshot_ready(
            &json!({"active":active.clone(),"guarded":true,"capturing":false,"blocked":active.clone()}),
            &wanted
        ));
        assert!(!snapshot_ready(
            &json!({"active":[],"guarded":true,"capturing":true,"blocked":[]}),
            &wanted
        ));
        assert!(!snapshot_ready(
            &json!({"active":active,"guarded":false,"capturing":true,"blocked":[]}),
            &wanted
        ));
    }

    #[test]
    fn reload_accepts_empty_plan_after_cleanup() {
        let wanted = BTreeSet::new();
        assert!(snapshot_ready(
            &json!({"active":[],"guarded":false,"capturing":false,"blocked":[]}),
            &wanted
        ));
        assert!(!snapshot_ready(
            &json!({"active":[MAC],"guarded":true,"capturing":true,"blocked":[]}),
            &wanted
        ));
    }
}
