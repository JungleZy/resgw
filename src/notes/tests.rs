use super::*;
const PC: &str = "02:ab:00:00:20:1f";
const PHONE: &str = "02:ab:00:00:54:89";

fn note(value: &str, kind: &str) -> Value {
    json!({"note":value, "kind":kind})
}

#[test]
fn saved_note_survives_address_change_then_clear_restores_dhcp() {
    let mut book = Book::new();
    assert!(
        update(
            &mut book,
            &PC.to_uppercase(),
            &note("  办公电脑  ", "电脑"),
            true
        )
        .unwrap()
    );
    assert!(!update(&mut book, PC, &note("办公电脑", "电脑"), true).unwrap());
    let mut loaded = parse(&serde_json::to_vec(&book).unwrap()).unwrap();
    let clients = [
        json!({"mac":PC,"name":"new-name","ip":"192.0.2.8"}),
        json!({"mac":PHONE,"name":"office","ip":"192.0.2.7"}),
    ];
    let names = display(&loaded, &clients, [PC].into_iter());
    assert_eq!(names[PC]["display"], "办公电脑");
    assert_eq!(names[PHONE]["display"], "office");
    assert_eq!(names.len(), 2);
    assert!(update(&mut loaded, PC, &note(" ", ""), false).unwrap());
    assert!(loaded.is_empty());
    assert_eq!(
        display(&loaded, &clients, std::iter::empty())[PC]["display"],
        "new-name"
    );
}

#[test]
fn duplicate_base_uses_type_and_does_not_modify_the_name() {
    let mut book = Book::new();
    update(&mut book, PC, &note("Studio", "电脑"), true).unwrap();
    update(&mut book, PHONE, &note("", "苹果设备"), true).unwrap();
    let clients = [
        json!({"mac":PC,"name":""}),
        json!({"mac":PHONE,"name":"studio"}),
    ];
    let names = display(&book, &clients, std::iter::empty());
    assert_eq!(names[PC]["display"], "Studio（电脑）");
    assert_eq!(names[PHONE]["display"], "studio（苹果设备）");
    assert_eq!(names[PC]["note"], "Studio");
    assert_eq!(names[PHONE]["note"], "");
    assert_eq!(clients[1]["name"], "studio");
    update(&mut book, PC, &note("", ""), true).unwrap();
    let names = display(&book, &clients, std::iter::empty());
    assert_eq!(names[PHONE]["display"], "studio");
    assert_eq!(names[PC]["display"], "设备 201F");
}

#[test]
fn offline_entries_editable_without_creating_proxy_or_device() {
    let mut book = Book::new();
    assert!(update(&mut book, PC, &note("离线", ""), false).is_err());
    update(&mut book, PC, &note("离线", ""), true).unwrap();
    update(&mut book, PC, &note("仓库", ""), false).unwrap();
    let names = display(&book, &[], [PHONE].into_iter());
    assert_eq!(names[PC]["display"], "仓库");
    assert_eq!(names[PHONE]["display"], "设备 5489");
    assert!(names[PC].get("slot").is_none());
    update(&mut book, PC, &note("", ""), false).unwrap();
    assert!(display(&book, &[], std::iter::empty()).is_empty());
}

#[test]
fn same_type_and_unknown_types_remain_distinguishable() {
    let mut book = Book::new();
    for id in [PC, PHONE] {
        update(&mut book, id, &note("值班", ""), true).unwrap();
    }
    let clients = [
        json!({"mac":PC,"name":"laptop-B"}),
        json!({"mac":PHONE,"name":"Desktop-C"}),
    ];
    let names = display(&book, &clients, std::iter::empty());
    assert_eq!(names[PC]["display"], "值班（电脑 · 201F）");
    assert_eq!(names[PHONE]["display"], "值班（电脑 · 5489）");
    let names = display(&book, &[], std::iter::empty());
    assert_eq!(names[PC]["display"], "值班（设备 201F）");
    let other = "02:ab:00:01:20:1f";
    update(&mut book, other, &note("值班", ""), true).unwrap();
    let names = display(&book, &[], std::iter::empty());
    assert_ne!(names[PC]["display"], names[other]["display"]);
}

#[test]
fn manual_type_overrides_hint_and_auto_can_be_restored() {
    let mut book = Book::new();
    let clients = [
        json!({"mac":PC,"name":"iPad-test"}),
        json!({"mac":PHONE,"name":"iPhone-test"}),
    ];
    update(&mut book, PC, &note("工作", "电脑"), true).unwrap();
    update(&mut book, PHONE, &note("工作", ""), true).unwrap();
    let names = display(&book, &clients, std::iter::empty());
    assert_eq!(names[PC]["display"], "工作（电脑）");
    assert_eq!(names[PHONE]["display"], "工作（手机）");
    update(&mut book, PC, &note("工作", ""), true).unwrap();
    assert_eq!(
        display(&book, &clients, std::iter::empty())[PC]["display"],
        "工作（平板）"
    );
}

#[test]
fn input_and_saved_data_checked_before_update() {
    let mut book = Book::new();
    update(&mut book, PC, &note(&"🌸".repeat(48), ""), true).unwrap();
    let original = book.clone();
    for bad in [
        note("a\nb", ""),
        note(&"🌸".repeat(49), ""),
        note("bad\u{202e}", ""),
        note("valid", "unlisted"),
        json!({"note":false,"kind":""}),
        json!({"mac":PC}),
    ] {
        assert!(update(&mut book, PC, &bad, true).is_err());
    }
    assert!(update(&mut book, "ff:ff:ff:ff:ff:ff", &note("测试", ""), true).is_err());
    assert_eq!(book, original);
    assert!(parse(br#"{"invalid":{"note":"hi","kind":""}}"#).is_err());
    assert!(parse(br#"{"02:ab:00:00:20:1f":{"note":"ok","kind":"","extra":true}}"#).is_err());
    assert!(parse(b"{").is_err());
}
