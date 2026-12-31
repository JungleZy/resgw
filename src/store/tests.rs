use super::*;
const A: &str = "02:ab:00:00:00:01";
const B: &str = "02:ab:00:00:00:02";
const C: &str = "02:ab:00:01:00:01";
fn fixture() -> (Value, Value, notes::Book, Value) {
    let main = json!({"enabled":"1","relay":"openclash","oc_port":"17890","oc_user":"tester","oc_password":"relay-secret","devices":[A],"bypass":["*.example.com","192.0.2.0/24"],"username":"unused-global","password":"discard","server":"discard.example.org"});
    let first = profiles::edit(&json!({}), A, &crate::tests::sample()).unwrap();
    let mut list = json!({A:first});
    list[B]=profiles::edit(&list,B,&json!({"protocol":"https","server":"other.example.com","port":"443","username":"测试","password":"x'; DROP TABLE notes;--"})).unwrap();
    let notes = notes::parse(
        json!({A:{"note":"Studio","kind":"电脑"},B:{"note":"Studio","kind":"手机"}})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    (
        main,
        list,
        notes,
        json!({A:{"active":2,"retired":vec![0;16]}}),
    )
}
fn setup() -> Connection {
    let (main, list, book, ledger) = fixture();
    let mut db = Connection::open_in_memory().unwrap();
    initialize(&mut db, &main, &list, &book, &ledger).unwrap();
    db
}
#[test]
fn upgrade_preserves_independent_secrets_and_retired_slices() {
    let mut db = setup();
    let (_, list, book, _) = fixture();
    let state = snapshot(&mut db).unwrap();
    assert_eq!(state.profiles, list);
    assert_eq!(state.notes, book);
    assert_eq!(state.main["devices"], json!([A]));
    assert!(!state.main.to_string().contains("discard"));
    let epoch: i64 = db
        .query_row("SELECT active FROM epochs WHERE mac=?1", [A], |r| r.get(0))
        .unwrap();
    assert_eq!(epoch, 2);
    assert_eq!(
        db.query_row("SELECT count(*) FROM epochs", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(snapshot(&mut db).unwrap(), state);
}
#[test]
fn corruption_rolls_back_and_does_not_initialize_again() {
    let (main, list, book, _) = fixture();
    let mut db = Connection::open_in_memory().unwrap();
    assert!(initialize(&mut db, &main, &list, &book, &json!({B:{"active":99}})).is_err());
    assert!(main_config(&db).is_err());
    assert!(initialize(&mut db, &Value::Null, &list, &book, &json!({})).is_err());
    assert!(
        initialize(
            &mut db,
            &json!({"enabled":"1","storage":"sqlite-v1"}),
            &list,
            &book,
            &json!({})
        )
        .is_err()
    );
    initialize(&mut db, &main, &list, &book, &json!({})).unwrap();
    approve(&db, A, false).unwrap();
    assert!(initialize(&mut db, &main, &list, &book, &json!({})).is_err());
    assert_eq!(main_config(&db).unwrap()["devices"], json!([]));
}
#[test]
fn changes_are_per_mac_and_per_table() {
    let mut db = setup();
    let old = snapshot(&mut db).unwrap();
    approve(&db, B, true).unwrap();
    approve(&db, A, false).unwrap();
    put_profile(&db, A, None).unwrap();
    put_note(&db, B, None).unwrap();
    let state = snapshot(&mut db).unwrap();
    assert_eq!(state.main["devices"], json!([B]));
    assert_eq!(state.profiles[B], old.profiles[B]);
    assert!(state.profiles[A].is_null());
    assert_eq!(state.notes[A], old.notes[A]);
    assert!(!state.notes.contains_key(B));
    assert!(put_profile(&db, A, Some(&old.profiles[B])).is_err());
    assert!(approve(&db, "*", true).is_err());
}

#[test]
fn approval_limit_rejects_a_new_device_but_keeps_existing_entries() {
    let db = setup();
    approve(&db, A, false).unwrap();
    let mut ids = Vec::new();
    for i in 0..devices::MAX_APPROVED {
        let id = format!("02:ab:00:00:{:02x}:{:02x}", i / 256, i % 256);
        approve(&db, &id, true).unwrap();
        ids.push(id);
    }
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM approvals", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        devices::MAX_APPROVED as i64
    );
    assert!(approve(&db, C, true).is_err());
    approve(&db, &ids[0], true).unwrap();
}

#[test]
fn migration_keeps_old_over_limit_approvals_for_safe_startup() {
    let (mut main, list, book, ledger) = fixture();
    let ids: Vec<_> = (0..=devices::MAX_APPROVED)
        .map(|i| format!("02:ac:00:00:{:02x}:{:02x}", i / 256, i % 256))
        .collect();
    main["devices"] = json!(ids);
    let mut db = Connection::open_in_memory().unwrap();
    initialize(&mut db, &main, &list, &book, &ledger).unwrap();
    let state = snapshot(&mut db).unwrap();
    assert_eq!(
        state.main["devices"].as_array().unwrap().len(),
        devices::MAX_APPROVED + 1
    );
    assert!(devices::check_approval_limit(&state.main).is_err());
}

#[test]
fn settings_reject_stale_edits_and_do_not_return_secrets() {
    let mut db = setup();
    let old = main_config(&db).unwrap();
    let public = public_settings(&old);
    for value in ["relay-secret", "tester", "unused-global"] {
        assert!(!public.to_string().contains(&format!("\"{value}\"")));
    }
    assert!(public.get("oc_password").is_none());
    assert_eq!(public["relay"], "openclash");
    let mut input =
        json!({"revision":1,"enabled":"1","relay":"openclash","bypass":["*.test.example"]});
    for key in ["trojanx", "none", "subscription"] {
        let mut invalid = input.clone();
        invalid["relay"] = json!(key);
        assert!(settings_input(&old, &invalid).is_err());
    }
    let edited = settings_input(&old, &input).unwrap();
    assert_eq!(edited["oc_password"], old["oc_password"]);
    save_settings(&mut db, &edited).unwrap();
    assert!(save_settings(&mut db, &old).is_err());
    assert!(settings_input(&main_config(&db).unwrap(), &input).is_err());
    assert_eq!(main_config(&db).unwrap()["bypass"], input["bypass"]);
    input["bypass"] = json!(["bad*domain"]);
    assert!(settings_input(&old, &input).is_err());
}
#[test]
fn missing_or_unsupported_database_never_becomes_empty_configuration() {
    let path = std::env::temp_dir().join(format!(
        "resgw-missing-{}-{}.sqlite3",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert!(open(&path).is_err());
    assert!(!path.exists());
    let mut db = Connection::open(&path).unwrap();
    assert!(open(&path).is_err());
    let (main, list, book, ledger) = fixture();
    initialize(&mut db, &main, &list, &book, &ledger).unwrap();
    drop(db);
    assert_eq!(snapshot(&mut open(&path).unwrap()).unwrap().profiles, list);
    std::fs::remove_file(path).unwrap();
}
