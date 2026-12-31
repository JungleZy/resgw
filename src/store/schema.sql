PRAGMA user_version = 1;
CREATE TABLE gateway (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    enabled TEXT NOT NULL CHECK(enabled IN ('0','1')),
    relay TEXT NOT NULL CHECK(relay IN ('none','openclash','subscription')),
    oc_port TEXT NOT NULL, oc_user TEXT NOT NULL, oc_password TEXT NOT NULL,
    subscription TEXT NOT NULL, filter TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1
) STRICT;

CREATE TABLE bypass (position INTEGER PRIMARY KEY, rule TEXT NOT NULL) STRICT;
CREATE TABLE approvals (mac TEXT PRIMARY KEY) STRICT;
CREATE TABLE notes (mac TEXT PRIMARY KEY, note TEXT NOT NULL, kind TEXT NOT NULL) STRICT;
CREATE TABLE profiles (
    mac TEXT PRIMARY KEY,
    slot INTEGER NOT NULL UNIQUE CHECK(slot BETWEEN 0 AND 255),
    protocol TEXT NOT NULL CHECK(protocol IN ('socks5','http','https')),
    server TEXT NOT NULL, port TEXT NOT NULL,
    username TEXT NOT NULL, password TEXT NOT NULL, udp TEXT NOT NULL CHECK(udp IN ('0','1'))
) STRICT;

-- 兼容旧备份。真实地址模式不分配或轮换临时网段。
CREATE TABLE epochs (
    mac TEXT PRIMARY KEY, active INTEGER CHECK(active BETWEEN 0 AND 15), retired TEXT NOT NULL
) STRICT;
