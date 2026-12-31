use super::*;

fn config(opts: &Value) -> Result<Value, Error> {
    build_config(opts, &OpenClash::inspect(None, ""), first_hop::fixture())
}

pub(super) fn sample() -> Value {
    json!({
        "protocol":"socks5", "server":"home.example.org", "port":"1080",
        "username":"account", "password":"quote'\"$ &", "udp":"1",
        "subscription":"https://sub.example.org/get?key=example&x=1"
    })
}

#[test]
fn first_hop_is_never_a_terminal_path() {
    let cfg = config(&sample()).unwrap();
    let g = &cfg["proxy-groups"][0];
    assert_eq!(g["proxies"], json!(["ViaAirport"]));
    assert_eq!(g["empty-fallback"], "REJECT");
    assert_eq!(cfg["proxy-providers"], json!({}));
    assert_eq!(cfg["proxies"][0]["dialer-proxy"], "OpenClash");
    assert_eq!(cfg["proxies"][1]["name"], "OpenClash");
    assert_eq!(cfg["proxies"][1]["server"], "127.0.0.1");
    assert_eq!(cfg["proxies"][1]["port"], 17891);
    assert_eq!(cfg["proxies"][0]["password"], sample()["password"]);
    assert!(cfg.get("external-controller").is_none());
}

const LAN: &str = "6: br-lan    inet 10.10.0.1/24 brd 10.10.0.255";

fn compatible() -> Value {
    json!({
        "enable":"1", "en_mode":"redir-host", "proxy_mode":"rule", "socks_port":"17891",
        "enable_redirect_dns":"0", "router_self_proxy":"0", "disable_udp_quic":"0",
        "enable_udp_proxy":"0", "ipv6_enable":"0", "lan_ac_mode":"0",
        "lan_ac_black_ips":["192.0.2.8","10.10.0.0/24"]
    })
}

#[test]
fn old_sources_are_never_used_even_if_present_in_sqlite() {
    for key in ["none", "openclash", "subscription", ""] {
        let mut input = sample();
        input["relay"] = json!(key);
        input["oc_port"] = json!("12345");
        input["oc_password"] = json!("old-secret");
        let cfg = build_config(
            &input,
            &OpenClash::inspect(Some(&compatible()), LAN),
            first_hop::fixture(),
        )
        .unwrap();
        let raw = cfg.to_string();
        for key in [
            "OtherProxy",
            "Home",
            "old-secret",
            "sub.example.org",
            "12345",
        ] {
            assert!(!raw.contains(key));
        }
        assert_eq!(cfg["proxies"].as_array().unwrap().len(), 2);
    }
}

#[test]
fn coexisting_gateway_checks_all_subnets_and_interception_flags() {
    for (key, bad) in [
        ("en_mode", "fake-ip"),
        ("en_mode", "redir-host-tun"),
        ("router_self_proxy", "1"),
        ("enable_redirect_dns", "1"),
        ("disable_udp_quic", "1"),
        ("enable_udp_proxy", "1"),
        ("ipv6_enable", "1"),
        ("dns_port", "16473"),
    ] {
        let mut settings = compatible();
        settings[key] = json!(bad);
        let oc = OpenClash::inspect(Some(&settings), LAN);
        assert_eq!(oc.conflict.len(), 1, "{key}");
        assert!(build_config(&sample(), &oc, first_hop::fixture()).is_err());
    }
    let mut settings = compatible();
    settings["enable_redirect_dns"] = json!("2");
    assert!(OpenClash::inspect(Some(&settings), LAN).lan_bypass);
    settings["lan_ac_black_ips"] = json!([]);
    let oc = OpenClash::inspect(Some(&settings), LAN);
    assert!(!oc.lan_bypass && oc.conflict.is_empty());
    assert!(build_config(&sample(), &oc, first_hop::fixture()).is_ok());
    assert!(!OpenClash::inspect(Some(&settings), "").conflict.is_empty());
}

#[test]
fn whitelist_cannot_override_udp_or_expand_to_lookalikes() {
    let mut input = sample();
    input["bypass"] = json!([
        "192.0.2.1",
        "192.0.2.130/25",
        "example.org",
        "+.example.net"
    ]);
    let cfg = config(&input).unwrap();
    assert_eq!(
        cfg["rules"],
        json!([
            "IP-CIDR,198.18.0.0/15,REJECT,no-resolve",
            "NETWORK,UDP,Residential",
            "NETWORK,UDP,REJECT",
            "DOMAIN,example.org,DIRECT",
            "DOMAIN-SUFFIX,example.net,DIRECT",
            "IP-CIDR,192.0.2.1/32,DIRECT,no-resolve",
            "IP-CIDR,192.0.2.128/25,DIRECT,no-resolve",
            "MATCH,Residential"
        ])
    );
    assert_eq!(
        cfg["dns"]["nameserver"],
        json!(["https://1.1.1.1/dns-query#Residential"])
    );
    assert_eq!(cfg["dns"]["ipv6"], false);
}

#[test]
fn http_and_https_never_enable_udp() {
    for kind in ["http", "https"] {
        let mut input = sample();
        input["protocol"] = json!(kind);
        let cfg = config(&input).unwrap();
        assert_eq!(
            cfg["rules"],
            json!([
                "IP-CIDR,198.18.0.0/15,REJECT,no-resolve",
                "NETWORK,UDP,REJECT",
                "MATCH,Residential"
            ])
        );
        assert_eq!(cfg["tproxy-port"], 0);
        for node in cfg["proxies"].as_array().unwrap().iter().take(1) {
            assert_eq!(node["udp"], false);
            assert_eq!(node["type"], "http");
            assert_eq!(node["tls"], kind == "https");
        }
    }
}

#[test]
fn wildcard_and_plus_both_emit_a_label_bounded_suffix_rule() {
    for wildcard in ["*.example.org", "+.example.org"] {
        let mut input = sample();
        input["bypass"] = json!([wildcard, "example.net"]);
        let cfg = config(&input).unwrap();
        let rules = cfg["rules"].as_array().unwrap();
        assert_eq!(
            &rules[rules.len() - 3..],
            &[
                json!("DOMAIN-SUFFIX,example.org,DIRECT"),
                json!("DOMAIN,example.net,DIRECT"),
                json!("MATCH,Residential"),
            ]
        );
    }
}

#[test]
fn invalid_rules_are_rejected_as_a_whole() {
    for invalid in [
        "MATCH,DIRECT",
        "*.a..b",
        "a.*.example.org",
        "*example.org",
        "*.*.example.org",
        "host\nMATCH,DIRECT",
        "0.0.0.0/0",
        "203.0.113.1/33",
        "300.0.0.1",
        "*",
        "https://example.org/",
        "a-.example",
    ] {
        let mut input = sample();
        input["bypass"] = json!(["valid.example", invalid]);
        assert!(config(&input).is_err(), "{invalid}");
    }
}

#[test]
fn reject_bad_arguments_without_echoing_secrets() {
    for (key, invalid) in [
        ("port", "0"),
        ("port", "65536"),
        ("server", "user:secret@example.org"),
        ("server", "127.0.0.1"),
        ("username", ""),
        ("password", "secret\n"),
        ("protocol", "direct"),
    ] {
        let mut input = sample();
        input[key] = json!(invalid);
        let error = config(&input).unwrap_err();
        assert!(!error.contains("secret"));
    }
}
#[test]
fn stale_addresses_rejected_even_over_broad_direct_rules() {
    let mut opts = sample();
    opts["bypass"] = json!(["128.0.0.0/1", "example.org"]);
    let cfg = config(&opts).unwrap();
    assert_eq!(cfg["rules"][0], "IP-CIDR,198.18.0.0/15,REJECT,no-resolve");
    assert_eq!(cfg["dns"]["enhanced-mode"], "normal");
    assert_eq!(cfg["dns"]["direct-nameserver"], cfg["dns"]["nameserver"]);
    assert!(!cfg.to_string().contains("fake-ip"));
    assert_eq!(cfg["sniffer"]["parse-pure-ip"], true);
    for protocol in ["HTTP", "TLS", "QUIC"] {
        assert_eq!(
            cfg["sniffer"]["sniff"][protocol]["override-destination"],
            false
        );
    }
}
