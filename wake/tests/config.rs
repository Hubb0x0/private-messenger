//! Tests de la configuration du relais de réveil.
#![allow(clippy::unwrap_used)]

use pm_wake::config::{Config, MAX_CONFIG_LEN};

#[test]
fn defaults_and_partial_files_are_valid() {
    let c = Config::parse("").unwrap();
    assert_eq!(c, Config::default());
    assert_eq!(c.listen, "127.0.0.1:5224");
    assert!(!c.limits().unwrap().apns);
    let c = Config::parse(
        "max_delay_secs = 300\n[apns]\nteam_id = \"ABCDE12345\"\nkey_id = \"KEY1234567\"\n\
         topic = \"org.example\"\nkey_file = \"/run/secrets/apns.p8\"\n",
    )
    .unwrap();
    assert!(c.limits().unwrap().apns);
    assert_eq!(c.limits().unwrap().max_delay_secs, 300);
}

#[test]
fn invalid_files_are_rejected() {
    for bad in [
        "champ_inconnu = 1",
        "max_delay_secs = 901",
        "min_delay_secs = 100\nmax_delay_secs = 50",
        "max_pushes_per_hour = 0",
        "max_pushes_per_hour = 61",
        "registration_ttl_days = 0",
        "registration_ttl_days = 91",
        "registration_ttl_days = 18446744073709551615",
        "idle_timeout_secs = 0",
        "max_connections = 0",
        "pow_bits = 29",
        "[apns]\nteam_id = \"A\"",
        "[apns]\nteam_id = \"A\"\nkey_id = \"B\"\ntopic = \"c\"\nkey_file = \"d\"\nautre = 1",
        "= = =",
    ] {
        assert!(Config::parse(bad).is_err(), "{bad}");
    }
    assert!(Config::parse(&"#".repeat(MAX_CONFIG_LEN + 1)).is_err());
}

#[test]
fn shipped_configuration_files_are_valid() {
    let example = Config::parse(include_str!("../wake.example.toml")).unwrap();
    assert_eq!(example, Config::default());
    let docker = Config::parse(include_str!("../docker.toml")).unwrap();
    assert_eq!(docker.listen, "0.0.0.0:5224");
}
