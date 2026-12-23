//! The parser and time-format unit tests, over the sources themselves (kept out of src/ so
//! the 2,000-line count is the verifier alone).
#![allow(dead_code)]

#[macro_use]
#[path = "../src/check.rs"]
mod check;
#[path = "../src/crypto.rs"]
mod crypto;
#[path = "../src/json.rs"]
mod json;

#[test]
fn time_format_vector() {
    let t = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/encoding/time-format/times.json"
    ));
    let v = json::parse(&t.unwrap()).unwrap();
    let all = |k: &str| {
        v.arr(k).unwrap().iter().map(|x| if let json::J::Str(s) = x { s.clone() } else { String::new() })
    };
    assert!(all("valid").all(|s| check::is_time(&s)));
    assert!(all("invalid").all(|s| !check::is_time(&s)));
    assert!(!check::is_time("2026-02-29T00:00:00.000Z"));
}

mod json_tests {
    use crate::json::{is_jcs, jcs, parse};

    #[test]
    fn refuses_what_the_contract_refuses() {
        for bad in [
            "1.5",
            "1e3",
            "9007199254740992",
            r#"{"a":1,"a":2}"#,
            r#""\ud800""#,
            r#""\udc00x""#,
            "01",
            "[1,]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn jcs_sorts_by_utf16_and_escapes() {
        let v = parse("{\"b\":[1, -2],\"a\":\"\\u001f\\u00e9\",\"\u{1F600}\":0,\"\u{FB33}\":1}").unwrap();
        assert_eq!(jcs(&v), "{\"a\":\"\\u001fé\",\"b\":[1,-2],\"\u{1F600}\":0,\"\u{FB33}\":1}");
        assert!(is_jcs(r#"{"a":null,"b":true}"#));
        assert!(!is_jcs(r#"{"b":true,"a":null}"#));
        assert!(!is_jcs("{\"a\": 1}"));
    }
}
