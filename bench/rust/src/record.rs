//! One line of bench/results/raw/rust.jsonl, as bench/README.md fixes it.
use crate::bench::Bench;
use crate::measure::Measured;
use std::fmt::Write as _;

/// Formats one record as a JSON object on a single line.
pub fn record(lib: &str, version: &str, b: &Bench, m: &Measured) -> String {
    let ns = (m.ns_per_op * 10.0).round() / 10.0;
    let mb = if b.size == 0 {
        "null".to_string()
    } else {
        format!("{}", (b.size as f64 / m.ns_per_op * 1000.0 * 10.0).round() / 10.0)
    };
    let mut line = String::new();
    write!(
        line,
        "{{\"harness\":\"rust\",\"lang\":\"rust\",\"lib\":{},\"lib_version\":{},\"op\":{},\"size\":{},\"iters\":{},\"ns_per_op\":{},\"mb_per_s\":{},\"notes\":{}}}",
        quote(lib), quote(version), quote(b.op), b.size, m.iters, ns, mb, quote(&b.notes)
    )
    .expect("format");
    line
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                write!(out, "\\u{:04x}", c as u32).expect("format");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
