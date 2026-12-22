use std::collections::BTreeSet;
use std::process::Command;

#[test]
fn architecture_dependency_invariants() {
    assert!(include_str!("../../skidact-wire/src/lib.rs").contains("#![no_std]"));

    let out = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--workspace",
            "--depth",
            "1",
            "--edges",
            "normal",
            "--no-dedupe",
            "--prefix",
            "none",
            "--offline",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tree = String::from_utf8(out.stdout).unwrap();

    let mut zone1_rt_deps = BTreeSet::new();
    for block in tree.split("\n\n").filter(|b| !b.trim().is_empty()) {
        let mut lines = block.lines();
        let pkg = lines.next().unwrap();
        let deps: Vec<&str> = lines.collect();
        if pkg.starts_with("skidact-wire ") {
            assert!(deps.is_empty(), "skidact-wire must have 0 deps: {deps:?}");
        }
        if pkg.contains("/crates/") {
            assert!(
                !deps
                    .iter()
                    .any(|d| d.contains("/mods/") || d.contains("/bins/")),
                "Zone-1 crate {pkg} must not depend on mods/* or bins/*: {deps:?}"
            );
            for d in &deps {
                if !d.contains('(') {
                    zone1_rt_deps.insert(d.split_whitespace().next().unwrap());
                }
            }
        }
        if pkg.contains("/mods/") {
            assert!(
                !deps
                    .iter()
                    .any(|d| d.contains("/mods/") || d.contains("/bins/")),
                "Zone-2 module {pkg} must not depend on mods/* or bins/*: {deps:?}"
            );
        }
        if pkg.contains("/bins/") {
            assert!(
                !deps.iter().any(|d| d.contains("/bins/")),
                "Binary {pkg} must not depend on other bins/*: {deps:?}"
            );
        }
    }
    assert!(
        zone1_rt_deps.len() <= 8,
        "Zone-1 runtime deps > 8: {zone1_rt_deps:?}"
    );
}
