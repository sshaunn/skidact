use std::fs;
use std::path::Path;

#[test]
fn linux_kernel_mode_workspace_invariants() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // 1. Exactly 3 crates in Cargo.toml, version 0.6.0, 0 [[bin]], 0 labs/.
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("version = \"0.6.0\""), "must be 0.6.0");
    assert!(cargo_toml.contains("\"crates/skidact-auth\""));
    assert!(cargo_toml.contains("\"mods/mod-net\""));
    assert!(cargo_toml.contains("\"mods/mod-gate\""));
    for forbidden in [
        "skidact-wire",
        "skidact-bus",
        "mod-rpc",
        "mod-mcp",
        "skidact-gate",
        "labs",
    ] {
        assert!(
            !cargo_toml.contains(forbidden),
            "forbidden entry `{forbidden}` in root Cargo.toml"
        );
    }
    assert!(
        !root.join("labs").exists(),
        "labs/ must not exist in kernel"
    );
    assert!(
        !root.join("bins").exists(),
        "bins/ must not exist in kernel"
    );
    assert!(
        !root.join("mods/mod-mcp").exists(),
        "mods/mod-mcp must not exist"
    );

    // 2. Lateral & dependency isolation.
    let auth_toml = fs::read_to_string(root.join("crates/skidact-auth/Cargo.toml")).unwrap();
    assert!(!auth_toml.contains("mod-net") && !auth_toml.contains("mod-gate"));

    let net_toml = fs::read_to_string(root.join("mods/mod-net/Cargo.toml")).unwrap();
    assert!(!net_toml.contains("mod-gate") && !net_toml.contains("[[bin]]"));

    let gate_toml = fs::read_to_string(root.join("mods/mod-gate/Cargo.toml")).unwrap();
    assert!(
        !gate_toml.contains("mod-net")
            && !gate_toml.contains("tokio")
            && !gate_toml.contains("iroh")
            && !gate_toml.contains("[[bin]]"),
        "mod-gate must have zero mod-net, tokio, iroh, or [[bin]]"
    );

    // 3. Zero MCP or domain symbols anywhere in kernel source.
    let mut stack = vec![root.join("crates"), root.join("mods")];
    while let Some(dir) = stack.pop() {
        for ent in fs::read_dir(&dir).unwrap() {
            let p = ent.unwrap().path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs")
                && p.components().any(|c| c.as_os_str() == "src")
            {
                let txt = fs::read_to_string(&p).unwrap();
                for sym in [
                    "McpHost",
                    "McpRpcReq",
                    "ToolRegistry",
                    "serve_mcp_stdio",
                    "CidreAx",
                    "ScopedVault",
                    "DlpRedactor",
                ] {
                    assert!(
                        !txt.contains(sym),
                        "domain/MCP symbol `{sym}` leaked into kernel file {}",
                        p.display()
                    );
                }
            }
        }
    }
}
