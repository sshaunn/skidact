use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "crates/skidact-core must be two levels below workspace root".to_owned())
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn crate_dirs(root: &Path) -> Result<Vec<PathBuf>, String> {
    let crates_dir = root.join("crates");
    let entries = fs::read_dir(&crates_dir)
        .map_err(|e| format!("failed to read_dir {}: {e}", crates_dir.display()))?;
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn all_crate_src_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for crate_dir in crate_dirs(root)? {
        let src_dir = crate_dir.join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, &mut files)?;
        }
    }
    files.sort();
    Ok(files)
}

fn has_dependency_key(cargo_toml: &str, dep_name: &str) -> bool {
    let mut in_deps = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_matches(|c| c == '[' || c == ']').trim();
            in_deps = header == "dependencies"
                || header == "dev-dependencies"
                || header == "build-dependencies"
                || header.ends_with(".dependencies")
                || header.ends_with(".dev-dependencies")
                || header.ends_with(".build-dependencies");
            continue;
        }
        if in_deps {
            if let Some((lhs, _)) = line.split_once('=') {
                let key = lhs.trim().trim_matches('"').trim_matches('\'');
                if key == dep_name {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn invariant_1_strict_crate_dag() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };

    let Ok(core_toml) = read_text(&root.join("crates/skidact-core/Cargo.toml")) else {
        panic!("failed to read crates/skidact-core/Cargo.toml");
    };
    for forbidden in ["tokio", "iroh", "cidre", "skidact-net", "skidact-os"] {
        assert!(
            !has_dependency_key(&core_toml, forbidden),
            "crates/skidact-core/Cargo.toml must forbid dependency `{forbidden}`"
        );
    }

    let Ok(os_toml) = read_text(&root.join("crates/skidact-os/Cargo.toml")) else {
        panic!("failed to read crates/skidact-os/Cargo.toml");
    };
    for forbidden in ["tokio", "iroh", "skidact-net"] {
        assert!(
            !has_dependency_key(&os_toml, forbidden),
            "crates/skidact-os/Cargo.toml must forbid dependency `{forbidden}`"
        );
    }
}

#[test]
fn invariant_2_forbid_unsafe_code() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    for crate_name in ["skidact-core", "skidact-net", "skidact-os"] {
        let lib_path = root.join("crates").join(crate_name).join("src/lib.rs");
        let Ok(content) = read_text(&lib_path) else {
            panic!("failed to read {}", lib_path.display());
        };
        assert!(
            content.contains("#![forbid(unsafe_code)]"),
            "{} must contain `#![forbid(unsafe_code)]`",
            lib_path.display()
        );
    }

    let Ok(files) = all_crate_src_files(&root) else {
        panic!("failed to list crate src files");
    };
    for path in files {
        let Ok(content) = read_text(&path) else {
            panic!("failed to read {}", path.display());
        };
        assert!(
            !content.contains("unsafe {") && !content.contains("unsafe fn"),
            "forbidden `unsafe` construct found in {}",
            path.display()
        );
    }
}

#[test]
fn invariant_3_os_ax_no_foreground_focus_stealing() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    let Ok(os_toml) = read_text(&root.join("crates/skidact-os/Cargo.toml")) else {
        panic!("failed to read crates/skidact-os/Cargo.toml");
    };
    let mut in_features = false;
    for raw_line in os_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_features = line == "[features]";
            continue;
        }
        if in_features {
            if let Some((lhs, rhs)) = line.split_once('=') {
                if lhs.trim() == "default" {
                    assert!(
                        !rhs.contains("foreground-input"),
                        "crates/skidact-os/Cargo.toml default features must NOT contain `foreground-input`: {line}"
                    );
                }
            }
        }
    }

    let ax_dir = root.join("crates/skidact-os/src/ax");
    let mut ax_files = Vec::new();
    let res = collect_rs_files(&ax_dir, &mut ax_files);
    assert!(res.is_ok(), "failed to list ax files: {res:?}");
    assert!(
        !ax_files.is_empty(),
        "expected .rs files under {}",
        ax_dir.display()
    );

    let forbidden = [
        "activate_ignoring_other_apps",
        "CGEventPost",
        "Event::post",
        "ForegroundFocusConsent",
        "bring_to_front",
        "set_frontmost",
    ];
    for path in ax_files {
        let Ok(content) = read_text(&path) else {
            panic!("failed to read {}", path.display());
        };
        for needle in forbidden {
            assert!(
                !content.contains(needle),
                "forbidden foreground/focus-stealing symbol `{needle}` found in {}",
                path.display()
            );
        }
    }
}

#[test]
fn invariant_4_zero_mcp_or_app_contamination() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    let forbidden = [
        "jsonrpc",
        "skidact-mcp",
        "skidact_execute_approved",
        "obsidian",
        "lark-cli",
        "anyapp",
    ];
    let Ok(files) = all_crate_src_files(&root) else {
        panic!("failed to list crate src files");
    };
    for path in files {
        let Ok(content) = read_text(&path) else {
            panic!("failed to read {}", path.display());
        };
        for needle in forbidden {
            assert!(
                !content.contains(needle),
                "forbidden MCP/app symbol `{needle}` found in {}",
                path.display()
            );
        }
    }
}

#[test]
fn invariant_5_clippy_disallowed_methods() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    let Ok(clippy_toml) = read_text(&root.join("clippy.toml")) else {
        panic!("failed to read clippy.toml");
    };
    let required = [
        "std::thread::sleep",
        "tokio::time::sleep",
        "tokio::time::sleep_until",
        "std::fs::File::set_len",
        "std::io::Read::read_to_string",
        "std::io::Read::read_to_end",
        "std::io::stdin",
    ];
    for method in required {
        assert!(
            clippy_toml.contains(method),
            "clippy.toml missing disallowed method `{method}`"
        );
    }
}

#[test]
fn invariant_6_production_file_line_limit() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    let Ok(files) = all_crate_src_files(&root) else {
        panic!("failed to list crate src files");
    };
    for path in files {
        let Ok(content) = read_text(&path) else {
            panic!("failed to read {}", path.display());
        };
        let line_count = content.lines().count();
        assert!(
            line_count <= 400,
            "{} has {} lines (limit is <= 400)",
            path.display(),
            line_count
        );
    }
}

#[test]
fn invariant_7_zero_bin_targets_in_crates() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    let Ok(dirs) = crate_dirs(&root) else {
        panic!("failed to list crate dirs");
    };
    for crate_dir in dirs {
        let cargo_path = crate_dir.join("Cargo.toml");
        if cargo_path.is_file() {
            let Ok(content) = read_text(&cargo_path) else {
                panic!("failed to read {}", cargo_path.display());
            };
            assert!(
                !content.contains("[[bin]]"),
                "{} must not define [[bin]] targets",
                cargo_path.display()
            );
        }
    }
}
