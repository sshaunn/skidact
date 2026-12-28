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

fn is_dep_section(header: &str, include_dev: bool) -> bool {
    header == "dependencies"
        || header == "build-dependencies"
        || header.ends_with(".dependencies")
        || header.ends_with(".build-dependencies")
        || (include_dev && (header == "dev-dependencies" || header.ends_with(".dev-dependencies")))
}

fn is_dep_subtable(header: &str, dep_name: &str, include_dev: bool) -> bool {
    let secs: &[&str] = if include_dev {
        &["dependencies", "dev-dependencies", "build-dependencies"]
    } else {
        &["dependencies", "build-dependencies"]
    };
    secs.iter().any(|sec| {
        let suffix = format!("{sec}.{dep_name}");
        header == suffix || header.ends_with(&format!(".{suffix}"))
    })
}

fn is_any_dep_subtable(header: &str, include_dev: bool) -> bool {
    let pats: &[&str] = if include_dev {
        &["dependencies.", "dev-dependencies.", "build-dependencies."]
    } else {
        &["dependencies.", "build-dependencies."]
    };
    pats.iter()
        .any(|pat| header.starts_with(pat) || header.contains(&format!(".{pat}")))
}

fn has_package_rename(rhs: &str, dep_name: &str) -> bool {
    let double = format!("package = \"{dep_name}\"");
    let single = format!("package = '{dep_name}'");
    let compact_double = format!("package=\"{dep_name}\"");
    let compact_single = format!("package='{dep_name}'");
    rhs.contains(&double)
        || rhs.contains(&single)
        || rhs.contains(&compact_double)
        || rhs.contains(&compact_single)
}

fn has_dependency_key(cargo_toml: &str, dep_name: &str, include_dev: bool) -> bool {
    let mut in_deps = false;
    let mut in_dep_subtable = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_matches(|c| c == '[' || c == ']').trim();
            if is_dep_subtable(header, dep_name, include_dev) {
                return true;
            }
            in_deps = is_dep_section(header, include_dev);
            in_dep_subtable = is_any_dep_subtable(header, include_dev);
            continue;
        }
        if in_deps {
            if let Some((lhs, rhs)) = line.split_once('=') {
                let key = lhs.trim().trim_matches('"').trim_matches('\'');
                if key == dep_name || has_package_rename(rhs, dep_name) {
                    return true;
                }
            }
        } else if in_dep_subtable && let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim().trim_matches('"').trim_matches('\'');
            if key == "package" {
                let val = rhs.trim().trim_matches('"').trim_matches('\'');
                if val == dep_name {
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
    for forbidden in [
        "tokio",
        "iroh",
        "cidre",
        "serde_json",
        "skidact-net",
        "skidact-os",
    ] {
        let include_dev = forbidden != "serde_json";
        assert!(
            !has_dependency_key(&core_toml, forbidden, include_dev),
            "crates/skidact-core/Cargo.toml must forbid dependency `{forbidden}`"
        );
    }

    let Ok(net_toml) = read_text(&root.join("crates/skidact-net/Cargo.toml")) else {
        panic!("failed to read crates/skidact-net/Cargo.toml");
    };
    for forbidden in ["skidact-os", "cidre"] {
        assert!(
            !has_dependency_key(&net_toml, forbidden, true),
            "crates/skidact-net/Cargo.toml must forbid dependency `{forbidden}`"
        );
    }

    let Ok(os_toml) = read_text(&root.join("crates/skidact-os/Cargo.toml")) else {
        panic!("failed to read crates/skidact-os/Cargo.toml");
    };
    for forbidden in ["tokio", "iroh", "skidact-net"] {
        assert!(
            !has_dependency_key(&os_toml, forbidden, true),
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
            !content.contains("unsafe {")
                && !content.contains("unsafe fn")
                && !content.contains("unsafe impl")
                && !content.contains("unsafe trait")
                && !content.contains("unsafe extern"),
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
    let forbidden_default_features = ["foreground-input", "capture", "clipboard"];
    let mut in_features = false;
    let mut in_default_array = false;
    for raw_line in os_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_features = line == "[features]";
            in_default_array = false;
            continue;
        }
        if in_features {
            if in_default_array {
                for feat in forbidden_default_features {
                    assert!(
                        !line.contains(feat),
                        "crates/skidact-os/Cargo.toml default features must NOT contain `{feat}`: {line}"
                    );
                }
                if line.contains(']') {
                    in_default_array = false;
                }
                continue;
            }
            if let Some((lhs, rhs)) = line.split_once('=')
                && lhs.trim() == "default"
            {
                for feat in forbidden_default_features {
                    assert!(
                        !rhs.contains(feat),
                        "crates/skidact-os/Cargo.toml default features must NOT contain `{feat}`: {line}"
                    );
                }
                if rhs.contains('[') && !rhs.contains(']') {
                    in_default_array = true;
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
        ".post(",
        "ForegroundFocusConsent",
        "bring_to_front",
        "set_frontmost",
        "ax::attr::frontmost",
        "ax::action::raise",
        "Pasteboard",
        "NSPasteboard",
        "ScreenshotManager",
        "ShareableContent",
        "capture_image",
        "crate::clipboard",
        "crate::capture",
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
        "fuckuu",
        "h264",
        "hevc",
        "ffmpeg",
    ];
    let Ok(files) = all_crate_src_files(&root) else {
        panic!("failed to list crate src files");
    };
    for path in files {
        let Ok(content) = read_text(&path) else {
            panic!("failed to read {}", path.display());
        };
        let lower = content.to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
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
        "iroh::endpoint::Builder::proxy_from_env",
        "std::env::set_var",
        "std::env::remove_var",
        "std::process::exit",
        "std::process::abort",
    ];
    for method in required {
        assert!(
            clippy_toml.contains(method),
            "clippy.toml missing disallowed method `{method}`"
        );
    }
}

#[test]
fn invariant_8_zero_env_var_reads_in_crate_src() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    let Ok(files) = all_crate_src_files(&root) else {
        panic!("failed to list crate src files");
    };
    let forbidden = [
        "std::env::var",
        "std::env::vars",
        "env::var(",
        "env::var_os(",
        "env::vars(",
        ".proxy_from_env(",
    ];
    for path in files {
        let Ok(content) = read_text(&path) else {
            panic!("failed to read {}", path.display());
        };
        for needle in forbidden {
            assert!(
                !content.contains(needle),
                "ambient authority `{needle}` found in {}",
                path.display()
            );
        }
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
        let main_rs = crate_dir.join("src/main.rs");
        assert!(!main_rs.exists(), "{} must not exist", main_rs.display());
        let bin_dir = crate_dir.join("src/bin");
        assert!(!bin_dir.exists(), "{} must not exist", bin_dir.display());
    }
}

#[test]
fn invariant_9_zero_allow_attributes_in_crate_src() {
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
        assert!(
            !content.contains("#[allow(") && !content.contains("#![allow("),
            "forbidden allow attribute found in {}",
            path.display()
        );
    }
}

#[test]
fn invariant_10_forbid_expect_used_in_crate_libs() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };
    for crate_name in ["skidact-core", "skidact-net", "skidact-os"] {
        let lib_path = root.join("crates").join(crate_name).join("src/lib.rs");
        let Ok(content) = read_text(&lib_path) else {
            panic!("failed to read {}", lib_path.display());
        };
        assert!(
            content.contains("#![cfg_attr(not(test), forbid(clippy::expect_used))]"),
            "{} must contain `#![cfg_attr(not(test), forbid(clippy::expect_used))]`",
            lib_path.display()
        );
    }
}

#[test]
fn invariant_11_crate_licenses_and_fixtures_match_root() {
    let Ok(root) = workspace_root() else {
        panic!("workspace_root failed");
    };

    let root_license = fs::read(root.join("LICENSE"))
        .unwrap_or_else(|e| panic!("failed to read root LICENSE: {e}"));
    for crate_name in ["skidact-core", "skidact-net", "skidact-os"] {
        let crate_dir = root.join("crates").join(crate_name);
        let crate_license = crate_dir.join("LICENSE");
        let crate_bytes = fs::read(&crate_license)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", crate_license.display()));
        assert_eq!(
            crate_bytes,
            root_license,
            "{} must be byte-identical to root LICENSE",
            crate_license.display(),
        );
        for legacy in ["LICENSE-MIT", "LICENSE-APACHE"] {
            assert!(
                !crate_dir.join(legacy).exists() && !root.join(legacy).exists(),
                "legacy license file {legacy} must not exist"
            );
        }
    }

    let compat_dir = root.join("compat/v1.0");
    let fixtures_dir = root.join("crates/skidact-core/tests/fixtures/v1.0");
    let compat_entries = fs::read_dir(&compat_dir)
        .unwrap_or_else(|e| panic!("failed to read_dir {}: {e}", compat_dir.display()));
    let mut checked = 0usize;
    for entry in compat_entries {
        let entry = entry.unwrap_or_else(|e| panic!("read_dir entry error: {e}"));
        let src = entry.path();
        if src.is_file() {
            let name = entry.file_name();
            let dst = fixtures_dir.join(&name);
            let src_bytes =
                fs::read(&src).unwrap_or_else(|e| panic!("failed to read {}: {e}", src.display()));
            let dst_bytes =
                fs::read(&dst).unwrap_or_else(|e| panic!("failed to read {}: {e}", dst.display()));
            assert_eq!(
                dst_bytes,
                src_bytes,
                "{} must be byte-identical to {}",
                dst.display(),
                src.display()
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 3,
        "expected at least 3 compat/v1.0 fixture files, found {checked}"
    );
}
