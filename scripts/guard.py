#!/usr/bin/env python3
"""Zero-dep architectural guard & MAP.md generator for skidact."""
import json, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOMAIN_NOUNS = {"ai", "llm", "mcp", "screen", "android", "ios", "photoshop", "browser", "wechat", "feishu", "lark", "copilot", "gui"}
BANNED_ATTR_LINTS = {"unsafe_code", "dead_code", "unused_imports", "unwrap_used", "expect_used", "panic", "indexing_slicing", "todo", "unimplemented", "dbg_macro"}
SLEEP_RE = re.compile(r"\b(?:thread::sleep|time::sleep|sleep_until)\s*\(")
PUB_RE = re.compile(r"\bpub(?:\s*\([^)]+\))?\s+(?:async\s+)?(?:unsafe\s+)?(fn|struct|enum|trait|type|const|mod)\s+([A-Za-z_][A-Za-z0-9_]*)")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

def strip_rust(src: str, keep_tests: bool = False) -> str:
    out, n, i, depth, test_depth = [], len(src), 0, 0, None
    pending_test = False
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            lvl, i = 1, i + 2
            while i < n and lvl > 0:
                if src[i : i + 2] == "/*":
                    lvl += 1; i += 2
                elif src[i : i + 2] == "*/":
                    lvl -= 1; i += 2
                else:
                    if src[i] == "\n": out.append("\n")
                    i += 1
            continue
        if c == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and src[j] == "#": j += 1
            if j < n and src[j] == '"':
                hashes = j - (i + 1); i = j + 1; end_seq = '"' + "#" * hashes
                out.append('"')
                while i < n and not src.startswith(end_seq, i):
                    if src[i] == "\n": out.append("\n")
                    i += 1
                i += len(end_seq); out.append('"'); continue
        if c == '"':
            i += 1; out.append('"')
            while i < n:
                if src[i] == "\\": i += 2; continue
                if src[i] == "\n": out.append("\n")
                if src[i] == '"': i += 1; break
                i += 1
            out.append('"'); continue
        if not keep_tests and src.startswith("#[cfg(test)]", i):
            pending_test = True
        if c == "{":
            depth += 1
            if pending_test and test_depth is None:
                test_depth = depth; pending_test = False
        elif c == "}":
            if test_depth is not None and depth == test_depth:
                test_depth = None
            depth = max(0, depth - 1)
        if test_depth is None:
            out.append(c)
        elif c == "\n":
            out.append("\n")
        i += 1
    return "".join(out)

def split_ident_tokens(ident: str):
    parts = []
    for seg in ident.split("_"):
        parts.extend(re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?=[A-Z]|$)", seg))
    return [p.lower() for p in parts if p]

def prod_loc_and_max_fn(clean: str):
    lines = [ln for ln in clean.splitlines() if ln.strip()]
    max_fn, in_fn, fn_depth, fn_lines, depth = 0, False, 0, 0, 0
    for ln in clean.splitlines():
        s = ln.strip()
        if not in_fn and re.search(r"\bfn\s+[A-Za-z_]", s) and "{" in s:
            in_fn, fn_depth, fn_lines = True, depth + s.count("{") - s.count("}"), 1
        elif in_fn:
            if s: fn_lines += 1
            if depth + s.count("{") - s.count("}") < fn_depth:
                max_fn = max(max_fn, fn_lines); in_fn = False
        depth += s.count("{") - s.count("}")
        if in_fn and depth < fn_depth:
            max_fn = max(max_fn, fn_lines); in_fn = False
    return len(lines), max_fn

def cargo_meta():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home() / '.cargo/bin'}:{env.get('PATH', '')}"
    raw = subprocess.check_output(["cargo", "metadata", "--format-version", "1"], cwd=ROOT, env=env, text=True)
    return json.loads(raw)

def analyze(meta):
    ws = set(meta["workspace_members"])
    pkgs = {p["id"]: p for p in meta["packages"] if p["id"] in ws}
    resolve = {n["id"]: n for n in meta["resolve"]["nodes"]}
    rt_ext, dev_ext, stats = set(), set(), []
    for pid, p in sorted(pkgs.items(), key=lambda kv: kv[1]["manifest_path"]):
        rel_dir = Path(p["manifest_path"]).parent.relative_to(ROOT).as_posix()
        ext_rt = sorted({d["name"] for d in p["dependencies"] if d.get("kind") is None and d.get("path") is None})
        ext_dev = sorted({d["name"] for d in p["dependencies"] if d.get("kind") == "dev" and d.get("path") is None})
        int_deps = sorted({Path(pkgs[d["pkg"]]["manifest_path"]).parent.name for d in resolve[pid]["deps"] if d["pkg"] in pkgs and any(dk.get("kind") is None for dk in d.get("dep_kinds", []))})
        if rel_dir.startswith("crates/"):
            rt_ext.update(ext_rt); dev_ext.update(ext_dev)
        files = []
        for rs in sorted((ROOT / rel_dir / "src").rglob("*.rs")):
            raw = rs.read_text(encoding="utf-8")
            clean = strip_rust(raw, keep_tests=False)
            loc, max_fn = prod_loc_and_max_fn(clean)
            pubs = [f"{m.group(1)} {m.group(2)}" for m in PUB_RE.finditer(clean)]
            files.append((rs.relative_to(ROOT / rel_dir).as_posix(), loc, max_fn, pubs, raw, clean))
        stats.append({"name": p["name"], "dir": rel_dir, "ext_rt": ext_rt, "ext_dev": ext_dev, "int_deps": int_deps, "files": files, "loc": sum(f[1] for f in files)})
    return stats, sorted(rt_ext), sorted(dev_ext)

def scan_labs():
    labs_dir = ROOT / "labs"
    if not labs_dir.exists():
        return []
    out = []
    for d in sorted(labs_dir.iterdir()):
        if not d.is_dir():
            continue
        toml = d / "Cargo.toml"
        exp = None
        if toml.exists():
            for ln in toml.read_text(encoding="utf-8").splitlines()[:10]:
                m = re.match(r"^\s*#\s*expires:\s*(\d{4}-\d{2}-\d{2})\s*$", ln)
                if m:
                    exp = m.group(1)
                    break
        out.append((d.name, exp))
    return out

def render_map(stats, rt_ext, dev_ext, labs):
    lib_loc = sum(s["loc"] for s in stats if s["dir"].startswith("crates/") and s["name"] != "skidact-cli")
    cli_loc = sum(s["loc"] for s in stats if s["name"] == "skidact-cli")
    max_file = max((f[1] for s in stats for f in s["files"]), default=0)
    wire_deps = next((len(s["ext_rt"]) for s in stats if s["name"] == "skidact-wire"), 0)
    mods = sorted(d.name for d in (ROOT / "mods").iterdir() if d.is_dir()) if (ROOT / "mods").exists() else []
    lab_labels = [f"{n} (expires {e})" if e else f"{n} (MISSING expires)" for n, e in labs]
    out = ["# `skidact` Global Map (auto-generated by `make map`)", "",
           "| Metric | Current | Budget |", "|---|---:|---:|",
           f"| Core Lib Prod LoC (`wire+auth+bus+ipc`) | {lib_loc} | 1700 |",
           f"| CLI Prod LoC (`skidact-cli`) | {cli_loc} | 200 |",
           f"| Max File Prod LoC | {max_file} | 280 |",
           f"| `skidact-wire` Direct Runtime Deps | {wire_deps} | 0 |",
           f"| Unique Direct Runtime Deps (`crates/*`) | {len(rt_ext)} | 8 |",
           f"| Direct Dev Deps (`crates/*`) | {len(dev_ext)} | 3 |", "",
           f"- **Runtime Deps (`crates/*`)**: {', '.join(rt_ext) or 'none'}",
           f"- **Dev Deps (`crates/*`)**: {', '.join(dev_ext) or 'none'}", "", "## Crates & Public Surface"]
    for s in stats:
        out.append(f"- **`{s['name']}`** ({s['loc']} LoC) -> int:[{','.join(s['int_deps'])}] rt:[{','.join(s['ext_rt'])}]")
        for fp, loc, _, pubs, _, _ in s["files"]:
            out.append(f"  - `{fp}` ({loc}L): {', '.join(pubs[:8]) or 'internal'}")
    out += ["", f"## Zones: `mods/`={mods or ['empty']} | `labs/`={lab_labels or ['empty']}"]
    return "\n".join(out) + "\n"

def check_crate_deps(s):
    if s["dir"].startswith("crates/") and any(d.startswith("mod-") for d in s["int_deps"]):
        return [f"{s['name']} (Zone 1) must not depend on mods/*: {s['int_deps']}"]
    if s["dir"].startswith("mods/") and any(d.startswith("mod-") for d in s["int_deps"]):
        return [f"{s['name']} has lateral mod dep: {s['int_deps']}"]
    return []

def run_checks(stats, rt_ext, labs):
    errs = []
    lib_loc = sum(s["loc"] for s in stats if s["dir"].startswith("crates/") and s["name"] != "skidact-cli")
    cli_loc = sum(s["loc"] for s in stats if s["name"] == "skidact-cli")
    if lib_loc > 1700: errs.append(f"core lib LoC {lib_loc} > 1700")
    if cli_loc > 200: errs.append(f"cli LoC {cli_loc} > 200")
    if len(rt_ext) > 8: errs.append(f"runtime deps {len(rt_ext)} > 8: {rt_ext}")
    for name, exp in labs:
        if not exp: errs.append(f"labs/{name}/Cargo.toml missing '# expires: YYYY-MM-DD' in top 10 lines")
    for s in stats:
        if s["name"] == "skidact-wire" and (s["ext_rt"] or s["int_deps"]):
            errs.append(f"skidact-wire must have 0 deps, got int={s['int_deps']} ext={s['ext_rt']}")
        if s["dir"].startswith("mods/") and s["loc"] > 800:
            errs.append(f"{s['name']}: {s['loc']} LoC > 800")
        errs.extend(check_crate_deps(s))
        for fp, loc, max_fn, _, raw, clean in s["files"]:
            if loc > 280: errs.append(f"{s['dir']}/{fp}: {loc} LoC > 280")
            if max_fn > 60: errs.append(f"{s['dir']}/{fp}: fn {max_fn} LoC > 60")
            if s["name"] == "skidact-wire" and fp == "src/lib.rs" and "#![no_std]" not in clean:
                errs.append("skidact-wire/src/lib.rs missing #![no_std]")
            for m in re.finditer(r"#\[(?:allow|expect)\(([^)]+)\)\]", clean):
                if any(b in m.group(1) for b in BANNED_ATTR_LINTS):
                    errs.append(f"{s['dir']}/{fp}: banned #[allow/#[expect]({m.group(1)})")
            if s["dir"].startswith("crates/"):
                bad_fn = [t for t in split_ident_tokens(Path(fp).stem) if t in DOMAIN_NOUNS]
                if bad_fn: errs.append(f"{s['dir']}/{fp}: domain noun in filename {bad_fn}")
                for im in IDENT_RE.finditer(clean):
                    hits = [t for t in split_ident_tokens(im.group(0)) if t in DOMAIN_NOUNS]
                    if hits: errs.append(f"{s['dir']}/{fp}: domain noun '{im.group(0)}' ({hits})")
            if SLEEP_RE.search(strip_rust(raw, keep_tests=True)):
                errs.append(f"{s['dir']}/{fp}: forbidden sleep call")
        for tf in sorted((ROOT / s["dir"]).glob("tests/*.rs")) + sorted((ROOT / s["dir"]).glob("benches/*.rs")):
            if SLEEP_RE.search(strip_rust(tf.read_text(encoding="utf-8"), keep_tests=True)):
                errs.append(f"{tf.relative_to(ROOT)}: forbidden sleep call")
    map_file = ROOT / "docs/MAP.md"
    if not map_file.exists(): errs.append("docs/MAP.md missing (run make map)")
    elif len(map_file.read_text(encoding="utf-8").splitlines()) > 150: errs.append("docs/MAP.md > 150 lines")
    return errs

def self_test():
    assert not SLEEP_RE.search(strip_rust('// thread::sleep(1)\nlet x = "thread::sleep(1)";\nlet y = asleep(1);'))
    assert SLEEP_RE.search(strip_rust("fn t() { std::thread::sleep(dur); }"))
    assert "screen" not in strip_rust('#[cfg(test)]\nmod tests { fn t() { let _ = "screen.x"; } }\npub fn ok() {}')
    assert "#[expect(clippy::unwrap_used)]" in strip_rust("pub fn f() { #[expect(clippy::unwrap_used)] let _ = 1; }")
    assert [t for t in split_ident_tokens("ai_handler") if t in DOMAIN_NOUNS] == ["ai"]
    assert not [t for t in split_ident_tokens("main_detail") if t in DOMAIN_NOUNS]
    assert check_crate_deps({"name": "skidact-bus", "dir": "crates/skidact-bus", "int_deps": ["mod-net"]})
    assert not check_crate_deps({"name": "mod-net", "dir": "mods/mod-net", "int_deps": ["skidact-bus"]})
    assert re.match(r"^\s*#\s*expires:\s*(\d{4}-\d{2}-\d{2})\s*$", "# expires: 2027-01-20")
    print("guard.py self-test OK")

def main():
    args = sys.argv[1:]
    if args == ["--self-test"]: return self_test()
    meta = cargo_meta()
    stats, rt_ext, dev_ext = analyze(meta)
    labs = scan_labs()
    if args[:1] == ["map"]:
        rendered = render_map(stats, rt_ext, dev_ext, labs)
        target = ROOT / "docs/MAP.md"
        if args[1:2] == ["--check"]:
            if not target.exists() or target.read_text(encoding="utf-8") != rendered:
                sys.exit("docs/MAP.md out of date; run make map")
            return
        target.write_text(rendered, encoding="utf-8")
        print(f"wrote {target.relative_to(ROOT)} ({len(rendered.splitlines())} lines)")
        return
    if args[:1] == ["check"]:
        errs = run_checks(stats, rt_ext, labs)
        rendered = render_map(stats, rt_ext, dev_ext, labs)
        target = ROOT / "docs/MAP.md"
        if not target.exists() or target.read_text(encoding="utf-8") != rendered:
            errs.append("docs/MAP.md out of date (run make map)")
        if errs:
            for e in errs: print(f"GUARD FAIL: {e}", file=sys.stderr)
            sys.exit(1)
        print("guard check OK")
        return
    sys.exit("usage: guard.py [--self-test | map [--check] | check]")

if __name__ == "__main__":
    main()
