# Skidact 架构与 LTS 1.x 宪章

> **唯一事实源 (Single Source of Truth)** · 状态：`active` · 基线：`v1.0.0-rc.6`（约束 `v0.15+` 与 Rolling `1.x` LTS）。
> 任何对本宪章原则的修改或临时例外，必须经由 ADR 记录理由、边界与回收期限；`#[allow(...)]` 必须附带 `reason`，生产代码严禁绕过 `forbid` 红线。

---

## 第 I 章：结构、安全与行为硬边界

1. **3-Crate 对外纯净底座 + 物理隔离**：
   - 对外仅发布 `skidact-core` (L0) / `skidact-net` (L1) / `skidact-os` (L1) 单向 DAG：`core` 零网络/异步、`net` 禁止依赖 `os`、`os` 禁止依赖 `tokio`/`iroh`/`net`。
   - `skidact-core` 为唯一允许公开透出的内部工作区依赖。
   - 易变产品/编排/CLI/MCP/FFI 胶水隔离至 `adapters/*`（如 `adapters/skidact-mcp`、`adapters/skidact-ffi`）或 `--cfg skidact_unstable`；L3 应用（`AnyApp`/`FuckUU`）物理分仓隔离。
2. **零 `unsafe` 与未来多平台铁笼边界（ADR-06 / B1）**：
   - 对外 3 个公共 crate 永久 `#![forbid(unsafe_code)]`。
   - 未来接入 Windows/Linux 优先使用成熟安全封装；确需自写 raw FFI 时物理隔离至独立内部笼子 crate（如 `skidact-os-sys`）单独审计。
3. **结构红线**：
   - **AX 零抢焦点**：`skidact-os` 默认特性禁止包含 `foreground-input`/`capture`/`clipboard`；`src/ax/` 严禁前台激活、抓屏或剪贴板调用。
   - **零名词污染、零 bin、文件有界**：`crates/*/src/**` 严禁出现 `jsonrpc`、`skidact-mcp`、`obsidian`、`lark-cli`、`anyapp`、`fuckuu`、`h264`、`hevc`、`ffmpeg`；严禁 `[[bin]]` 或 `src/main.rs`；生产源码单文件严格 `<= 400` 行。
4. **零 Panic、禁强退与 FFI 友好**：
   - 外部输入永不 panic（`unwrap_used`、`panic`、`indexing_slicing`、`todo`、`unimplemented`、`dbg_macro`、`disallowed_methods` 均为 `forbid`；`expect_used` 根工作区 `deny`、所有公开 crate `lib.rs` 显式 `#![cfg_attr(not(test), forbid(clippy::expect_used))]`）。
   - `clippy.toml` 禁用 `std::process::{exit,abort}`、`std::env::{set_var,remove_var}`、`iroh::endpoint::Builder::proxy_from_env` 及 `sleep`/`File::set_len`/`Read::read_to_{string,end}`/`stdin`（RNG 失败返回 `Err`）。
   - **FFI 友好三条硬标准**：① 禁 `exit/abort`；② 跨线程回调统一 `'static + Send + Sync`；③ 核心状态机与传输句柄提供非泛型具体类型或 `dyn`-compatible 入口。
5. **零环境隐式权威（Ambient Authority）**：
   - `crates/*/src/**` 严禁隐式读取环境变量（`std::env::var*`，由 `arch_invariants.rs` 静态扫描锁死，不影响测试/基准）或修改进程全局状态（CWD/信号处理器/全局 logger）；代理、路径、策略一律通过 Config 显式注入。
6. **密码学卫生与双端资源封顶**：
   - Ed25519 强制 `verify_strict`；秘密值采用常量时间比较（公钥正常比较）；墙钟异常一律 Fail-Closed 返回 `Err`（`1.0` 不新增 `WallClock` trait）。
   - 所有秘密类型 Drop 自动清零，`sanitize` 脱敏覆盖 `skinv*`；所有公开容量/预算/超时旋钮必须同时具备文档化的**下界与上界**并通过 getter 反映生效值；所有解析器入口强制显式输入字节上限（如 `MAX_JSON_BYTES = 1 MiB`）。

---

## 第 II 章：LTS 1.x API 与协议演进六大铁律

1. **铁律 1 [不透明布局与双缓冲物理隔离]**：
   - 可扩展配置/请求/输出/句柄一律字段私有 + Builder/Getter + `#[non_exhaustive]` + 禁 `Copy` + 禁元组返回；不造无类型 `AVFrameSideData` 杂物袋。
   - 固定不可变数学/密码学值类型（`NodeId`、`TicketId`、`Rect`）豁免保留 `Copy`；公开身份/票据 ID 统一强类型 `NodeId` / `TicketId`，禁止裸 `[u8; 32]` / `[u8; 16]`；线格式硬常量允许 `pub const`，可调默认值走 `Default` + getter；内部模块私有，顶层精选 `pub use`。
   - **普通载荷 vs 秘密载荷物理隔离**：普通大载荷收发双向统一使用 `skidact-core::SharedBytes`（零三方依赖，内部三态 `Static` / `Slice(Arc<[u8]>)` / `Owner(Arc<dyn AsRef<[u8]> + Send + Sync>)` + `Range<usize>`，`From<Vec<u8>>` 走 `Owner` 零拷贝，`len() == as_slice().len()`，`try_slice -> Option` 零 panic，`Debug` 仅印长度摘要；`skidact-net` 内部直连 `bytes = "1"` 零拷贝桥接 `write_chunk`/`read_datagram`）；秘密载荷一律使用独占、非 `Copy`、Drop 自动清零、常量时间 `PartialEq`、脱敏 `Debug`、无 `Display`/无 `serde` 的 `SecretBytes`/`SecretString`。
2. **铁律 2 [最小正交 Trait、分层错误与全链路脱敏]**：
   - 公开 Trait 严格二选一：**Sealed** 或 **最小正交 Open SPI**（`dyn`-compatible、`Arc`/`Box`/`&T` blanket impl、用可扩展 Request/Event 替代堆方法、禁止静默丢参默认实现与破坏 `dyn` 的裸 `async fn`、`1.x` 新增方法必带默认实现）。
   - **分层错误**：宽错误（`AuthError`/`GateError`/`StrictJsonError`/`NetError`/`OsError`）与强语义小分支错误（`RpcCallError`/`UniSendError`）均采用不透明 `struct + #[non_exhaustive] *Kind (Copy + Eq + Hash) + Error::source() + 谓词`，不承诺 `Clone`/`PartialEq`/`serde`（跨状态通道广播如 `LinkState::Terminal` 包 `Arc<NetError>`；`RpcCallError`/`UniSendError` 搭配轻量 `#[non_exhaustive] pub enum RpcCallErrorKind` / `UniSendErrorKind`）。
   - `Debug`/`Display` 均严禁输出密钥/票据/Token/隐私剪贴板/敏感窗口标题，且声明 `Display` 文案不属于 SemVer 契约；安全谓词与纯构造/clamp 必标 `#[must_use]`。
3. **铁律 3 [零三方依赖泄漏、特性可加与可观测性]**：
   - 公共签名与公共 Trait 实现零 `tokio`/`iroh`/`zeroize`/`serde_json`/`cidre` 泄漏；核心密码学与规范化免疫 Cargo feature unification（`skidact-core::canonical` 零 `serde_json` 依赖，纯 `&str` 接口）。
   - Cargo feature 严格可加（`serde` 可选）；全目标默认构造入口在所有 target 均可编译（未支持 OS 返回 `Err(UnsupportedPlatform)`），OS 专属钩子收敛至 `platform::<os>`；严禁手写 OS/架构 POSIX 数值魔数；测试替身（`FakeClock`、`Mock*`）统一收口至 `feature = "test-util"`。
   - **可观测性**：`skidact-core` 永久 0 日志；`skidact-net`/`skidact-os` 允许提供默认关闭的纯内部 `feature = "tracing"`（不暴露类型、不初始化全局 subscriber、严禁记录任何秘密；`net` 优先按需提供，`os` 暂保持 0 日志）。
4. **铁律 4 [跨平台通用词表与 `skidact-os 1.0` 五大抽象面]**：
   - 通用层只说跨平台语言：`DisplayId`/`WindowId` 完全不透明、`AxRole` 语义枚举 + 可选原始角色、`Clipboard` 以 MIME + 不透明 revision 为通用模型（非 Apple UTI/`i64`）、统一 `InputEvent` + HID/W3C `KeyCode`、小数 HiDPI 逻辑/物理坐标契约；平台专属逃生舱统一归口 `platform::<os>`。
5. **铁律 5 [并发契约、防死锁与确定性生命周期]**：
   - 编译期静态断言锁死公开句柄 `Send + Sync`；同步方法捕获 `rt_handle` 绝不因缺隐式运行时 panic。
   - **后台任务分层**：Tokio 异步任务严格 0 detached `tokio::spawn`（全部受 `JoinHandle`/`JoinSet` 托管并修剪已完成句柄），且必须通过 Tokio `current_thread` 运行时集成测试（禁 `block_in_place`）；OS 工作线程（如 `NativeAx`）通过 `Arc<AtomicBool>` 取消位 + `Drop` 非阻塞关通道 + 显式 `&self` `shutdown()` 有界 `join` 管理。
   - **`Drop` 与关停**：`Drop` 严格有界非阻塞（允许微秒级安全释放如卡键复位，严禁 `thread::join()`/网络或磁盘 `fsync`）；显式关停统一为并发幂等 `&self` `shutdown()`（使用 `OnceCell`/完成 `watch` 确保所有并发调用者均等到排空完成）。
   - **防失唤醒与 Cancel-Safety**：禁跨 `.await` 持 `std::sync::MutexGuard`，安全路径锁中毒 Fail-Closed；条件变量式 `Notify` 必须在查状态前 `pin!(notified).enable()`（或用单锁/`watch`）并配关闭/取消回归测试；出站写/RPC cancel 发流级 reset 且语义恒为 `OutcomeUnknown`。
6. **铁律 6 [全协议面与盘格式前向兼容]**：
   - 覆盖全部 10+ 面：`SKTK`、`action_digest` + `schema_hash`（域分离）、`node.key`（magic+ver+CRC32C，兼容旧 32B 裸种子只读导入/升级）、`RevocationSet` WAL（magic+ver+CRC32C+持久化 `high_water_unix_s`）、`skinv*`/`skaddr*`（忽略未知可选字段）、QUIC ALPN（`1.0` 线升级切 `skidact/net/3`）+ Stream #0 握手 TLV（Critical/Optional 位）、Bidi RPC 帧（version/flags + 传输拒签码与业务错分离）、Uni/Datagram 帧、集中式 QUIC 应用错误码注册表（含 `409 -> DisconnectReason::Replaced`）、**`Skidact Canonical JSON v1`**（诚实规范 + 黄金向量，整数值浮点归一化，`MAX_JSON_BYTES = 1 MiB`）。
   - **ADR-07 (`Skidact Canonical JSON v1` → RFC 8785 JCS 对齐，2026-12)**：为与外部 RFC 8785 JCS 实现互操作，对象键排序由 UTF-8 字节序升级为 **UTF-16 码元序**（`encode_utf16()`），有限非整数浮点按纯标准库 **ECMAScript `Number.prototype.toString`** 规则格式化（`-0.0 -> "0"`，`1e-6 <= |n| < 1e21` 定点，其余 `e+`/`e-` 科学计数无前导零），同时保留 `MAX_JSON_BYTES = 1 MiB`、`MAX_JSON_DEPTH = 32` 与 `MAX_SAFE_INT` 严格拒绝策略及零新增依赖约束。

---

## 第 III 章：LTS 版本治理、机械门禁与元治理

1. **版本与冻结策略**：
   - Rolling `1.x` 主线即 LTS（`1.x` 只 `#[deprecated]` 不删，安全补丁仅发最新 minor 不回溯旧分支）。
   - 实验性 API 仅走 `--cfg skidact_unstable`（根 `Cargo.toml` 注册 `unexpected_cfgs = { level = "deny", check-cfg = ['cfg(skidact_unstable)'] }`）。
   - 解除 `version.workspace = true` 采用 per-crate 版本与 tag；**拆分冻结**：`skidact-core` 冻结 `1.x` 后全工作区共享 `core 1.x`，`skidact-net` 随后进 `1.0`，`skidact-os` 留 `0.x`（依赖 `core 1.x`）直至经至少 2 个真实 OS 后端实测后再进 `1.0`；`1.0.0` 正式发布前须经 `1.0.0-rc.1` 冷静期实测；`1.0` 前全工作区切至 `edition = "2024"`。
2. **MSRV 铁律**：
   - 按 crate 声明 `rust-version`（当前地板：`core`/`os` `1.88`，`net` `1.91`），仅 minor 可升且受限于 `<= max(6 个月前 stable, 上游依赖地板)`；CI 显式传 `RUSTUP_TOOLCHAIN` 并打印 `rustc --version` 防被 `rust-toolchain.toml` 静默覆盖。
3. **机械化门禁矩阵**：

| 门禁检查 | 工具 / 载体 | 守护目标 |
|---|---|---|
| 结构与防泄漏不变量 | `arch_invariants.rs` | DAG、`forbid(unsafe_code)`、零抢焦点、零污染、`<= 400` LOC、零 bin、`crates/*/src` 禁 `std::env::var*` |
| 编译器与行为红线 | `cargo clippy` + `clippy.toml` | `forbid` 组 + `exit/abort`/`set_var`/`proxy_from_env` |
| SemVer 破坏性拦截 | `cargo-semver-checks --all-features` | 纯 `stable` 拦截进入 `1.x` 的 crate 破坏性变更 |
| 特性组合可加性 | `cargo-hack --feature-powerset --depth 2 --no-dev-deps` | 含全开/全关两端点编译验证 |
| 跨平台编译与运行时 | `ubuntu-latest` CI + `current_thread` 测试 | `core` 原生 Unix、`net` Linux QUIC、`os` 跨平台存根与 `test-util` |
| 线/盘/并发契约 | `wire_compat_v1` + 静态断言 + 回归测试 | 黄金向量、`Send + Sync`、`Debug` 脱敏、`Notify`/Cancel-Safety |
| 供应链与测试覆盖 | `cargo deny check` + `cargo llvm-cov` | 覆盖根工作区与 `adapters/skidact-mcp`，行覆盖率 `>= 80%` |
| API 膨胀审计（按需） | 固定日期 `nightly-YYYY-MM-DD` `cargo-public-api` | 不追浮动 `+nightly`，发版前审计公开 API 全景快照 |

4. **明确不做（YAGNI）**：不做 `#![no_std]`、不做多分支 LTS 回溯、不做多 async runtime 抽象、不在 `core` 引入日志。

---

## 第 IV 章：确定性发布冻结宪章（防芝诺冻结悖论）

1. **双轨物理与 CI 解耦（Tokio 1.0 / 0.x 范式）**：
   - **Train 1（LTS 1.x 冻结轨）**：`skidact-core` + `skidact-net`；冻结期于独立发布节拍推进。
   - **Train 2（0.x 演进轨）**：`skidact-os` + 非发布适配器 `adapters/skidact-mcp`。
   - **CI 机械解耦**：`scripts/check_public_api.sh` 支持 `--train1` / `--train2` 分轨校验；`cargo-semver-checks` 仅作用于 Train 1 `1.x` crate（禁止 `--workspace` 混检 `0.x`）；Train 1 的 `llvm-cov`、`cargo deny` 与 `cargo publish --dry-run` 不得受 `skidact-os` 平台波动阻断。
2. **冻结状态机与 PoC 驱动的 Stop-Ship P0 铁律（Linux `-rc` / Rust Beta 范式）**：
   - 阶段流转：`Merge Window` → `RC 切分（硬冻结）` → `有界验证` → `Zero-Diff 正式转正`。
   - 自进入冻结起，Train 1 **严禁**合入新特性、算法重写、无缺陷驱动的「零损耗瘦身/去重」、非 P0 依赖升级或语义微调。
   - **仅以下 5 类 Stop-Ship P0（必须附带精确 `file:line` 与可复现 PoC）允许打断冻结**：① 安全/密码学/鉴权/SSRF/TLS 降级绕过；② 外部输入触发的 panic/UB/OOM 炸弹或死锁；③ 线协议违背或持久化数据/WAL 损坏；④ 经真实消费者验证的不可逆 `1.0` 公开 API 契约陷阱；⑤ Tier-1 平台可复现编译/MSRV/机械门禁破坏。其余 P1/P2 一律顺延 `1.0.1` / `0.x`。
3. **Zero-Diff RC 转正铁律**：
   - 正式版 `X.Y.Z` 相对最终通过验证的 `X.Y.Z-rc.N`，在 `crates/skidact-{core,net}/src/**`、`api-snapshots/{core,net}_all.txt` 与 `compat/**` 上必须 **0 字节 diff**；仅允许改动 `Cargo.toml` 版本号、`Cargo.lock` 与 `CHANGELOG`/发版元数据，并执行 `git diff --exit-code` 机械验签。
4. **有界红队与 Diff 范围复审协议**：
   - 冻结期仅允许面向 PoC 级 P0 的有界审计，禁止特性许愿单与微重构建议。
   - 因 P0 修复切分 `rc.(N+1)` 后，复审严格限定于 **修复 diff + 回归测试 + 全量 CI**，严禁对未改动冻结代码重启开放式扫描。
5. **外部依赖与工具链漂移分级处置策略**：
   - **RustSec 漏洞**：`deny.toml` 每一条 `ignore` 必须注明受影响轨道、可达性分析理由及 **<= 90 天复审过期日/ADR**；Train 2（`skidact-os` `0.x`）传递依赖告警不得阻断 Train 1 冻结转正。
   - **工具链锁定**：CI 必须同时锁定 `nightly-YYYY-MM-DD` 与 `cargo-public-api` 精确版本号，杜绝 rustdoc-JSON 格式漂移。
   - **CI 基础设施/Runner 排队超时**：归类为基础设施维护，不重开代码冻结、不重置 RC 语义。
6. **逃逸缺陷永久入清单（SQLite 范式）**：
   - 每个冻结期发现的 P0 必须附带永久自动化回归用例后方可切分下一 RC。
