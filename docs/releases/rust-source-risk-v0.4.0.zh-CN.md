# rust-source-risk v0.4.0 发布说明

`rust-source-risk-v0.4.0` 是 GateProbes 主 Rust 复杂度、覆盖率与 CRAP 采集器插件的正式发布版本（Linux x86_64）。

## 核心变更

1. **新增 `rust-treesitter-line-crap-v1` 独立测量序列**：
   - 在完全保留既有 `rust-source-function-risk`（`syn` + `rust-explicit-decisions` + 精确锚点 `cargo-llvm-cov`）序列的前提下，新增面向大型多 crate Rust workspace（含过程宏、`build.rs`、任意 `#[cfg(...)]` 与差异增量门禁）的 `rust-treesitter-line-crap-v1` 序列。
   - **严格不可互换**：新序列使用独立序列名、`rust-treesitter-decisions/v1` 复杂度规则（嵌套闭包/async 块/内部辅助函数决策折叠至外层生产函数）与 `llvm-json-line-range/v1` 行范围覆盖聚合，不重标任何历史 `0.2.0` / `0.3.0` 基线。
2. **静态内置 `tree-sitter-rust` 复杂度引擎（`--engine treesitter`）**：
   - `harness-gate-rust-source-inventory` 静态链接 `tree-sitter` 与 `tree-sitter-rust`，零外部 CLI 下载、零宏白名单限制；支持任意宏（`sqlx::query!`、`clap::Parser`、`tokio::select!`、`thiserror::Error`、自定义 `macro_rules!`）与发散函数 `-> !`，同时排除 `#[cfg(test)]` / `#![cfg(test)]` / `#[test]` / `#[*::test]` / `#[rstest]` 测试代码。
3. **新增定向插桩与纯复杂度采集模式（`capture.py`）**：
   - `--mode targeted`：仅对选定 workspace crate 启用 `-C instrument-coverage`（单库 crate 直接 `cargo rustc`，跨 crate 通过临时 `RUSTC_WORKSPACE_WRAPPER` 隔离第三方依赖），经 `llvm-profdata` 合并与 `llvm-cov export -format=text` 导出标准 LLVM JSON 3.1.0。
   - `--mode complexity-only`：零编译纯复杂度模式，完全跳过 Cargo 与 LLVM，直接输出与 `requested_capabilities` 对齐的 `complexity.cyclomatic`（其余能力显式标记 `not_applicable`）。
   - `--changed-spans`：支持由 Host/Core 传入变更行区间，仅度量与变更区间相交的函数，用于增量 PR 门禁。
   - `--cache-dir`：基于源码、传递 workspace 包闭包（`Cargo.toml` / `Cargo.lock` / `.cargo/config*` / `build.rs` / `tests/*.rs`）、target-cfg、工具与实现 SHA-256 的指纹缓存；每次复用前均重新校验对象与 `.profraw` 的 SHA-256 并重新执行 `llvm-profdata` 与 `llvm-cov export`（防篡改、防符号链接、fail-closed）。
4. **精确有理数 CRAP 与只读测量边界**：
   - `measure.py` 解析 LLVM JSON 3.1.0 可执行 `CodeRegion`（`kind == 0`，最内层区域优先），以 Python `Fraction` 计算精确有理数 `risk.crap`（`CRAP = CC + CC² × (1 − covered_source_lines / source_lines)³`）。
   - 采集器仅输出测量事实，不持有签名私钥、不修改 Core 阈值/基线/放行策略。

## 发布包内容与验证边界

- 产物：`harness-gate-rust-source-risk-0.4.0-linux-amd64.tar.gz`（含 `plugin.py`、`measure.py`、`capture.py`、`plugin.json`、`inventory`、`ast/Cargo.lock`、`LICENSE`、`README.md`、`THIRD_PARTY_NOTICES.txt`）、CycloneDX SBOM、`release-inventory.json`、`SHA256SUMS` 及其 Sigstore `.sig`/`.crt` 与 GitHub 构建来源证明。
- 发布流程强制执行：源树与解包后全量单元测试（零跳过）、锁定 `.crate` 许可证核验、静态协议契约检查，以及基于已发布 Core `0.14.1` 的完整签名采集/评估与 10 项负向用例验收；同时既有 `0.2.0` 与 `0.3.0` 已发布消费端回归门禁保持独立运行、不受影响。
- 平台范围：Linux x86_64；Rust/LLVM、Python 与 `cargo-llvm-cov` 为外部宿主工具链。

详细使用与契约说明请参阅 [plugins/rust-source-risk/README.md](../../plugins/rust-source-risk/README.md)。
