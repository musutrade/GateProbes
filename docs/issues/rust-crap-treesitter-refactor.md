# [Issue Draft] 重构 Rust CRAP 采集插件：引入 Tree-sitter 复杂度、定向插桩与 Diff-Scoped 增量模式 (`rust-treesitter-line-crap/v1`)

> 状态：草稿（待评审后立项）
> 目标插件：`plugins/rust-source-risk`（作为 GateProbes 唯一长期主线 Rust CRAP 插件）
> 参考工程实践：FerrumQuant 生产 CRAP 门禁（`rust-code-analysis` + 定向 `-C instrument-coverage` + diff-scoped 分层 + 指纹缓存）

---

## 1. 背景与痛点

当前 GateProbes 中并存三套与 Rust 复杂度/CRAP 相关的工具：
- `plugins/rust-native-plugin` + `plugins/rust-native-driver`：强绑 `rustc_private` 私有编译器 API 与固定版本 `rustc 1.97.1` / LLVM 22.1.6，升级编译器即失效，已降级为冻结/诊断路线。
- `plugins/rust-measure`：纯 AST 复杂度清单（无覆盖率/CRAP），仅服务于 Core 自身 CI 历史消费链路。
- `plugins/rust-source-risk`：当前主线源码级 CRAP 插件，但在真实大型多 crate Rust workspace（例如 FerrumQuant）中仍存在四类落地瓶颈：
  1. **白名单式 `syn` 语法子集脆弱**：即便持续扩展宏解析白名单，一旦项目引入 `sqlx::query!`、`clap::Parser`、`axum::debug_handler`、自定义 `macro_rules!` 或特殊 `#[cfg]` 位置，仍会 fail-closed 拒测。
  2. **全仓 `cargo llvm-cov` 慢且受限**：强依赖全仓 `cargo llvm-cov`，对多 crate workspace 重复插桩编译三方依赖，与 `mbx`/自定义 `RUSTC_WRAPPER` 缓存机制冲突，且对 `build.rs` 限制过严。
  3. **全仓 exact-anchor 映射过于脆性**：单个无关文件中的平凡闭包（例如 `|v: &i32| *v`）只要因编译器版本升级产生/缺少独立 LLVM 计数器，即导致整次采集失败。
  4. **缺少增量作用域与分层能力**：无法按 `git diff` 仅对变更函数采集 CRAP，也无法对非核心 crate 执行零编译 `CC-only` 采集，导致本地 `pre-push` 与多 agent 并发耗时过高。

---

## 2. 设计目标与不可逾越的边界

### 2.1 要借鉴的核心工程能力（来自 FerrumQuant 实战验证）
1. **Tree-sitter / `rust-code-analysis` 零编译复杂度引擎**
   - 直接将 Tree-sitter（如 `tree-sitter-rust` 或 `rust-code-analysis` crate）编译进静态 Rust 二进制，无需下载外部 CLI，也无需维护脆弱的手写 `syn` 宏白名单。
   - 任何合法 Rust 语法、过程宏、声明宏和 `cfg` 属性均可零编译提取函数起止行号与圈复杂度（同时自动排除 `#[cfg(test)]` 模块与 `#[test]`/`#[tokio::test]` 函数）。
2. **定向 crate `-C instrument-coverage` 插桩采集**
   - 在 `capture.py` 中新增定向插桩模式：
     - 单 crate：`cargo rustc --lib --profile test -- -C instrument-coverage`；
     - 跨 crate 依赖：通过轻量 `RUSTC_WRAPPER` 仅对显式声明的目标业务 crate 注入 `-C instrument-coverage`，不插桩三方依赖，兼容外部构建缓存。
3. **Diff-Scoped 作用域与两档采集能力**
   - 由 Host/Core 通过请求参数显式传入 `selection`（如变更文件列表、变更行区间 `changed_spans`、目标 Cargo packages）：
     - **完整模式**：输出 `complexity.cyclomatic`、`coverage.line`、`coverage.function`、`risk.crap`；
     - **零编译复杂度模式（`complexity-only`）**：仅输出 `complexity.cyclomatic`，跳过编译与测试，供非核心 crate 秒级预检。
4. **函数行区间 LLVM 映射 + 确定性指纹缓存**
   - 覆盖率与函数按源码起止行范围 (`start_line <= line <= end_line`) 聚合；无可执行行映射的函数显式上报 `not_applicable`（或由策略决定保守按 0 处理），不再因单个平凡闭包崩毁全仓采集。
   - 基于源码 SHA-256 + 工具链/构建参数指纹支持本地及跨 worktree 原始 `.profraw`/二进制复用（复用前必须完成全量哈希校验并重新执行 `llvm-profdata` + `llvm-cov export`）。

### 2.2 必须坚守的 GateProbes 架构底线（不可照搬脚本化妥协）
1. **严格事实采集边界**：插件绝不硬编码目录正则（如特定业务 crate 名）、阈值（如 `CRAP <= 10`）或 PASS/FAIL 判决；所有策略、豁免、棘轮与最终裁决继续完全归属 Harness-Gate Core。
2. **精确有理数 CRAP**：坚持使用精确分数 `Fraction`（输出 `{ "type": "rational", "numerator": ..., "denominator": ... }`），绝不退化为 `float`。
3. **结构化 LLVM JSON 3.1.0 输入**：继续消费 `llvm-cov export -format=text` 输出的 JSON 3.1.0，不采用易受 `1.2k` 等缩写影响的 `llvm-cov show` 文本正则解析。
4. **全新度量序列隔离**：由于 Tree-sitter / `rust-code-analysis`（嵌套闭包计入父函数或新口径）与既有 `rust-source-function-risk` 及 MIR 序列不可直接横向比较，必须注册为**全新的 `measurement-series`（如 `rust-treesitter-line-crap/v1`）**，绝不篡改或重贴历史 0.2.0 / 0.3.0 产物与基线。

---

## 3. 拟定技术方案

### 3.1 新增/演进模块
- `plugins/rust-source-risk/ast/`（或共享 workspace crate）：
  - 保留既有 `rust-explicit-decisions`（v0.3.0 兼容路径）不变；
  - 新增 `--engine treesitter`（或独立子命令 `treesitter-inventory`），输出 `{name, qualified_name, kind, start_line, end_line, complexity, excluded_test}` JSON，精确处理嵌套 `#[cfg(test)] mod { ... }` 排除。
- `plugins/rust-source-risk/capture.py`：
  - 新增 `--mode targeted`（定向 `-C instrument-coverage` + 可选 `--package` 与轻量 `RUSTC_WRAPPER`）和 `--mode complexity-only`；
  - 支持 `--changed-spans <JSON>`（由 Host 基于 `git diff --unified=0 --find-renames` 生成，排除 R100 纯重命名）；
  - 支持 `--cache-dir <DIR>` 确定性指纹复用（验证全部源码与工具 SHA-256，绝不跳过重校验）。
- `plugins/rust-source-risk/measure.py` & `plugin.py`：
  - 支持 `rust-treesitter-line-crap/v1` 序列：从 LLVM JSON 3.1.0 提取文件内每个可执行行的命中状态（任一代码区段命中即视为该行覆盖），按 `[start_line, end_line]` 聚合到函数；
  - 保留精确有理数 CRAP 计算、硬链接去重产物存储、完整 adapter v2 签名上下文校验与 `harness-evidence/v1` 输出。

### 3.2 历史兼容性与演进路径
- `rust-source-risk` 0.2.0 / 0.3.0 的已发布资产、`core_acceptance.json`、`published_acceptance.json` 与既有 CI 回归任务保持完全不可变。
- `rust-measure` 短期保持 0.4.0 服务于 Core 既有 CI；后续在 Core 消费端切换完成后评估统合。

---

## 4. 验收标准（Definition of Done）

1. **协议与 Core 验收**：
   - 通过 adapter v2 签名请求 + `harness-gate quality evaluate` 端到端验收（涵盖 PASS、真实 CRAP > 10 FAIL、10 项协议/篡改/重放负例）。
   - `complexity-only` 模式下仅上报 `complexity.cyclomatic` 且与 Core `CC <= 10` 策略正确联动。
2. **零白名单真实语法覆盖**：
   - 单测覆盖 `sqlx::query!`、`clap::Parser`、`tokio::select!`、`thiserror::Error`、自定义 `macro_rules!`、复杂 `#[cfg(...)]`、嵌套 `#[cfg(test)] mod` 及发散函数 `-> !`，全部零失败解析。
3. **跨版本 rustc 稳定性**：
   - 在至少两个连续 Rust/LLVM 版本（如 1.99.x 与 1.101.x）上通过完整套件，不再因单行闭包计数器差异而炸全仓。
4. **真实大型 Workspace 端到端实测**：
   - 以 **FerrumQuant**（多 crate workspace，含 `build.rs`、proc-macro、跨 crate 测试）作为外部真实项目验收样例，验证：
     - 定向插桩耗时显著低于全仓 `cargo llvm-cov`；
     - 变更函数 CRAP 结果与 FerrumQuant 既有门禁一致（且精确有理数无浮点误差）；
     - 非核心 crate 可走 `complexity-only` 秒级完成。
5. **文档与质量门禁**：
   - 通过 `cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings`（认知复杂度 <= 10）、`tools/ci/check_docs.py` 与 `tools/ci/tests`。

---

## 5. 分阶段实施建议

- **Phase 1**：在 `ast/` 引入 Tree-sitter 复杂度引擎与全量语法单测 + `complexity-only` adapter v2 能力。
- **Phase 2**：实现 `capture.py` 定向 `-C instrument-coverage` 与 `measure.py` 行区间 LLVM JSON 3.1.0 聚合（新序列 `rust-treesitter-line-crap/v1`）。
- **Phase 3**：实现确定性输入指纹缓存复用 + 使用 FerrumQuant 完成真实 workspace 端到端对拍验收并发布 `rust-source-risk` 新版本。
