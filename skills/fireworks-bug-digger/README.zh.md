[English](README.md) | [中文](README.zh.md)

[多语言定位手册](references/multi-lang-rcl-playbook.md) · [AI Coding 反模式熔断指南](references/ai-coding-debugging-antipatterns.md) · [案例复盘](references/case-studies.md) · [安全规范](SECURITY.md) · [更新日志](CHANGELOG.md)

<p align="center">
  <img src="assets/logo.png" alt="fireworks-bug-digger logo" width="144" />
</p>

<h1 align="center">fireworks-bug-digger (fbd)</h1>

<p align="center">
  <strong>告别 75 分钟盲人摸象式单步读代码，1 分钟内确定性锁定深层 Bug 根因。</strong><br/>
  零第三方依赖、纯只读脱敏的多语言根因定位引擎，原生覆盖 Go、TypeScript/JS、Python、Rust、Java/Kotlin、PostgreSQL 与 Kubernetes。
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B%20零依赖-3776AB" alt="Python 3.9+ 零依赖" />
  <img src="https://img.shields.io/badge/支持语言-7%20大技术栈-FF5226" alt="支持 7 大技术栈" />
  <img src="https://img.shields.io/badge/诊断维度-D1--D7%20并发探测-FF9500" alt="D1-D7 并发探测" />
  <img src="https://img.shields.io/badge/安全原则-全只读%20%2B%20严格脱敏-22c55e" alt="全只读与严格脱敏" />
</p>

---

![75 分钟串行死循环 vs FBD 60 秒 7 维并行漏斗](assets/diagrams/seven-dimension-architecture.svg)

---

## 一键安装

### 方式一：通过 `npx skills` 安装至 Codex / Claude Code（推荐）

```bash
npx -y skills add \
  yizhiyanhua-ai/fireworks-bug-digger/skills/fireworks-bug-digger \
  --agent codex claude-code -g -y --copy
```

### 方式二：克隆仓库后使用内置同步器

```bash
git clone https://github.com/yizhiyanhua-ai/fireworks-bug-digger.git
cd fireworks-bug-digger
python3 scripts/fbd.py install --apply
```

---

## 核心能力（7 维并发侦察引擎）

1. **D1 逆向故障树 (`trace-handler`)**：从报错路由、文案或状态码自动下钻 1–2 跳，提取所有退出分支与前置守卫，并精准标注无日志的 **`[SILENT]` 静默吞错点**。
2. **D2 变更雷达 (`diff-radar`)**：扫描最近提交、工作区未提交修改及疑似目录最近历史。
3. **D3 配置对账 (`env-parity`)**：跨语言核对源码读取的 ENV/FeatureFlag 与运行期环境，敏感字段自动打码 `<REDACTED>` / `<REDACTED_DSN>`。
4. **D4 日志降噪器 (`log-sieve`)**：一键过滤探针与 `/metrics` 噪音，聚合 `duration < 100ms` 快速失败并在 ±5 秒窗内关联并发异常（如 `sqlstate=`、`oomkilled`）。
5. **D5 自进化病灶库 (`learn` / `show-playbook`)**：内置 12 类高频跨语言根因模板，攻克新 Bug 后可用 `learn` 永久沉淀。
6. **D6 多语言陷阱探测 (`lang-probe`)**：自动探测单语言/Monorepo 技术栈，扫描语言专属高危雷区（Python `async def` 同步阻塞、`TS as any`/空 `catch`、Rust 生产 `.unwrap()`、Go `_ = fn()` 与 `context.Background()` 等）。
7. **D7 堆栈 × Git Diff 因果交集 (`stack-diff`)**：融合 Sentry Seer 思路，解析 Go/TS/JS/Python/Rust/Java 堆栈帧（自动剥离容器 `/app/` 路径），与最近 `git diff` 变更行区间计算交集，直接点名具体肇事提交与行号。

## 常用命令速查

```bash
# 1. 一键 7 维并发诊断（1-5 秒返回完整定位包）
./bin/fbd triage \
  --repo /path/to/repo \
  --route "/api/v1/workspaces/tokens" \
  --status 503 \
  --hint "TargetMemberID,RoutingPolicy" \
  --trace-file /tmp/stack.txt

# 2. 粘贴堆栈直接算与近期 Git 改动的因果交集
./bin/fbd stack-diff --repo /path/to/repo --trace-file /tmp/stack.txt

# 3. 多语言代码静态高频雷区扫描
./bin/fbd lang-probe --repo /path/to/repo

# 4. 生成精准最小测试切片（Go 自动带 GOWORK=off 与可选 -race 命令）
./bin/fbd locate-repro --repo /path/to/repo --file internal/api/keys.go --symbol TestCreateKey

# 5. 一键生成跳过编译失败(exit 125)的 git bisect run 二分脚本
./bin/fbd bisect-gen --repo /path/to/repo --good HEAD~30

# 6. 秒找仓库现成全真 E2E/DB 测试夹具（禁止自己从零花 30 分钟手拼迁移）
./bin/fbd fixture-hunt --repo /path/to/repo --hint "tokenapi"

# 7. 一键拉取线上 Pod 运行镜像 SHA 对应 Git Commit、退出码、脱敏 Env 与迁移 Job
./bin/fbd k8s-baseline --repo /path/to/repo -n prod -l app=backend

# 8. 环境体检与跨 Harness 纯净安装
./bin/fbd doctor --repo /path/to/repo
./bin/fbd install --apply
```
