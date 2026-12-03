# 典型深层 Bug 定位案例与低效反模式复盘 (Anonymized Benchmarks)

> 注：以下案例基于真实生产级排查耗时统计进行彻底脱敏与泛化整理，用于展示如何将 60+ 分钟的盲目排查压缩至 60 秒以内。

## 案例 1：生产写接口高频 `503`（原单步排查耗时 75 分钟未收口）
- **表象**：`POST /api/v1/workspaces/tokens` 点击创建 API Token 失败，前端仅显示「Service Temporarily Unavailable」；请求上下文携带目标成员绑定 (`TargetMemberID`) 与路由策略 (`RoutingPolicy`) 参数。
- **原排查低效点**：
  - 75 分钟内累计触发 **`331` 次 `read_file` + `262` 次 `run_command` + `0` 次并发子代理**；
  - 前期反复捞取多个 Pod 日志，但写入路径里多处 `writeError(w, 503)` **未打结构化错误日志（Silent Error Collapse）**，访问日志仅有一句 `status=503 duration_ms=49`；
  - 缺乏已有 E2E 测试夹具索引，从零手拼复杂跨模块 PostgreSQL 迁移底座又额外耗费 35+ 分钟。
- **`fbd` 标准提速解法（< 60s 收敛）**：
  1. 用 `fbd k8s-baseline` 对齐运行 Pod 镜像 SHA -> Git Commit 与迁移历史，避免看错分支；
  2. 用 `--route /workspaces/tokens --status 503 --hint TargetMemberID,RoutingPolicy` 跑 `fbd triage`（~1s）；
  3. D1 直接标出 `token_endpoints.go` 与第 2 跳 `ensureMemberReadyForBinding` 中的全部 `[SILENT]` 503 出口，D4 自动剔除探针噪音后关联同秒窗 403/SQL 报错；
  4. 通过 `triage` 自带的 `[现成全真 E2E 夹具]`（`fixture-hunt`）直接克隆现成 PG 集成测试切片，10 秒内定位前置故障分支。

## 案例 2：DB Schema Drift / FORCE RLS 权限错位触发 `503`
- **根因**：生产环境数据库迁移版本号、列级 ACL 归一化或 `FORCE ROW LEVEL SECURITY` 策略与运行态应用二进制期望校验不一致，底层返回 `sqlstate=42501` 或 Schema 错位错误并在 HTTP 层被折叠为 `503`。
- **教训**：遇到 `503` 先用 `fbd log-sieve` 过滤噪音检查是否伴随 `sqlstate=` / `schema drift` 报错，并用 `fbd k8s-baseline` 核对运行镜像 Commit 与最近 Migration Job 记录。

## 案例 3：前端/构建脚本隐性 `O(N×M)` 字符串拼接耗时 3 分 28 秒
- **根因**：在处理 `2.79MB` JS 产物的循环中反复执行 `buf.slice(0, start) + ' '.repeat(...) + buf.slice(end)`，引发十几 GB 级别字符串重分配。
- **教训**：耗时型 Bug 先通过最小计时切片定位热点循环，将全量切片拼接改为分段线性 `chunks.push()` + `.join("")` 后从 `208s` 降至 `~1s`。
