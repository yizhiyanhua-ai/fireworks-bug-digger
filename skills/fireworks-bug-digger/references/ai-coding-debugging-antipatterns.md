# AI Coding 调试五大反模式与 3 轮熔断机制

调研大量 AI Coding 调试失败长会话（包含 75 分钟 / 900+ 步长链路追踪基准分析）后，总结出最致命的 5 个高效杀手与强制对策：

---

## 反模式 1：Sunk Cost / Debugging Residue Loop（沉没成本死循环）

- **症状**：同一个报错日志或失败单测，连续修改、试跑、再把大段报错贴回上下文 **超过 3 轮**，Agent 开始原地兜圈子、反复试同一类局部 Patch。
- **危害**：错误假设和垃圾堆栈占满 Context Window，推理质量断崖下降。
- **FBD 强制熔断法则（3-Turn Circuit Breaker）**：
  - 连续 **3 轮**围绕同一假设修改仍未缩小错误边界 → **立即停止盲改**！
  - 必须执行以下动作之一：
    1. 用 `fbd stack-diff` / `fbd trace-handler` 切换到另一个正交维度（如从“改代码”切换为“核对 Env / GitOps Image Digest / DB Schema”）；
    2. 用 `fbd bisect-gen` 生成自动化脚本做二分定位历史回归点；
    3. 精简总结当前已证伪/已证实的 3 条硬事实，在洁净子代理或新上下文继续。

## 反模式 2：Assumption Propagation（未核实假定上的叠罗汉）

- **症状**：Agent 没查看真实 Running Image Commit、真实 `psql` 表结构或 Env 清单，就假定“肯定和本地 `main` 一致”，然后沿着假想写出几百行诊断甚至改错代码。
- **对策**：**先核基线，再读代码**。
  - 执行 `fbd env-parity` 与 `fbd doctor --repo <repo>`；
  - 集群问题第一步永远对齐 `image digest / branch / env` 四件套（零密钥打印）。

## 反模式 3：Sequential Tunnel Vision（单线串行隧道视野）

- **症状**：全程 `0` 并发（`read_file` x 300 次 + `run_command` x 200 次线性单跑），只盯着第一条猜想深挖。
- **对策**：始终先跑一次 **1–5 秒并发的 `fbd triage`** 同时铺开 D1–D7 全视角，或用 `invoke_subagent` 并行派出多条侦察线索（`A` 查源码故障树、`B` 核运行环境与日志、`C` 写最小复现切片）。

## 反模式 4：Mock 假绿 & 宽泛大测试耗时陷阱

- **症状**：
  - 测试全用 Mock 跑通，一到真实 Postgres / Redis / K8s 就崩；
  - 每次修改后动辄跑全仓库测试套（`go test ./...` / 全量 `vitest` / `mvn test`），一次等待几分钟甚至遇到 `go.work` 误报。
- **对策**：
  - 严禁盲跑全量测试；永远使用 `fbd locate-repro` 提取单个包 + `-run TestCase` 精确切片（Go 自动注入 `GOWORK=off`）；
  - 优先构造接近真实边界（真实 SQL/Schema/序列化协议）的最小集成切片。

## 反模式 5：LLM Vibe Concurrency / Silent Collapse（AI 写代码留下的典型雷区）

- AI 编写高并发或快速修复时最容易顺手写下：
  1. `writeError(w, 503)` / 空 `catch {}` / `except Exception: pass`（静默吞错导致线上排查变成瞎子）；
  2. TypeScript 滥用 `as any` 压平编译错；
  3. Python `async def` 里直接调用 `requests.post` / `time.sleep`；
  4. Rust 非测试代码大量 `.unwrap()`。
- **对策**：遇到莫名奇妙崩溃或无声失败，先跑一次 `fbd lang-probe` 扫出嫌疑文件里的静态地雷！
