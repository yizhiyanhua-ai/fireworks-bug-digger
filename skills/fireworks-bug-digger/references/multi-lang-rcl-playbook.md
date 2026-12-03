# 多编程语言深层 Bug 最短定位路径 (Multi-Language RCA Playbook)

融合业界开源与商业标杆思想：
- **Dynatrace Davis 确定性因果图** → 优先走确定性调用链与 Diff 交集，不靠统计猜概率；
- **Sentry Seer Stack-to-Diff 映射** → 用 `fbd stack-diff` 瞬间计算堆栈帧与最近变更行区间的重叠；
- **HolmesGPT / Datadog 多信号归因** → 同步采集源码静态结构、运行配置、日志/指标与 Git 基线；
- **SBFL (Spectrum-Based Fault Localization) & Delta Debugging** → 先最小化失败单测/入参切片，再用 `fbd bisect-gen` 以 $O(\log n)$ 自动二分。

---

## 1. Go

- **典型深层 Bug**：
  - `writeError(w, 503)` / `return nil, err` 静默吞错；
  - `go.work` 污染本地测试导致找不到包或版本假失败；
  - Goroutine 竞态读写 map / slice 或复用即将被 Cancel 的 `r.Context()`；
  - `context.Background()` 断链导致上游取消/Trace/超时失效；
  - 隐性 `O(N*M)` slice 拼接/未预分配或单行表热点锁。
- **60 秒标准定位流**：
  1. `fbd triage --repo <repo> --route <path> --status <code_or_any> --hint <fields>`
  2. 复制 `repro_slices` 中的 `GOWORK=off go test -v ./pkg -run TestName`
  3. 怀疑并发竞态/偶发 Panic 时，直接跑 `repro_slices` 中附带的 `race_command`（`GOWORK=off go test -race -v ...`）
  4. 遇到超时悬崖，加 `-cpuprofile=/tmp/cpu.pprof` 并在 5 秒内 `go tool pprof -top /tmp/cpu.pprof`

---

## 2. TypeScript / JavaScript (Node & React/Next)

- **典型深层 Bug**：
  - **Floating Promise**：漏写 `await` 导致时序错乱与 `UnhandledRejection`；
  - **`as any` / `@ts-ignore` 契约漂移**：编译绿灯，但后端改字段名（如 `camelCase` vs `snake_case`）导致运行期 `undefined` 崩溃；
  - **React/Next Hydration Mismatch / 无限重渲染**：`useEffect` 缺依赖或服务端与客户端时间/随机值不一致；
  - **空 `catch {}`** 或静默 `.catch(() => null)`。
- **60 秒标准定位流**：
  1. 把浏览器或 Node 堆栈粘入文件运行 `fbd stack-diff --repo <repo> --trace-file <trace.txt>`（剥离容器 `/app/` 与 `webpack://` 路径映射回本地 `.ts/.tsx`）；
  2. 运行 `fbd lang-probe --repo <repo> --lang ts` 立刻拎出修改区附近的 `as any` 与空 `catch`；
  3. 用 `npx vitest run <file>` 或 `node --test <file>` 最小化复现。

---

## 3. Python (FastAPI / AsyncIO / Data)

- **典型深层 Bug**：
  - **`async def` 内混入同步阻塞调用**：`requests.get`、`time.sleep`、`subprocess.run` 或同步 ORM 冻结整个 Event Loop，表现为“全接口间歇性超时”；
  - **可变默认参数污染**：`def fn(items=[])` 跨多个请求共享状态；
  - **裸 `except:` / `except Exception: pass`** 掩盖真实 Traceback；
  - **虚拟环境/依赖漂移**：系统 `python3` 与 `.venv` 依赖版本不一致。
- **60 秒标准定位流**：
  1. 用 `fbd stack-diff --repo <repo> --trace-file err.log` 直接定位 Traceback 最深业务帧与近 8 次 Commit Diff 交集；
  2. 运行 `fbd lang-probe --repo <repo> --lang python` 检查异步协程同步阻塞与裸 `except`；
  3. 单独提取单测：`pytest -q tests/test_x.py -k test_name`（加 `--tb=short -vv`）。

---

## 4. Rust

- **典型深层 Bug**：
  - 生产路径残留 `.unwrap()` / `.expect()` 遇到边界空值直接 Panic；
  - **Async 跨 `.await` 持锁死锁**：持有 `std::sync::MutexGuard` 跨越 `.await` 挂起点；
  - `let _ =` 静默丢弃 `Result` 或未 `await` 的 `Future`；
  - `Cargo.toml` feature flags 条件编译导致本地编过、CI/Prod 行为迥异。
- **60 秒标准定位流**：
  1. 收集带 `RUST_BACKTRACE=1` 的堆栈跑 `fbd stack-diff --repo <repo> --trace-file backtrace.txt`；
  2. 跑 `fbd lang-probe --repo <repo> --lang rust` 定位 `.unwrap()` 与 `let _ =`；
  3. `cargo test <fn_name> -- --nocapture` 单独复现，不跑整个 workspace。

---

## 5. Java / Kotlin (Spring Boot / JVM)

- **典型深层 Bug**：
  - **`@Transactional` 静默失效**：方法为 `private`、或同类内 `this.innerMethod()` 自调用绕过了 Spring AOP 代理；
  - **空 `catch` 吞异常** 或日志只打 `e.getMessage()` 丢掉 `Caused by` 根源栈；
  - **连接池耗尽**（HikariCP leak / 无超时外部 HTTP 调用）。
- **60 秒标准定位流**：
  1. 把完整异常（尤其最底部的 `Caused by:` 段）喂给 `fbd stack-diff`，跳过 framework 栈直达业务文件行；
  2. 跑 `fbd lang-probe --repo <repo> --lang java` 扫空 `catch`；
  3. 跑精确类测试：`mvn test -Dtest=ClassName#methodName` 或 `./gradlew test --tests '*ClassName*'`.

---

## 6. PostgreSQL / SQL & Kubernetes

- **PostgreSQL 常见坑**：
  - 迁移号/Schema 与二进制期望错位（`SchemaDrift` / `sqlstate=42501` 权限 / `FORCE RLS` 缺 `GRANT`）；
  - 跨表多写缺显式事务、高并发热点行无索引全表锁、或缺 `CONCURRENTLY` 建索引锁表。
  - **快查命令**：在 `psql` 或测试库只读查 `pg_stat_activity` 中 `wait_event_type = 'Lock'` 与 `state = 'active'`。
- **Kubernetes / Shell 常见坑**：
  - `Exit Code 137`（`OOMKilled`）优先查大请求未分流/未限页，而非先怪代码逻辑；
  - `livenessProbe` 过严引发冷启动雪崩重启；
  - 运行镜像 digest 与本地 `git main` 分支不一致（**先核 Image Digest，再查代码**！）；
  - Shell 脚本未写 `set -euo pipefail` 导致前序错误被忽略。
