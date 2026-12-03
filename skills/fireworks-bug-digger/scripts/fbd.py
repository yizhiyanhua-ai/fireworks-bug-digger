#!/usr/bin/env python3
"""Fireworks Bug Digger (fbd) v2.0.0 — 60 秒全栈多语言根因定位引擎。

纯 Python 标准库 + rg/git 实现，全只读、0 副作用、严格脱敏。
提供 7 大维度并发诊断与全链路工具链：
  D1. fault-tree  : 多语言逆向构建 1–2 跳错误返回故障树，自动识别静默吞错
  D2. diff-radar  : 近期提交与热点变更扫描（识别回归与基线漂移）
  D3. env-parity  : 源码 ENV/FeatureFlag 与实际运行环境配置对账（零密钥明文输出）
  D4. log-sieve   : 高信噪比日志过滤、快速失败归类与时间窗关联异常
  D5. playbook    : 多语言高频根因指纹库匹配 + 自进化沉淀 (--learn)
  D6. lang-probe  : 自动识别技术栈并扫描 Go/TS/Python/Rust/Java/SQL/Shell 高危陷阱
  D7. stack-diff  : 多语言 Stack Trace 帧解析并与最近 Git Diff 行区间精确交集打分
  +   locate-repro / bisect-gen / doctor / install
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import time
from typing import Any

VERSION = "2.2.0"

SKILL_ROOT = Path(__file__).resolve().parent.parent
BUILTIN_PLAYBOOK_PATH = SKILL_ROOT / "references" / "builtin-playbooks.json"
DEFAULT_LEARNED_PATH = Path.home() / ".cache" / "fireworks-bug-digger" / "learned-playbooks.json"

ALL_SOURCE_GLOBS = [
    "*.go", "*.ts", "*.tsx", "*.js", "*.mjs", "*.cjs",
    "*.py", "*.rs", "*.java", "*.kt", "*.sql", "*.sh",
]

EXCLUDED_GLOBS = [
    "!node_modules/**", "!.git/**", "!dist/**", "!build/**", "!target/**",
    "!vendor/**", "!__pycache__/**", "!.venv/**", "!*.lock", "!go.sum",
]

SKIP_WALK_DIRS = {
    ".git", "node_modules", "dist", "build", "target", "vendor", "__pycache__", ".venv",
}

NOISE_LOG_PATTERNS = [
    re.compile(r"path=/healthz?\b", re.I),
    re.compile(r"path=/readyz?\b", re.I),
    re.compile(r"path=/metrics\b", re.I),
    re.compile(r"path=/auth/status\s+status=401\b", re.I),
    re.compile(r"\bkube-probe\b", re.I),
]

LOG_CALL_RE = re.compile(
    r"\b("
    r"log\.|slog\.|logger\.|LOGGER\.|zap\.|report[A-Z]\w+|fmt\.(Print|Fprint)|"
    r"console\.(error|warn)|logging\.(error|warning|exception)|"
    r"tracing::(error|warn)!|log::(error|warn)!|eprintln!|System\.err\.print"
    r")"
)

SECRET_KEY_RE = re.compile(r"(DSN|SECRET|PASSWORD|TOKEN|PEPPER|PRIVATE|HMAC|API_KEY|SIGNING_KEY)", re.I)

STATUS_TOKENS = {
    "503": ["StatusServiceUnavailable", "503", "ServiceUnavailable", "Service Unavailable", "503"],
    "500": ["StatusInternalServerError", "500", "InternalServerError", "INTERNAL_SERVER_ERROR"],
    "403": ["StatusForbidden", "403", "Forbidden", "FORBIDDEN"],
    "409": ["StatusConflict", "409", "Conflict", "CONFLICT"],
    "400": ["StatusBadRequest", "400", "BadRequest", "BAD_REQUEST"],
    "401": ["StatusUnauthorized", "401", "Unauthorized", "UNAUTHORIZED"],
    "404": ["StatusNotFound", "404", "NotFound", "NOT_FOUND"],
}

# Language marker specs for fast detection
LANG_MARKERS: dict[str, dict[str, Any]] = {
    "go": {"files": ("go.mod", "go.work"), "exts": (".go",)},
    "ts": {"files": ("tsconfig.json", "tsconfig.base.json"), "exts": (".ts", ".tsx")},
    "js": {"files": ("package.json",), "exts": (".js", ".mjs", ".cjs", ".jsx")},
    "python": {"files": ("pyproject.toml", "requirements.txt", "setup.py", "Pipfile"), "exts": (".py",)},
    "rust": {"files": ("Cargo.toml",), "exts": (".rs",)},
    "java": {"files": ("pom.xml", "build.gradle", "build.gradle.kts"), "exts": (".java", ".kt")},
    "sql": {"files": (), "exts": (".sql",)},
    "k8s": {"files": ("Chart.yaml", "kustomization.yaml"), "exts": (".yaml", ".yml")},
}

# Data-driven multi-language stack frame extractors -> yields (file, line, symbol, lang)
STACK_FRAME_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Python Traceback: File "/app/srv/main.py", line 142, in handle_req
    ("python", re.compile(r'File\s+"(?P<file>[^"]+\.py)",\s+line\s+(?P<line>\d+)(?:,\s+in\s+(?P<sym>\S+))?')),
    # TypeScript / JS V8: at handleSubmit (/app/src/api.ts:88:19) or at /app/src/api.js:88:19
    ("ts_js", re.compile(r'at\s+(?:(?P<sym>[^\s(]+)\s+\()?(?P<file>[^\s():]+\.(?:[cm]?[jt]sx?)):(?P<line>\d+):\d+\)?')),
    # Java / Kotlin: at com.example.Service.create(Service.java:142)
    ("java", re.compile(r'at\s+(?P<sym>[A-Za-z0-9_.$<>]+)\((?P<file>[A-Za-z0-9_.-]+\.(?:java|kt)):(?P<line>\d+)\)')),
    # Rust backtrace: at src/handler.rs:89:14  OR  --> src/handler.rs:89:14
    ("rust", re.compile(r'(?:at\s+|-->\s+)(?P<file>[^\s:]+\.rs):(?P<line>\d+)(?::\d+)?')),
    # Go stack/panic/test: /src/internal/api/keys.go:245 +0x123 or internal/api/keys.go:245:
    ("go", re.compile(r'(?P<file>[^\s():]+\.go):(?P<line>\d+)(?:\s+\+0x[0-9a-fA-F]+|:)?')),
    # Generic fallback: file.ext:123
    ("generic", re.compile(r'(?P<file>[^\s"\'():]+\.(?:go|py|ts|tsx|js|mjs|rs|java|kt|sql)):(?P<line>\d+)')),
]

# Multi-language static pitfall/anti-pattern probes (data-driven & zero side effects)
LANG_TRAP_RULES: list[dict[str, Any]] = [
    {
        "id": "GO-CTX-BG",
        "lang": "go",
        "severity": "medium",
        "globs": ["*.go", "!*_test.go"],
        "pattern": r"\bcontext\.Background\(\)",
        "title": "异步/handler 内使用 context.Background() 可能断开上游取消与超时链",
        "hint": "检查是否在请求处理链路内脱离了 req.Context()，必要时改用 context.WithoutCancel(ctx)+WithTimeout。",
    },
    {
        "id": "GO-ERR-IGNORED",
        "lang": "go",
        "severity": "medium",
        "globs": ["*.go", "!*_test.go"],
        "pattern": r"^\s*_\s*=\s*[\w.]+\(",
        "title": "显式丢弃返回值/error (`_ = fn(...)`)",
        "hint": "排查写操作/Close/Commit 错误是否在此处被静默丢弃。",
    },
    {
        "id": "TS-EXPLICIT-ANY",
        "lang": "ts",
        "severity": "medium",
        "globs": ["*.ts", "*.tsx", "!*.test.*", "!*.spec.*"],
        "pattern": r"\bas\s+any\b|@ts-ignore|@ts-nocheck",
        "title": "TypeScript `as any` / `@ts-ignore` 类型逃逸（常掩盖前后端字段契约漂移）",
        "hint": "重点核对接口返回值在此处是否已变成 undefined/snake_case 导致运行时崩溃。",
    },
    {
        "id": "TS-EMPTY-CATCH",
        "langs": ["ts", "js"],
        "severity": "high",
        "globs": ["*.ts", "*.tsx", "*.js", "*.mjs", "!*.test.*", "!*.spec.*"],
        "pattern": r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\}",
        "title": "JS/TS 空 catch 块静默吞掉异常",
        "hint": "补全结构化错误日志或向上抛出，防止故障无声消失。",
    },
    {
        "id": "PY-BARE-EXCEPT",
        "lang": "python",
        "severity": "high",
        "globs": ["*.py", "!test_*.py", "!*_test.py"],
        "pattern": r"^\s*except(?:\s+Exception(?:\s+as\s+\w+)?)?:\s*(?:pass|\.\.\.)?(?:\s+#.*)?$",
        "check_py_empty_except": True,
        "title": "Python 裸 except 或静默 except pass 吞异常",
        "hint": "捕获具体异常并至少使用 logging.exception 记录堆栈。",
    },
    {
        "id": "PY-ASYNC-BLOCKING",
        "lang": "python",
        "severity": "high",
        "globs": ["*.py", "!test_*.py", "!*_test.py"],
        "pattern": r"\b(?:time\.sleep|requests\.(?:get|post|put|delete)|subprocess\.run)\(",
        "require_context": "async def ",
        "title": "Python `async def` 协程内疑似直接调用同步阻塞 IO/Sleep",
        "hint": "协程中同步阻塞会冻结整个事件循环并引发连环超时；改为 asyncio.sleep/httpx.AsyncClient/to_thread。",
    },
    {
        "id": "PY-MUTABLE-DEFAULT",
        "lang": "python",
        "severity": "medium",
        "globs": ["*.py", "!test_*.py", "!*_test.py"],
        "pattern": r"^\s*(?:async\s+)?def\s+\w+\([^)]*=\s*(?:\[\]|\{\})\s*[,)]",
        "title": "Python 可变默认参数 (`=[]` / `={}`)",
        "hint": "跨多次请求/调用共享同一容器对象导致诡异状态污染，改为 `=None`。",
    },
    {
        "id": "RUST-PROD-UNWRAP",
        "lang": "rust",
        "severity": "high",
        "globs": ["*.rs", "!**/tests/**"],
        "pattern": r"\.(?:unwrap|expect)\(",
        "skip_test_cfg": True,
        "title": "Rust 非测试代码调用 `.unwrap()` / `.expect()` 存在直接 Panic 风险",
        "hint": "边界 None/Err 会触发线程甚至进程崩溃，改为 `?` 或明确降级。",
    },
    {
        "id": "RUST-DROP-RESULT",
        "lang": "rust",
        "severity": "medium",
        "globs": ["*.rs", "!**/tests/**"],
        "pattern": r"^\s*let\s+_\s*=",
        "title": "Rust `let _ =` 丢弃 Result/Future 返回值",
        "hint": "确认是否误丢了关键写入错误或未 await 的 Future。",
    },
    {
        "id": "JAVA-EMPTY-CATCH",
        "lang": "java",
        "severity": "high",
        "globs": ["*.java", "*.kt", "!*Test.java", "!*Tests.java"],
        "pattern": r"catch\s*\([^)]+\)\s*\{\s*(?://[^\n]*)?\s*\}",
        "title": "Java/Kotlin 空 catch 块吞并异常",
        "hint": "补充日志上下文或包装为业务异常抛出。",
    },
    {
        "id": "SH-NO-PIPEFAIL",
        "lang": "k8s",
        "severity": "medium",
        "globs": ["*.sh"],
        "pattern": r"^#!/",
        "require_missing_in_file": "set -e",
        "title": "Shell 脚本未启用 `set -e` / `pipefail`，子命令失败会静默继续",
        "hint": "在脚本头部加入 `set -euo pipefail` 防止隐藏失败。",
    },
]


def _has_rg() -> bool:
    return shutil.which("rg") is not None


def _run_cmd(cmd: list[str], cwd: str | None = None, timeout: int = 12) -> tuple[int, str, str]:
    """执行只读子命令并捕获输出，超时强截断防止单探测阻塞。"""
    try:
        p = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().splitlines()
    except OSError:
        return []


def _is_test_path(path: str) -> bool:
    low = path.replace("\\", "/").lower()
    base = os.path.basename(low)
    return (
        "_test." in base
        or ".test." in base
        or ".spec." in base
        or base.startswith("test_")
        or base.endswith("test.java")
        or base.endswith("tests.java")
        or "/tests/" in low
        or "/__tests__/" in low
    )


def _rg_search(
    pattern: str,
    root: str,
    globs: list[str] | None = None,
    fixed: bool = False,
    max_hits: int = 80,
) -> list[tuple[str, int, str]]:
    """使用 rg（缺失时退化为 Python 扫描）快速检索文件与行号。"""
    if _has_rg():
        cmd = ["rg", "-n", "--no-heading", "--color", "never"]
        if fixed:
            cmd.append("-F")
        for g in globs or []:
            cmd.extend(["-g", g])
        for ex in EXCLUDED_GLOBS:
            cmd.extend(["-g", ex])
        cmd.extend(["--max-count", "20", pattern, root])
        rc, out, _ = _run_cmd(cmd, timeout=10)
        if rc not in (0, 1):
            return []
        hits: list[tuple[str, int, str]] = []
        for line in out.splitlines():
            parts = line.split(":", 2)
            if len(parts) == 3 and parts[1].isdigit():
                hits.append((parts[0], int(parts[1]), parts[2]))
                if len(hits) >= max_hits:
                    break
        return hits

    # Pure Python fallback
    rx = re.compile(re.escape(pattern) if fixed else pattern)
    hits = []
    allowed_exts = (
        ".go", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
        ".rs", ".java", ".kt", ".sql", ".yaml", ".yml", ".sh",
    )
    target_paths = [root] if os.path.isfile(root) else []
    if not target_paths:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
            for fn in filenames:
                if fn.endswith(allowed_exts):
                    target_paths.append(os.path.join(dirpath, fn))
    for fpath in target_paths:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for lineno, text in enumerate(f, 1):
                    if rx.search(text):
                        hits.append((fpath, lineno, text.rstrip("\n")))
                        if len(hits) >= max_hits:
                            return hits
        except OSError:
            continue
    return hits


def detect_repo_languages(repo: str) -> dict[str, Any]:
    """毫秒级识别仓库技术栈（支持多语言 Monorepo）。"""
    ext_counts: dict[str, int] = {}
    markers_found: list[str] = []

    root_p = Path(repo)
    for lang, spec in LANG_MARKERS.items():
        for mf in spec["files"]:
            if (root_p / mf).exists():
                markers_found.append(f"{lang}:{mf}")

    # Fast file listing via rg --files (fallback to shallow walk)
    files_list: list[str] = []
    if _has_rg():
        cmd = ["rg", "--files"]
        for ex in EXCLUDED_GLOBS:
            cmd.extend(["-g", ex])
        rc, out, _ = _run_cmd(cmd + [repo], timeout=5)
        if rc in (0, 1):
            files_list = out.splitlines()[:3000]
    if not files_list:
        for dirpath, dirnames, filenames in os.walk(repo):
            dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
            for fn in filenames:
                files_list.append(os.path.join(dirpath, fn))
                if len(files_list) >= 3000:
                    break
            if len(files_list) >= 3000:
                break

    for f in files_list:
        ext = os.path.splitext(f)[1].lower()
        for lang, spec in LANG_MARKERS.items():
            if ext in spec["exts"]:
                ext_counts[lang] = ext_counts.get(lang, 0) + 1
            if os.path.basename(f) in spec["files"] and f"{lang}:{os.path.basename(f)}" not in markers_found:
                markers_found.append(f"{lang}:{os.path.basename(f)}")

    detected = sorted(
        {lang for lang, cnt in ext_counts.items() if cnt > 0} | {m.split(":", 1)[0] for m in markers_found},
        key=lambda l: (-ext_counts.get(l, 0), l),
    )
    return {
        "languages": detected,
        "file_counts": dict(sorted(ext_counts.items(), key=lambda kv: -kv[1])),
        "markers": sorted(set(markers_found))[:20],
    }


def _find_enclosing_scope(lines: list[str], target_line_1idx: int) -> tuple[int, int, str]:
    """从命中行向上查找所属函数或 switch-case 块，向下提取完整闭合块范围（1-based inclusive）。"""
    idx = max(0, min(len(lines) - 1, target_line_1idx - 1))
    func_re = re.compile(
        r"^\s*("
        r"func\s+|(?:async\s+)?def\s+|export\s+(?:default\s+)?(?:async\s+)?function\s+|function\s+|"
        r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+|"
        r"(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\],\s]+\s+\w+\s*\(|"
        r"case\s+\"[^\"]+\"\s*:"
        r")"
    )
    start = idx
    header = lines[idx].strip()
    for i in range(idx, max(-1, idx - 220), -1):
        if func_re.match(lines[i]):
            start = i
            header = lines[i].strip()
            break
    else:
        start = max(0, idx - 30)

    end = min(len(lines) - 1, start + 260)
    is_case = header.startswith("case ")
    brace_depth = 0
    saw_brace = False
    for j in range(start, min(len(lines), start + 350)):
        ln = lines[j]
        if is_case and j > start and re.match(r"^\s*(case\s+|default\s*:)", ln):
            end = j - 1
            break
        if "{" in ln or "}" in ln:
            brace_depth += ln.count("{") - ln.count("}")
            if "{" in ln:
                saw_brace = True
            if saw_brace and brace_depth <= 0 and not is_case:
                end = j
                break
        if j > start + 2 and re.match(r"^(func\s+|def\s+|async\s+def\s+|class\s+|pub\s+fn\s+|fn\s+)", ln):
            end = j - 1
            break
    return start + 1, end + 1, header


def _status_matcher(status: str | None) -> re.Pattern[str]:
    if not status or status == "any":
        return re.compile(
            r"(StatusServiceUnavailable|StatusInternalServerError|StatusForbidden|StatusConflict|StatusBadRequest|"
            r"writeError(?:Code)?\(|return\s+http\.Status\w+|http\.Status(?:5\d\d|4\d\d)|"
            r"raise\s+\w*Error|HTTPException|throw\s+new\s+\w*Error|return\s+Err\(|panic!\(|bail!\(|ResponseStatusException)"
        )
    toks = STATUS_TOKENS.get(str(status), [str(status)])
    pat = "|".join(re.escape(t) for t in toks)
    return re.compile(rf"\b({pat})\b")


def _extract_error_exits(
    path: str,
    lines: list[str],
    start_l: int,
    end_l: int,
    status_rx: re.Pattern[str],
    hints: list[str],
) -> list[dict[str, Any]]:
    """提取作用域内所有匹配的错误返回点，标注前置守卫条件、是否静默吞错与 hint 相关性分。"""
    exits = []
    for ln_no in range(start_l, end_l + 1):
        txt = lines[ln_no - 1]
        if not status_rx.search(txt):
            continue
        stripped = txt.strip()
        if stripped.startswith(("//", "#", "/*", "*")):
            continue
        look_start = max(start_l, ln_no - 8)
        ctx_block = lines[look_start - 1 : min(end_l, ln_no + 1)]
        guard = ""
        for g_no in range(ln_no - 1, look_start - 1, -1):
            g_str = lines[g_no - 1].strip()
            if g_str.startswith(("if ", "else if", "match ", "except ")) or "errors.Is(" in g_str or "err !=" in g_str or "Err(" in g_str:
                guard = f"L{g_no}: {g_str}"
                break
        has_log = any(LOG_CALL_RE.search(x) for x in ctx_block)
        ctx_joined = "\n".join(ctx_block).lower()
        scope_joined = "\n".join(lines[max(0, ln_no - 35) : min(len(lines), ln_no + 5)]).lower()
        matched_hints = [h for h in hints if h and (h.lower() in ctx_joined or h.lower() in scope_joined)]
        score = len(matched_hints) * 10 + (3 if not has_log else 0) + (2 if "err !=" in (guard or "") or "err :=" in scope_joined else 0)
        exits.append(
            {
                "file": path,
                "line": ln_no,
                "code": stripped[:180],
                "guard": guard[:180],
                "silent_error_collapse": not has_log,
                "matched_hints": matched_hints,
                "score": score,
            }
        )
    return exits


def _extract_called_helpers(lines: list[str], start_l: int, end_l: int) -> list[str]:
    """提取作用域内可疑的同项目方法/函数调用名（用于自动 1–2 跳下钻）。"""
    call_re = re.compile(r"(?:\bhandler|\bstore|\bsvc|\bclient|\bself|\bthis)?(?:\.|::)?([A-Za-z_]\w+)\(")
    skip = {
        "Header", "Get", "Values", "Context", "Method", "URL", "String", "Int64",
        "FormatInt", "Is", "Errorf", "Sprintf", "Println", "Info", "Error",
        "Warn", "Debug", "Len", "Append", "append", "len", "make", "print", "format",
        "unwrap", "expect", "clone", "to_string",
    }
    found: list[str] = []
    seen = set()
    for ln_no in range(start_l, end_l + 1):
        for m in call_re.finditer(lines[ln_no - 1]):
            fn = m.group(1)
            if fn not in skip and fn not in seen and len(fn) >= 6:
                seen.add(fn)
                found.append(fn)
    return found[:18]


def probe_fault_tree(
    repo: str,
    route: str | None = None,
    error_text: str | None = None,
    status: str | None = None,
    hints: list[str] | None = None,
    max_hops: int = 2,
) -> dict[str, Any]:
    """D1: 多语言逆向故障树生成与静默吞错检测。"""
    hints = hints or []
    queries: list[str] = []
    if route:
        queries.append(route)
        seg = [s for s in route.strip("/").split("/") if s and not s.startswith("{")]
        if seg:
            queries.append(seg[-1])
    if error_text:
        # Take first meaningful line in case full trace passed as error
        first_err_line = next((l.strip() for l in error_text.splitlines() if l.strip()), error_text)
        queries.append(first_err_line[:120])
    if not queries and hints:
        queries.extend(hints[:2])

    entry_hits: list[tuple[str, int, str]] = []
    for q in queries:
        found = _rg_search(q, repo, globs=ALL_SOURCE_GLOBS, fixed=True, max_hits=30)
        prod_hits = [h for h in found if not _is_test_path(h[0])]
        entry_hits.extend(prod_hits or found)
        if prod_hits and len(entry_hits) >= 6:
            break

    status_rx = _status_matcher(status)
    scopes_seen: set[tuple[str, int]] = set()
    analyzed_scopes: list[dict[str, Any]] = []
    all_exits: list[dict[str, Any]] = []
    helper_queue: list[str] = []

    for fpath, lineno, _ in entry_hits[:10]:
        lines = _read_lines(fpath)
        if not lines:
            continue
        sl, el, hdr = _find_enclosing_scope(lines, lineno)
        if (fpath, sl) in scopes_seen:
            continue
        scopes_seen.add((fpath, sl))
        exits = _extract_error_exits(fpath, lines, sl, el, status_rx, hints)
        if exits or (route and route in hdr) or (route and any(route in lines[k - 1] for k in range(sl, min(el + 1, sl + 15)))):
            analyzed_scopes.append({"file": fpath, "start_line": sl, "end_line": el, "header": hdr, "exits_count": len(exits)})
            all_exits.extend(exits)
            helper_queue.extend(_extract_called_helpers(lines, sl, el))

    if max_hops >= 2 and helper_queue:
        prio_kw = ("ready", "bind", "create", "quota", "write", "route", "policy", "avail", "check", "verify", "member", "grant", "limit", "handle", "save")
        ordered_helpers = sorted(
            set(helper_queue),
            key=lambda h: (
                -sum(1 for t in hints if t.lower() in h.lower()),
                -sum(1 for k in prio_kw if k in h.lower()),
                h,
            ),
        )[:10]
        for fn in ordered_helpers:
            def_pat = (
                rf"(?:func\s+(?:\([^)]+\)\s*)?|def\s+|function\s+|fn\s+){re.escape(fn)}\("
            )
            def_hits = _rg_search(def_pat, repo, globs=ALL_SOURCE_GLOBS, fixed=False, max_hits=6)
            for hfpath, hline, _ in def_hits:
                if _is_test_path(hfpath):
                    continue
                hlines = _read_lines(hfpath)
                if not hlines:
                    continue
                hsl, hel, hhdr = _find_enclosing_scope(hlines, hline)
                if (hfpath, hsl) in scopes_seen:
                    continue
                scopes_seen.add((hfpath, hsl))
                hexits = _extract_error_exits(hfpath, hlines, hsl, hel, status_rx, hints)
                if hexits:
                    analyzed_scopes.append({"file": hfpath, "start_line": hsl, "end_line": hel, "header": f"[hop2] {hhdr}", "exits_count": len(hexits)})
                    all_exits.extend(hexits)

    deduped: list[dict[str, Any]] = []
    seen_fl: set[tuple[str, int]] = set()
    for ex in sorted(all_exits, key=lambda x: (-x["score"], x["file"], x["line"])):
        key = (ex["file"], ex["line"])
        if key not in seen_fl:
            seen_fl.add(key)
            deduped.append(ex)
    silent_count = sum(1 for x in deduped if x["silent_error_collapse"])
    return {
        "queries": queries,
        "entry_files_scanned": len(scopes_seen),
        "scopes": analyzed_scopes[:15],
        "total_error_exits": len(deduped),
        "silent_collapse_exits": silent_count,
        "top_suspects": deduped[:20],
    }


def probe_diff_radar(repo: str, suspect_files: list[str] | None = None, limit: int = 15) -> dict[str, Any]:
    """D2: 扫描近期 commit 历史、当前工作树状态及可疑文件的最近修改。"""
    rc, branch, _ = _run_cmd(["git", "-C", repo, "rev-parse", "--abbrev-ref", "HEAD"])
    branch_name = branch.strip() if rc == 0 else "unknown"
    _, head_sha, _ = _run_cmd(["git", "-C", repo, "rev-parse", "--short", "HEAD"])
    _, dirty, _ = _run_cmd(["git", "-C", repo, "status", "--short"])
    _, recent_log, _ = _run_cmd(["git", "-C", repo, "log", f"-n{limit}", "--format=%h %ci %s"])

    rel_paths = []
    for p in (suspect_files or []):
        try:
            rel_paths.append(os.path.relpath(p, repo))
        except ValueError:
            pass
    file_commits = []
    if rel_paths:
        uniq_dirs = sorted({os.path.dirname(rp) or rp for rp in rel_paths if rp})[:5]
        if uniq_dirs:
            _, flog, _ = _run_cmd(["git", "-C", repo, "log", "-n10", "--oneline", "--"] + uniq_dirs)
            file_commits = [l for l in flog.splitlines() if l.strip()]

    return {
        "repo": repo,
        "branch": branch_name,
        "head": head_sha.strip(),
        "dirty_files_count": len([l for l in dirty.splitlines() if l.strip()]),
        "recent_commits": [l for l in recent_log.splitlines() if l.strip()][:limit],
        "suspect_dir_recent_commits": file_commits,
    }


def _redact_env_value(key: str, val: str) -> str:
    if SECRET_KEY_RE.search(key) and not val.startswith("<secretKeyRef:"):
        return "<REDACTED>"
    if "postgres://" in val or ("://" in val and "@" in val):
        return "<REDACTED_DSN>"
    return val[:90]


def _load_runtime_env_keys(env_file: str) -> dict[str, str]:
    """解析 .env / K8s env export / JSON env，仅返回脱敏后的存在态。"""
    out: dict[str, str] = {}
    if not env_file or not os.path.exists(env_file):
        return out
    raw = Path(env_file).read_text(encoding="utf-8", errors="ignore")
    stripped = raw.strip()
    if stripped.startswith(("[", "{")):
        try:
            obj = json.loads(stripped)
            items = obj if isinstance(obj, list) else obj.get("env", [])
            for it in items:
                if isinstance(it, dict) and "name" in it:
                    k = str(it["name"]).strip()
                    v = str(it.get("value") or it.get("valueFrom") or "<set>")
                    out[k] = _redact_env_value(k, v)
            if out:
                return out
        except json.JSONDecodeError:
            pass

    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "===")) or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip().lstrip("export ").strip()
        if re.match(r"^[A-Z][A-Z0-9_]{2,}$", k):
            out[k] = _redact_env_value(k, v.strip().strip('"').strip("'"))
    return out


def probe_env_parity(repo: str, scope_dirs: list[str] | None = None, env_file: str | None = None) -> dict[str, Any]:
    """D3: 对比源码声明/读取的 ENV 开关与运行时 env 清单（多语言通用，严格脱敏）。"""
    search_roots = list(scope_dirs or [repo])
    cmd_root = os.path.join(repo, "cmd")
    if os.path.isdir(cmd_root):
        if scope_dirs is None:
            for dname in sorted(os.listdir(cmd_root))[:4]:
                cand = os.path.join(cmd_root, dname)
                if os.path.isdir(cand) and cand not in search_roots:
                    search_roots.append(cand)
        elif not any(os.path.basename(os.path.dirname(d)) == "cmd" or d.rstrip("/").endswith("/cmd") for d in search_roots):
            svcs = [os.path.basename(d.rstrip("/")).lower() for d in list(search_roots)]
            for dname in sorted(os.listdir(cmd_root)):
                cand = os.path.join(cmd_root, dname)
                if os.path.isdir(cand) and (any(s and s in dname.lower() for s in svcs) or "control" in dname.lower() or "api" in dname.lower()):
                    if cand not in search_roots:
                        search_roots.append(cand)

    env_pat = (
        r'(?:os\.Getenv|Getenv|process\.env\.|import\.meta\.env\.|os\.environ(?:\.get)?\[?|'
        r'std::env::(?:var|option_env!)|env!|System\.getenv)\(?["\']?([A-Z][A-Z0-9_]{3,})["\']?\)?|'
        r'(?:const\s+env\w+|env[A-Z]\w*)\s*=\s*["\']([A-Z][A-Z0-9_]{4,})["\']'
    )
    var_locations: dict[str, list[str]] = {}
    globs = ALL_SOURCE_GLOBS + ["!*_test.go", "!*.test.*", "!*.spec.*", "!test_*.py", "!*_test.py"]
    # Extract exact variable name from env-access calls to support any project prefix without false hits
    var_call_re = re.compile(
        r'(?:os\.Getenv|Getenv|os\.environ(?:\.get)?\[?|std::env::(?:var|option_env!)|env!|System\.getenv)\(\s*["\']([A-Z][A-Z0-9_]{3,})["\']|'
        r'(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{3,})|'
        r'(?:const\s+env\w+|env[A-Z]\w*)\s*=\s*["\']([A-Z][A-Z0-9_]{4,})["\']'
    )
    ignore_vars = {"PATH", "HOME", "USER", "SHELL", "PWD", "TERM", "LANG", "TMPDIR"}
    for sr in search_roots[:8]:
        if not os.path.exists(sr):
            continue
        hits = _rg_search(env_pat, sr, globs=globs, fixed=False, max_hits=200)
        for fpath, lineno, txt in hits:
            if _is_test_path(fpath):
                continue
            for m in var_call_re.finditer(txt):
                var = m.group(1) or m.group(2) or m.group(3)
                if var and var not in ignore_vars:
                    rel = os.path.relpath(fpath, repo) if fpath.startswith(repo) else fpath
                    var_locations.setdefault(var, []).append(f"{rel}:{lineno}")

    runtime_env = _load_runtime_env_keys(env_file) if env_file else {}
    present = {}
    missing = []
    for var in sorted(var_locations):
        locs = var_locations[var][:3]
        if not env_file:
            present[var] = {"locations": locs}
        elif var in runtime_env:
            present[var] = {"value": runtime_env[var], "locations": locs}
        else:
            missing.append({"var": var, "locations": locs})

    return {
        "env_file_provided": bool(env_file),
        "runtime_env_count": len(runtime_env),
        "code_vars_found": len(var_locations),
        "missing_in_runtime_env": missing,
        "present_vars_sample": dict(list(present.items())[:25]),
    }


def _parse_log_ts(line: str) -> float | None:
    m = re.search(r"(\d{4}[/-]\d{2}[/-]\d{2}[T\s]\d{2}:\d{2}:\d{2})", line)
    if not m:
        return None
    s = m.group(1).replace("/", "-").replace("T", " ")
    try:
        dt = datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


_HTTP_KV_RE = re.compile(r"method=(\w+)\s+path=(\S+)\s+status=(\d+)(?:\s+duration_ms=(\d+))?")
_HTTP_ACCESS_RE = re.compile(r'"(GET|POST|PUT|PATCH|DELETE)\s+([^\s"]+)(?:\s+HTTP/[\d.]+)?"\s+(\d{3})\b')


def _parse_http_log_fields(raw: str) -> tuple[str, str, int, int | None] | None:
    """统一提取 KV、JSON 行或标准 HTTP 访问日志中的 method / path / status / duration_ms。"""
    rm = _HTTP_KV_RE.search(raw)
    if rm:
        return rm.group(1), rm.group(2), int(rm.group(3)), int(rm.group(4)) if rm.group(4) else None

    s = raw.strip()
    if "{" in s and s.endswith("}"):
        try:
            obj = json.loads(s[s.index("{") :])
            if isinstance(obj, dict):
                st_raw = obj.get("status") or obj.get("statusCode") or obj.get("http_status")
                path_raw = obj.get("path") or obj.get("url") or obj.get("uri")
                if st_raw is not None and path_raw:
                    method = str(obj.get("method") or obj.get("http_method") or "HTTP").upper()
                    dur_raw = obj.get("duration_ms") or obj.get("latency_ms")
                    dur = int(float(dur_raw)) if dur_raw is not None else None
                    return method, str(path_raw), int(st_raw), dur
        except (ValueError, TypeError):
            pass

    am = _HTTP_ACCESS_RE.search(raw)
    if am:
        return am.group(1), am.group(2), int(am.group(3)), None
    return None


def probe_log_sieve(log_file: str, focus: str | None = None, window_sec: float = 5.0) -> dict[str, Any]:
    """D4: 日志降噪过滤、按路径/状态码聚合、识别快速失败与时间窗伴随报错。"""
    if not log_file or not os.path.exists(log_file):
        return {"error": f"log file not found: {log_file}"}

    lines = _read_lines(log_file)
    total = len(lines)
    kept: list[tuple[int, float | None, str]] = []
    noise_dropped = 0
    buckets: dict[str, dict[str, Any]] = {}
    anomalies: list[dict[str, Any]] = []
    focus_timestamps: list[float] = []

    err_re = re.compile(r"(failed|error|panic|panicked at|traceback|sqlstate=|exception|oomkilled|exit code 137|status=5\d\d|status=403|\"status\":\s*5\d\d)", re.I)

    for idx, raw in enumerate(lines, 1):
        if any(p.search(raw) for p in NOISE_LOG_PATTERNS):
            noise_dropped += 1
            continue
        ts = _parse_log_ts(raw)
        kept.append((idx, ts, raw))

        parsed_http = _parse_http_log_fields(raw)
        if parsed_http:
            method, path, st, dur = parsed_http
            norm_path = re.sub(r"/keys/[^/\s]+/quota-usage", "/keys/{id}/quota-usage", path)
            bkey = f"{method} {norm_path} [{st}]"
            b = buckets.setdefault(bkey, {"count": 0, "status": st, "durations_ms": []})
            b["count"] += 1
            if dur is not None:
                b["durations_ms"].append(dur)
            if focus and (focus in raw or st >= 500) and ts is not None:
                focus_timestamps.append(ts)
            if st >= 400:
                anomalies.append({"line": idx, "ts": ts, "kind": f"http_{st}", "text": raw[:220]})
        elif err_re.search(raw):
            anomalies.append({"line": idx, "ts": ts, "kind": "error_line", "text": raw[:220]})
            if focus and focus in raw and ts is not None:
                focus_timestamps.append(ts)

    err_buckets = []
    for k, b in sorted(buckets.items(), key=lambda kv: (-kv[1]["status"], -kv[1]["count"])):
        if b["status"] >= 400:
            ds = b["durations_ms"]
            avg_d = round(sum(ds) / len(ds), 1) if ds else None
            err_buckets.append({"endpoint": k, "count": b["count"], "avg_duration_ms": avg_d, "fast_fail": (avg_d is not None and avg_d < 100)})

    correlated = []
    if focus_timestamps:
        for a in anomalies:
            if a["ts"] is not None and any(abs(a["ts"] - ft) <= window_sec for ft in focus_timestamps):
                correlated.append(a)
    else:
        correlated = anomalies[:25]

    return {
        "total_lines": total,
        "noise_dropped": noise_dropped,
        "kept_lines": len(kept),
        "kept_sample": [{"line": idx, "text": raw[:220]} for idx, _, raw in kept[:30]],
        "non_2xx_summary": err_buckets[:20],
        "correlated_anomalies": correlated[:25],
    }


def _resolve_repo_file(raw_path: str, repo: str, repo_files: list[str]) -> str | None:
    """将容器路径/file://URI/Java类名或相对路径归一化匹配到 repo 内真实相对路径。"""
    cleaned = raw_path.strip().replace("\\", "/")
    cleaned = re.sub(r"^file://", "", cleaned)
    if "?" in cleaned:
        cleaned = cleaned.split("?", 1)[0]
    # Direct relative or inside repo
    if os.path.isabs(cleaned):
        try:
            rel = os.path.relpath(cleaned, os.path.abspath(repo))
            if not rel.startswith("..") and os.path.exists(os.path.join(repo, rel)):
                return rel
        except ValueError:
            pass
    elif os.path.exists(os.path.join(repo, cleaned)):
        return cleaned.lstrip("./")

    # Strip common container prefixes (/app/, /workspace/, /src/, /go/src/.../)
    segs = [s for s in cleaned.split("/") if s]
    for i in range(len(segs)):
        suffix = "/".join(segs[i:])
        if os.path.exists(os.path.join(repo, suffix)):
            return suffix
    # Basename / suffix match against indexed repo files (preferring non-vendor/non-node_modules)
    tail = segs[-1] if segs else cleaned
    candidates = [rf for rf in repo_files if rf.endswith("/" + tail) or rf == tail]
    if candidates:
        # Pick longest common suffix match
        candidates.sort(key=lambda rf: (-sum(1 for a, b in zip(reversed(rf.split("/")), reversed(segs)) if a == b), len(rf)))
        return candidates[0]
    return None


def _list_repo_files(repo: str, cap: int = 50000) -> list[str]:
    if _has_rg():
        cmd = ["rg", "--files"] + [a for ex in EXCLUDED_GLOBS for a in ("-g", ex)] + [repo]
        rc, out, _ = _run_cmd(cmd, timeout=8)
        if rc in (0, 1):
            rels = []
            for p in out.splitlines():
                try:
                    rels.append(os.path.relpath(p, repo))
                except ValueError:
                    rels.append(p)
            rels.sort()
            return rels[:cap] if cap > 0 else rels
    rels: list[str] = []
    for dp, dns, fns in os.walk(repo):
        dns[:] = sorted(d for d in dns if d not in SKIP_WALK_DIRS)
        for fn in sorted(fns):
            rels.append(os.path.relpath(os.path.join(dp, fn), repo))
            if cap > 0 and len(rels) >= cap:
                return rels
    return rels


def parse_stack_frames(trace_text: str, repo: str) -> list[dict[str, Any]]:
    """解析 Go/TS/JS/Python/Rust/Java 堆栈帧并映射回本地仓库文件。"""
    repo_files = _list_repo_files(repo)
    frames: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for idx, line in enumerate(trace_text.splitlines(), 1):
        for lang, rx in STACK_FRAME_PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            raw_file = m.group("file")
            line_no = int(m.group("line"))
            sym = m.groupdict().get("sym") or ""
            # Skip obvious runtime/stdlib/third-party noise when mapping
            if any(skip in raw_file for skip in ("/usr/local/go/src/", "node:internal", "site-packages/", "/rustc/", "java.base/")):
                continue
            resolved = _resolve_repo_file(raw_file, repo, repo_files)
            key = (resolved or raw_file, line_no)
            if key in seen:
                continue
            seen.add(key)
            frames.append({
                "frame_order": len(frames) + 1,
                "trace_line": idx,
                "lang": lang,
                "raw_file": raw_file,
                "repo_file": resolved,
                "line": line_no,
                "symbol": sym,
                "in_repo": resolved is not None,
            })
            break
    return frames[:40]


def _collect_git_diff_hunks(repo: str, commits: int = 8) -> dict[str, list[tuple[int, int]]]:
    """只读采集最近 N 个提交与当前工作区的变更行区间 {rel_path: [(start, end), ...]}。"""
    rc, rev_list, _ = _run_cmd(["git", "-C", repo, "rev-list", "--count", "HEAD"], timeout=5)
    hunks: dict[str, list[tuple[int, int]]] = {}
    diff_specs: list[list[str]] = [["git", "-C", repo, "diff", "--unified=0", "HEAD"]]
    if rc == 0 and rev_list.strip().isdigit():
        cnt = int(rev_list.strip())
        back = min(commits, max(0, cnt - 1))
        if back >= 1:
            diff_specs.append(["git", "-C", repo, "diff", "--unified=0", f"HEAD~{back}..HEAD"])

    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for cmd in diff_specs:
        drc, out, _ = _run_cmd(cmd, timeout=8)
        if drc != 0:
            continue
        cur_file: str | None = None
        for ln in out.splitlines():
            if ln.startswith("+++ b/"):
                cur_file = ln[6:].strip()
            elif ln.startswith("@@ ") and cur_file:
                hm = hunk_re.match(ln)
                if hm:
                    start = int(hm.group(1))
                    span = int(hm.group(2)) if hm.group(2) is not None else 1
                    end = max(start, start + max(0, span - 1))
                    hunks.setdefault(cur_file, []).append((start, end))
    return hunks


def probe_stack_diff(
    repo: str,
    trace_text: str | None = None,
    trace_file: str | None = None,
    commits: int = 8,
) -> dict[str, Any]:
    """D7: 将多语言 Traceback 帧与最近 Git Diff 行区间做因果交集，定位直接肇事提交与精确代码行。"""
    raw = trace_text or ""
    if trace_file:
        if not os.path.exists(trace_file):
            return {"error": f"trace file not found: {trace_file}"}
        raw = Path(trace_file).read_text(encoding="utf-8", errors="ignore")
    if not raw.strip():
        return {"frames_parsed": 0, "repo_frames": 0, "causal_suspects": []}

    frames = parse_stack_frames(raw, repo)
    hunks = _collect_git_diff_hunks(repo, commits=commits)
    ranked: list[dict[str, Any]] = []

    for fr in frames:
        rf = fr["repo_file"]
        if not rf:
            continue
        lno = fr["line"]
        file_hunks = hunks.get(rf, [])
        exact_hit = False
        min_dist: int | None = None
        for hs, he in file_hunks:
            if hs <= lno <= he:
                exact_hit = True
                min_dist = 0
                break
            d = min(abs(lno - hs), abs(lno - he))
            min_dist = d if min_dist is None else min(min_dist, d)

        score = 20  # baseline in-repo frame
        reason = "in-repo stack frame"
        if exact_hit:
            score += 100
            reason = "EXACT_DIFF_HUNK_HIT"
        elif min_dist is not None and min_dist <= 30:
            score += 65 - min_dist
            reason = f"NEAR_DIFF_HUNK (±{min_dist}L)"
        elif file_hunks:
            score += 35
            reason = "SAME_FILE_RECENTLY_MODIFIED"
        # Earlier frames in stack trace get mild tie-breaker
        score += max(0, 10 - fr["frame_order"])
        ranked.append({**fr, "score": score, "intersection": reason, "diff_distance_lines": min_dist})

    ranked.sort(key=lambda x: (-x["score"], x["frame_order"]))

    # Enrich top 5 in-repo frames with read-only git line blame/commit info
    for item in ranked[:5]:
        rf = item["repo_file"]
        lno = item["line"]
        rc, bout, _ = _run_cmd(
            ["git", "-C", repo, "log", "-n1", "--format=%h|%cr|%an|%s", f"-L{lno},{lno}:{rf}"],
            timeout=5,
        )
        if rc == 0 and bout.strip():
            first = bout.splitlines()[0].strip()
            parts = first.split("|", 3)
            if len(parts) == 4:
                item["last_line_commit"] = {
                    "sha": parts[0],
                    "when": parts[1],
                    "author": parts[2],
                    "subject": parts[3][:120],
                }

    return {
        "frames_parsed": len(frames),
        "repo_frames": len(ranked),
        "diff_files_checked": len(hunks),
        "causal_suspects": ranked[:12],
        "all_frames_sample": frames[:15],
    }


def _is_real_py_empty_or_bare_except(lines: list[str], lineno_1idx: int, text: str) -> bool:
    """区分真正的裸 except / 空 except pass 与带有实质处理或 noqa 豁免的 except Exception 块。"""
    stripped = text.strip()
    if "# noqa" in stripped:
        return False
    # True bare `except:` (without catching Exception) is always dangerous unless noqa
    if re.match(r"^except\s*:", stripped):
        return True
    # Inline `except Exception ...: pass` or `...`
    if re.search(r":\s*(?:pass|\.\.\.)(?:\s+#.*)?$", stripped):
        return True
    # Otherwise inspect next non-empty line in body: flag only if body is pass / ... / dedented empty
    base_indent = len(text) - len(text.lstrip())
    for nxt in lines[lineno_1idx : min(len(lines), lineno_1idx + 4)]:
        ns = nxt.strip()
        if not ns or ns.startswith("#"):
            continue
        nxt_indent = len(nxt) - len(nxt.lstrip())
        if nxt_indent <= base_indent:
            return True
        return ns in ("pass", "...") or ns.startswith(("pass ", "pass#", "..."))
    return False


def _rule_matches_langs(rule: dict[str, Any], active_langs: set[str]) -> bool:
    rule_langs = rule.get("langs") or ([rule["lang"]] if "lang" in rule else [])
    return any(l in active_langs for l in rule_langs)


def _pass_rule_context_filter(
    rule: dict[str, Any],
    fpath: str,
    lineno: int,
    text: str,
    file_cache: dict[str, list[str]],
) -> bool:
    """运行多语言语义上下文过滤器，消除非空 except、同步阻塞外函数、#[cfg(test)] 等误报。"""
    def _lines() -> list[str]:
        if fpath not in file_cache:
            file_cache[fpath] = _read_lines(fpath)
        return file_cache[fpath]

    if rule.get("check_py_empty_except") and not _is_real_py_empty_or_bare_except(_lines(), lineno, text):
        return False
    req_ctx = rule.get("require_context")
    if req_ctx and req_ctx not in "\n".join(_lines()[max(0, lineno - 25) : lineno]):
        return False
    if rule.get("skip_test_cfg") and "#[cfg(test)]" in "\n".join(_lines()[max(0, lineno - 45) : lineno]):
        return False
    miss_pat = rule.get("require_missing_in_file")
    if miss_pat and any(miss_pat in l for l in _lines()[:20]):
        return False
    return True


def probe_lang_radar(
    repo: str,
    suspect_files: list[str] | None = None,
    languages: list[str] | None = None,
) -> dict[str, Any]:
    """D6: 多编程语言静态陷阱探测（Go/TS/Python/Rust/Java/Shell）。"""
    tech = detect_repo_languages(repo)
    active_langs = set(languages or tech["languages"])
    scope_files = [f for f in (suspect_files or []) if os.path.isfile(f)]
    file_cache: dict[str, list[str]] = {}
    findings: list[dict[str, Any]] = []

    for rule in LANG_TRAP_RULES:
        if not _rule_matches_langs(rule, active_langs):
            continue
        primary_lang = rule.get("lang") or (rule.get("langs") or ["unknown"])[0]
        hits: list[tuple[str, int, str]] = []
        if scope_files:
            exts = tuple(g.lstrip("*") for g in rule["globs"] if not g.startswith("!"))
            for sf in scope_files[:15]:
                if any(sf.endswith(e) for e in exts):
                    hits.extend(_rg_search(rule["pattern"], sf, fixed=False, max_hits=10))
        else:
            hits = _rg_search(rule["pattern"], repo, globs=rule["globs"], fixed=False, max_hits=25)

        for fpath, lineno, text in hits:
            if _is_test_path(fpath):
                continue
            if not _pass_rule_context_filter(rule, fpath, lineno, text, file_cache):
                continue
            rel = os.path.relpath(fpath, repo) if fpath.startswith(repo) else fpath
            findings.append({
                "rule_id": rule["id"],
                "lang": primary_lang,
                "severity": rule["severity"],
                "file": rel,
                "line": lineno,
                "code": text.strip()[:140],
                "title": rule["title"],
                "hint": rule["hint"],
            })

    # Deduplicate by (rule_id, file, line)
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    for f in sorted(findings, key=lambda x: (sev_rank.get(x["severity"], 9), x["file"], x["line"])):
        k = (f["rule_id"], f["file"], f["line"])
        if k not in seen:
            seen.add(k)
            deduped.append(f)

    return {
        "detected_tech_stack": tech,
        "rules_evaluated": sum(1 for r in LANG_TRAP_RULES if _rule_matches_langs(r, active_langs)),
        "findings_count": len(deduped),
        "findings": deduped[:25],
    }


def _load_playbooks(learned_path: Path | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for p in (BUILTIN_PLAYBOOK_PATH, learned_path or DEFAULT_LEARNED_PATH):
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    items.extend(data)
            except (OSError, json.JSONDecodeError):
                continue
    return items


def probe_playbook_match(
    status: str | None,
    route: str | None,
    error_text: str | None,
    hints: list[str],
    log_report: dict[str, Any] | None,
    fault_report: dict[str, Any] | None,
    lang_report: dict[str, Any] | None = None,
    learned_path: Path | None = None,
) -> list[dict[str, Any]]:
    """D5: 基于症状特征、多语言静态陷阱与证据签名匹配历史高频根因模板。"""
    corpus = " ".join(filter(None, [status or "", route or "", error_text or "", " ".join(hints)])).lower()
    if fault_report and fault_report.get("silent_collapse_exits", 0) > 0:
        corpus += " silent_error_collapse"
    if log_report:
        for b in log_report.get("non_2xx_summary", []):
            if b.get("fast_fail") and "503" in b.get("endpoint", ""):
                corpus += " fast_fail_503"
            corpus += " " + b.get("endpoint", "").lower()
        for a in log_report.get("correlated_anomalies", []):
            corpus += " " + a.get("text", "").lower()
    if lang_report:
        for fd in lang_report.get("findings", []):
            corpus += " " + fd.get("rule_id", "").lower() + " " + fd.get("title", "").lower()

    matches = []
    for pb in _load_playbooks(learned_path):
        sigs = pb.get("signatures", [])
        hit_sigs = [s for s in sigs if s.lower() in corpus]
        if hit_sigs:
            matches.append(
                {
                    "id": pb["id"],
                    "title": pb["title"],
                    "score": len(hit_sigs),
                    "matched_signatures": hit_sigs,
                    "likely_root_cause": pb["root_cause"],
                    "fast_check": pb["fast_check"],
                    "fix_pattern": pb["fix_pattern"],
                }
            )
    matches.sort(key=lambda x: -x["score"])
    return matches[:5]


def _needs_gowork_off(repo: str) -> bool:
    cur = Path(repo).resolve()
    return any((p / "go.work").exists() for p in (cur, cur.parent))


def _discover_trilogy_skills() -> dict[str, dict[str, Any]]:
    """探测本机安装的 Fireworks 三件套兄弟工具 (fbk / feb / fbd) 路径、版本与无 PATH 自足命令。"""
    specs = (
        ("fbk", "fireworks-branch-killer", "scripts/fbk.py", ("bin/fbk.js", "bin/fbk")),
        ("feb", "fireworks-env-bridge", "scripts/feb.py", ("bin/feb",)),
        ("fbd", "fireworks-bug-digger", "scripts/fbd.py", ("bin/fbd",)),
    )
    search_bases = [
        SKILL_ROOT.parent,
        Path.home() / ".agents" / "skills",
        Path.home() / ".claude" / "skills",
        Path.home() / ".codex" / "skills",
    ]
    out: dict[str, dict[str, Any]] = {}
    for short, pkg_name, rel_script, rel_bins in specs:
        found_dir: Path | None = None
        for base in search_bases:
            cand = base / pkg_name
            if (cand / rel_script).is_file() or any((cand / rb).exists() for rb in rel_bins):
                found_dir = cand
                break
        ver = None
        if found_dir and (found_dir / "package.json").is_file():
            try:
                ver = json.loads((found_dir / "package.json").read_text(encoding="utf-8")).get("version")
            except (OSError, json.JSONDecodeError):
                pass
        script_p = (found_dir / rel_script) if (found_dir and (found_dir / rel_script).is_file()) else None
        bin_p = next(((found_dir / rb) for rb in rel_bins if found_dir and (found_dir / rb).exists()), None)
        which_path = shutil.which(short)
        resolved_bin = which_path or (str(bin_p) if bin_p else None)
        cmd_str = resolved_bin or (f"python3 {shlex.quote(str(script_p))}" if script_p else short)
        out[short] = {
            "installed": bool(found_dir or which_path),
            "version": ver,
            "skill_dir": str(found_dir) if found_dir else None,
            "script": str(script_p) if script_p else None,
            "bin": resolved_bin,
            "cmd": cmd_str,
        }
    return out


def _wrap_with_feb_clean_run(repo: str, command_str: str) -> str:
    """将原生单测命令包裹为可脱离 PATH 直接执行的 `feb clean-run --cwd <repo> -- ...`。"""
    if not command_str:
        return ""
    inner = command_str.strip()
    cd_prefix = f"cd {repo} && "
    if inner.startswith(cd_prefix):
        inner = inner[len(cd_prefix):].strip()
    if inner.startswith("GOWORK=off "):
        inner = inner[len("GOWORK=off "):].strip()
    feb_cmd = _discover_trilogy_skills()["feb"]["cmd"]
    return f"{feb_cmd} clean-run --cwd {shlex.quote(repo)} -- {inner}"


def cmd_locate_repro(repo: str, suspect_files: list[str], symbol: str | None = None) -> dict[str, Any]:
    """根据疑似文件/包快速生成跨语言精准最小测试切片命令（Go/TS-JS/Py/Rust/Java）。"""
    cmds: list[dict[str, str]] = []
    seen_pkgs = set()
    go_prefix = "GOWORK=off " if _needs_gowork_off(repo) else ""
    has_vitest = os.path.exists(os.path.join(repo, "vitest.config.ts")) or os.path.exists(os.path.join(repo, "vitest.config.mts"))
    has_pom = os.path.exists(os.path.join(repo, "pom.xml"))
    has_gradle = os.path.exists(os.path.join(repo, "gradlew"))

    for fpath in suspect_files:
        abs_file = fpath if os.path.isabs(fpath) else os.path.join(repo, fpath)
        rel = os.path.relpath(abs_file, repo) if abs_file.startswith(os.path.abspath(repo)) else fpath
        pkg_dir = os.path.dirname(rel) or "."
        key = (os.path.splitext(fpath)[1], pkg_dir)
        if key in seen_pkgs:
            continue
        seen_pkgs.add(key)

        abs_dir = os.path.join(repo, pkg_dir)
        test_files = [
            fn for fn in (os.listdir(abs_dir) if os.path.isdir(abs_dir) else [])
            if _is_test_path(fn)
        ]

        if fpath.endswith(".go"):
            run_flag = f"-run '{symbol}'" if symbol else ""
            raw_cmd = f"cd {repo} && {go_prefix}go test -v ./{pkg_dir} {run_flag}".strip()
            cmds.append({
                "kind": "go_unit_slice",
                "command": raw_cmd,
                "isolated_command": _wrap_with_feb_clean_run(repo, raw_cmd),
                "race_command": f"cd {repo} && {go_prefix}go test -race -v ./{pkg_dir} {run_flag}".strip(),
                "test_files": ", ".join(test_files[:4]),
            })
        elif fpath.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
            tfile = os.path.join(pkg_dir, test_files[0]) if test_files else pkg_dir
            runner = f"npx vitest run {tfile}" if has_vitest else f"node --test {tfile}"
            raw_cmd = f"cd {repo} && {runner}"
            cmds.append({"kind": "ts_js_slice", "command": raw_cmd, "isolated_command": _wrap_with_feb_clean_run(repo, raw_cmd), "test_files": ", ".join(test_files[:4])})
        elif fpath.endswith(".py"):
            if shutil.which("pytest"):
                cmd_str = f"cd {repo} && pytest -q {os.path.join(pkg_dir, test_files[0]) if test_files else pkg_dir}"
            elif test_files:
                mod = f"{pkg_dir.replace('/', '.')}.{os.path.splitext(test_files[0])[0]}".lstrip(".")
                cmd_str = f"cd {repo} && python3 -m unittest {mod} -v"
            else:
                cmd_str = f"cd {repo} && python3 -m unittest discover -s {pkg_dir} -v"
            cmds.append({"kind": "python_slice", "command": cmd_str, "isolated_command": _wrap_with_feb_clean_run(repo, cmd_str), "test_files": ", ".join(test_files[:4])})
        elif fpath.endswith(".rs"):
            stem = os.path.splitext(os.path.basename(fpath))[0]
            raw_cmd = f"cd {repo} && cargo test {symbol or stem} -- --nocapture"
            cmds.append({
                "kind": "rust_slice",
                "command": raw_cmd,
                "isolated_command": _wrap_with_feb_clean_run(repo, raw_cmd),
                "test_files": ", ".join(test_files[:4]),
            })
        elif fpath.endswith((".java", ".kt")):
            cls = os.path.splitext(os.path.basename(test_files[0] if test_files else fpath))[0]
            if has_gradle:
                cmd_str = f"cd {repo} && ./gradlew test --tests '*{cls}*'"
            elif has_pom:
                cmd_str = f"cd {repo} && mvn test -Dtest='*{cls}*'"
            else:
                cmd_str = f"cd {repo} && test -f {rel}"
            cmds.append({"kind": "java_slice", "command": cmd_str, "isolated_command": _wrap_with_feb_clean_run(repo, cmd_str), "test_files": ", ".join(test_files[:4])})
    return {"repro_slices": cmds}


def cmd_bisect_gen(
    repo: str,
    lang: str = "auto",
    test_cmd: str = "",
    good_rev: str = "HEAD~20",
    bad_rev: str = "HEAD",
) -> dict[str, Any]:
    """生成支持编译失败自动跳过 (exit 125) 的多语言 git bisect run 自动化脚本。"""
    chosen = lang
    if chosen == "auto":
        tech = detect_repo_languages(repo)
        langs = tech["languages"]
        chosen = langs[0] if langs else "generic"

    go_prefix = "GOWORK=off " if _needs_gowork_off(repo) else ""
    builders = {
        "go": (f"{go_prefix}go test -run ^$ ./...", f"{go_prefix}go test -count=1 ./..."),
        "ts": ("npm run -s typecheck || true", "npm test -- --run"),
        "js": ("node -c . || true", "node --test"),
        "python": ("python3 -m compileall -q .", "pytest -q"),
        "rust": ("cargo check --tests", "cargo test --quiet"),
        "java": ("mvn -q test-compile", "mvn -q test"),
        "generic": ("true", "false"),
    }
    build_step, default_test = builders.get(chosen, builders["generic"])
    actual_test = test_cmd.strip() or default_test

    script = (
        "#!/usr/bin/env bash\n"
        "# Generated by fireworks-bug-digger (fbd bisect-gen)\n"
        "set -u\n\n"
        f"# Step 1: Build guard (uncompilable historical commits exit 125 so bisect skips cleanly)\n"
        f"if ! ({build_step}) >/tmp/fbd-bisect-build.log 2>&1; then\n"
        "  echo '[fbd-bisect] build broken at this commit -> exit 125 (skip)'\n"
        "  exit 125\n"
        "fi\n\n"
        "# Step 2: Run minimal deterministic reproducer (0=good, non-zero=bad)\n"
        f"{actual_test}\n"
    )
    run_steps = [
        f"cat <<'EOF' > /tmp/fbd_bisect_check.sh && chmod +x /tmp/fbd_bisect_check.sh\n{script}EOF",
        f"cd {repo} && git bisect start {bad_rev} {good_rev}",
        "git bisect run /tmp/fbd_bisect_check.sh",
        "git bisect reset  # 完成定位后务必恢复 HEAD",
    ]
    return {
        "language": chosen,
        "good_rev": good_rev,
        "bad_rev": bad_rev,
        "script": script,
        "commands": run_steps,
    }


def cmd_learn(
    lesson_id: str,
    title: str,
    signatures: list[str],
    root_cause: str,
    fast_check: str,
    fix_pattern: str,
    learned_path: Path = DEFAULT_LEARNED_PATH,
) -> dict[str, Any]:
    """将新攻克的深层 bug 模式沉淀到自进化 Playbook。"""
    learned_path.parent.mkdir(parents=True, exist_ok=True)
    existing: list[dict[str, Any]] = []
    if learned_path.exists():
        try:
            existing = json.loads(learned_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = []
    entry = {
        "id": lesson_id,
        "title": title,
        "signatures": signatures,
        "root_cause": root_cause,
        "fast_check": fast_check,
        "fix_pattern": fix_pattern,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    existing = [e for e in existing if e.get("id") != lesson_id]
    existing.append(entry)
    learned_path.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"saved_to": str(learned_path), "total_learned": len(existing), "entry": entry}


def cmd_doctor(repo: str | None = None, learn_file: str | None = None) -> dict[str, Any]:
    """自检全工具链可用性、Playbook 规则库与当前仓库工作状态（只读零副作用）。"""
    tools = ("rg", "git", "go", "node", "npx", "python3", "pytest", "cargo", "java", "mvn", "kubectl", "psql")
    tool_status = {t: shutil.which(t) is not None for t in tools}

    builtin_cnt = 0
    if BUILTIN_PLAYBOOK_PATH.exists():
        try:
            builtin_cnt = len(json.loads(BUILTIN_PLAYBOOK_PATH.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass

    learned_path = Path(learn_file) if learn_file else DEFAULT_LEARNED_PATH
    learned_cnt = 0
    if learned_path.exists():
        try:
            learned_cnt = len(json.loads(learned_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass

    report: dict[str, Any] = {
        "version": VERSION,
        "skill_root": str(SKILL_ROOT),
        "tools_available": tool_status,
        "playbooks": {"builtin": builtin_cnt, "learned": learned_cnt, "learned_path": str(learned_path)},
        "trilogy_synergy": _discover_trilogy_skills(),
    }
    if repo and os.path.isdir(repo):
        report["repo_tech"] = detect_repo_languages(repo)
        report["needs_gowork_off"] = _needs_gowork_off(repo)
        rc, st, _ = _run_cmd(["git", "-C", repo, "status", "--short"], timeout=4)
        report["git_dirty_files"] = len([l for l in st.splitlines() if l.strip()]) if rc == 0 else None
    return report


def cmd_install(targets: list[str] | None = None, apply: bool = False, link_bin: bool = False) -> dict[str, Any]:
    """将 fireworks-bug-digger 一键纯净同步至多个 AI Coding Harness 技能目录。"""
    default_targets: list[str] = [str(Path.home() / ".agents" / "skills" / "fireworks-bug-digger")]
    for harness_dir in (Path.home() / ".claude", Path.home() / ".codex"):
        if harness_dir.exists():
            default_targets.append(str(harness_dir / "skills" / "fireworks-bug-digger"))
    cwd_agents = Path.cwd() / ".agents" / "skills"
    if cwd_agents.parent.exists():
        default_targets.append(str(cwd_agents / "fireworks-bug-digger"))
    dests = targets or default_targets
    src = SKILL_ROOT.resolve()
    actions: list[dict[str, str]] = []

    def _ignore(_dir: str, names: list[str]) -> list[str]:
        return [n for n in names if n in ("__pycache__", ".DS_Store", ".pytest_cache") or n.endswith(".pyc")]

    for dst_raw in dests:
        dst = Path(dst_raw).expanduser().resolve()
        if dst == src:
            actions.append({"target": str(dst), "status": "skipped_self"})
            continue
        if not apply:
            actions.append({"target": str(dst), "status": "would_sync"})
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst, ignore=_ignore)
        actions.append({"target": str(dst), "status": "synced"})

    bin_link_status = None
    if link_bin:
        local_bin = Path.home() / ".local" / "bin" / "fbd"
        src_bin = src / "bin" / "fbd"
        if not apply:
            bin_link_status = {"target": str(local_bin), "status": "would_symlink", "source": str(src_bin)}
        else:
            local_bin.parent.mkdir(parents=True, exist_ok=True)
            if local_bin.exists() or local_bin.is_symlink():
                local_bin.unlink()
            local_bin.symlink_to(src_bin)
            bin_link_status = {"target": str(local_bin), "status": "symlinked", "source": str(src_bin)}
    return {"source": str(src), "apply": apply, "results": actions, "bin_link": bin_link_status}


def _score_test_fixture(fpath: str, repo: str, scope_hints: list[str]) -> dict[str, Any] | None:
    """对单个测试/conftest文件做毫秒级轻量评估，识别可克隆复用的全真集成夹具。"""
    lines = _read_lines(fpath)[:240]
    if not lines:
        return None
    blob = "\n".join(lines)
    low = blob.lower()
    rel = os.path.relpath(fpath, repo) if fpath.startswith(repo) else fpath

    score = 0
    tags: list[str] = []
    signal_weights = (
        ("real_stack_or_e2e", ("realstack", "fullstack", "e2e", "end_to_end", "integration"), 12),
        ("real_db_pg", ("pg17", "psycopg", "sqlx", "testcontainers", "create_async_engine", "pgxpool", "database/sql"), 10),
        ("js_ts_e2e_harness", ("playwright", "supertest", "setupserver", "mockserviceworker", "test.describe", "vitest", "beforeall"), 10),
        ("provision_bootstrap", ("provision", "bootstrap", "applymigration", "conftest", "testmain", "springboottest"), 10),
        ("handler_wiring", ("newhandlerwith", "setupapp", "createapp", "newrouter", "fixtures"), 6),
    )
    for label, kws, w in signal_weights:
        if any(k in low for k in kws):
            score += w
            tags.append(label)

    # Allow generic 'postgres'/'migration' mention only when paired with real stack/wiring/provision signals
    if not tags and ("postgres" in low and ("provision" in low or "bootstrap" in low or "newhandlerwith" in low)):
        score += 10
        tags.append("real_db_pg")
    elif tags and "real_db_pg" not in tags and "postgres" in low and len(tags) >= 1:
        score += 4
        tags.append("real_db_pg")

    if not tags:
        return None

    # Scope affinity bonus (same dir or matching keywords/hints)
    matched_hints = [h for h in scope_hints if h and (h.lower() in rel.lower() or h.lower() in low)]
    score += len(matched_hints) * 8

    # Extract primary entry test symbols & required env switches
    entry_syms: list[str] = []
    for ln in lines:
        m = re.match(r"^\s*(?:func\s+(Test[A-Z]\w*)|(?:async\s+)?def\s+(test_\w+))\(", ln)
        if m:
            sym = m.group(1) or m.group(2)
            if sym == "TestMain":
                continue
            entry_syms.append(sym)
            if len(entry_syms) >= 4:
                break

    env_hints: list[str] = []
    for m in re.finditer(r'(?:Getenv|getenv|environ\.get|process\.env\.)\(?["\']?([A-Z][A-Z0-9_]{4,})["\']?', blob):
        ev = m.group(1)
        if ev not in env_hints and not SECRET_KEY_RE.search(ev):
            env_hints.append(ev)

    pkg_dir = os.path.dirname(rel) or "."
    go_prefix = "GOWORK=off " if _needs_gowork_off(repo) else ""
    run_cmd = ""
    requires_manual_symbol = False
    if rel.endswith(".go"):
        if entry_syms:
            run_cmd = f"cd {repo} && {go_prefix}go test -v ./{pkg_dir} -run '^{entry_syms[0]}$'".strip()
        else:
            requires_manual_symbol = True
    elif rel.endswith(".py"):
        run_cmd = f"cd {repo} && pytest -v {rel}" if shutil.which("pytest") else f"cd {repo} && python3 -m unittest {rel} -v"
    elif rel.endswith((".ts", ".tsx", ".js", ".mjs")):
        run_cmd = f"cd {repo} && node --test {rel}"
    elif rel.endswith(".rs"):
        run_cmd = f"cd {repo} && cargo test {entry_syms[0] if entry_syms else os.path.splitext(os.path.basename(rel))[0]}"

    return {
        "file": rel,
        "score": score,
        "tags": tags,
        "matched_hints": matched_hints,
        "entry_tests": entry_syms,
        "env_switches": env_hints[:6],
        "run_command": run_cmd,
        "isolated_command": _wrap_with_feb_clean_run(repo, run_cmd),
        "requires_manual_symbol": requires_manual_symbol,
    }


def probe_fixture_hunt(
    repo: str,
    scope_hints: list[str] | None = None,
    limit: int = 10,
    strict_hints: bool = False,
) -> dict[str, Any]:
    """发现仓库内可复用的全真 E2E/DB 测试夹具，避免 Agent 从零花费数十分钟手拼底座。"""
    hints = [h for h in (scope_hints or []) if h]
    repo_files = _list_repo_files(repo)
    test_files = [
        os.path.join(repo, rf)
        for rf in repo_files
        if not rf.startswith(("docs/", "docs-evidence/"))
        and "/docs/" not in rf
        and (_is_test_path(rf) or os.path.basename(rf) == "conftest.py")
    ]

    ranked: list[dict[str, Any]] = []
    ordered = sorted(
        test_files,
        key=lambda p: (-sum(1 for h in hints if h.lower() in p.lower()), p),
    )
    for tf in ordered:
        scored = _score_test_fixture(tf, repo, hints)
        if not scored:
            continue
        if hints and strict_hints and not scored["matched_hints"]:
            continue
        ranked.append(scored)

    ranked.sort(key=lambda x: (-x["score"], x["file"]))
    return {
        "test_files_scanned": len(ordered),
        "strict_hints": bool(hints and strict_hints),
        "hint_matched_count": sum(1 for r in ranked if r.get("matched_hints")),
        "reusable_fixtures_found": len(ranked),
        "fixtures": ranked[:limit],
    }


def _match_image_to_git(repo: str, image: str, env_list: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """从镜像 tag / env revision / @sha256 清单引用中提取 git commit 及与 HEAD 的偏移。"""
    # 1. Inspect explicit git/revision env vars inside container spec if present
    candidates: list[str] = []
    for e in (env_list or []):
        name = str(e.get("name") or "").upper()
        val = str(e.get("value") or "")
        if val and any(k in name for k in ("GIT_COMMIT", "COMMIT_SHA", "REVISION", "IMAGE_TAG")):
            candidates.extend(re.findall(r"\b([0-9a-f]{7,40})\b", val))

    # 2. Extract commit-like SHA from image tag portion (before @sha256:)
    tag_part = image.split("@sha256:", 1)[0]
    candidates.extend(re.findall(r"\b([0-9a-f]{7,40})\b", tag_part))

    for sha in candidates:
        rc, out, _ = _run_cmd(["git", "-C", repo, "log", "-n1", "--format=%h|%ci|%s", sha], timeout=4)
        if rc == 0 and out.strip():
            parts = out.strip().split("|", 2)
            _, dist_out, _ = _run_cmd(["git", "-C", repo, "rev-list", "--count", f"{parts[0]}..HEAD"], timeout=4)
            ahead = int(dist_out.strip()) if dist_out.strip().isdigit() else None
            return {
                "matched_sha": parts[0],
                "commit_date": parts[1] if len(parts) > 1 else "",
                "subject": parts[2][:100] if len(parts) > 2 else "",
                "head_commits_ahead": ahead,
            }

    # 3. For digest-pinned images (@sha256:...), search repo deploy/manifest files for digest prefix (skip docs/tests)
    dm = re.search(r"@sha256:([0-9a-f]{12,64})", image)
    if dm:
        prefix = dm.group(1)[:16]
        hits = _rg_search(
            prefix,
            repo,
            globs=["*.yaml", "*.yml", "*.json", "*.toml", "*.sh", "!docs/**", "!docs-evidence/**", "!tests/**", "!testdata/**", "!fixtures/**", "!*_test.*"],
            fixed=True,
            max_hits=5,
        )
        if hits:
            mfile = os.path.relpath(hits[0][0], repo) if hits[0][0].startswith(repo) else hits[0][0]
            rc, out, _ = _run_cmd(["git", "-C", repo, "log", "-n1", "--format=%h|%ci|%s", "--", mfile], timeout=4)
            parts = out.strip().split("|", 2) if (rc == 0 and out.strip()) else []
            return {
                "matched_digest_prefix": prefix,
                "referenced_in": f"{mfile}:{hits[0][1]}",
                "matched_sha": parts[0] if parts else "",
                "commit_date": parts[1] if len(parts) > 1 else "",
                "subject": parts[2][:100] if len(parts) > 2 else "",
            }
    return {}


def _k8s_meta_matches(meta: dict[str, Any], namespace: str | None, selector: str | None) -> bool:
    if namespace and meta.get("namespace") and meta.get("namespace") != namespace:
        return False
    if namespace and "namespace" not in meta:
        return False
    if selector:
        labels = meta.get("labels") or {}
        for pair in selector.split(","):
            pair = pair.strip()
            if not pair or "=" not in pair:
                continue
            sk, sv = pair.split("=", 1)
            if labels.get(sk.strip()) != sv.strip():
                return False
    return True


def probe_k8s_baseline(
    repo: str,
    namespace: str | None = None,
    selector: str | None = None,
    kubeconfig: str | None = None,
    pod_json_file: str | None = None,
    job_json_file: str | None = None,
) -> dict[str, Any]:
    """只读采集运行态 Pod 镜像版本/状态/脱敏 Env 与迁移 Job 记录，秒级对齐真实部署基线。"""
    pods_raw: dict[str, Any] = {}
    jobs_raw: dict[str, Any] = {}
    source_mode = "offline"

    if pod_json_file or job_json_file:
        if pod_json_file:
            if not os.path.exists(pod_json_file):
                return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "error": f"pod json file not found: {pod_json_file}"}
            try:
                pods_raw = json.loads(Path(pod_json_file).read_text(encoding="utf-8", errors="ignore"))
            except json.JSONDecodeError as exc:
                return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "error": f"invalid pod json: {exc}"}
        if job_json_file:
            if not os.path.exists(job_json_file):
                return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "error": f"job json file not found: {job_json_file}"}
            try:
                jobs_raw = json.loads(Path(job_json_file).read_text(encoding="utf-8", errors="ignore"))
            except json.JSONDecodeError as exc:
                return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "error": f"invalid job json: {exc}"}
        source_mode = "offline_json" if (pod_json_file and job_json_file) else ("pod_json_file" if pod_json_file else "job_json_file")
    elif shutil.which("kubectl"):
        base_cmd = ["kubectl"]
        if kubeconfig:
            base_cmd.extend(["--kubeconfig", kubeconfig])
        if namespace:
            base_cmd.extend(["-n", namespace])
        pod_cmd = base_cmd + ["get", "pods", "-o", "json"]
        if selector:
            pod_cmd.extend(["-l", selector])
        rc, out, err = _run_cmd(pod_cmd, timeout=8)
        if rc != 0:
            return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "source": "kubectl", "error": (err or out).strip()[:240]}
        try:
            pods_raw = json.loads(out)
            source_mode = "kubectl"
        except json.JSONDecodeError as exc:
            return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "source": "kubectl", "error": f"bad kubectl json: {exc}"}
        # Best-effort fetch recent jobs (migration / deploy baseline)
        job_cmd = base_cmd + ["get", "jobs", "-o", "json"]
        if selector:
            job_cmd.extend(["-l", selector])
        jrc, jout, _ = _run_cmd(job_cmd, timeout=6)
        if jrc == 0:
            try:
                jobs_raw = json.loads(jout)
            except json.JSONDecodeError:
                pass
    else:
        return {"input_loaded": False, "cluster_reachable": False, "reachable": False, "error": "kubectl not installed and --pod-json-file/--job-json-file not provided"}

    raw_items = pods_raw.get("items") if isinstance(pods_raw.get("items"), list) else ([pods_raw] if pods_raw.get("kind") == "Pod" else [])
    items = [p for p in raw_items if _k8s_meta_matches(p.get("metadata") or {}, namespace, selector)]
    pod_summaries: list[dict[str, Any]] = []
    seen_env: dict[str, str] = {}

    for pod in items[:12]:
        meta = pod.get("metadata") or {}
        spec = pod.get("spec") or {}
        status = pod.get("status") or {}
        c_statuses = {cs.get("name"): cs for cs in (status.get("containerStatuses") or []) if isinstance(cs, dict)}
        containers_out = []
        for c in (spec.get("containers") or []):
            cname = c.get("name", "")
            img = c.get("image", "")
            cs = c_statuses.get(cname) or {}
            last_st = (cs.get("lastState") or {}).get("terminated") or {}
            containers_out.append({
                "name": cname,
                "image": img,
                "image_id": cs.get("imageID") or "",
                "ready": cs.get("ready"),
                "restarts": cs.get("restartCount", 0),
                "last_terminated_reason": last_st.get("reason"),
                "last_exit_code": last_st.get("exitCode"),
                "git_match": _match_image_to_git(repo, img, c.get("env")),
            })
            for e in (c.get("env") or []):
                ek = str(e.get("name") or "").strip()
                if not ek:
                    continue
                if "valueFrom" in e:
                    sref = (e["valueFrom"] or {}).get("secretKeyRef") or {}
                    cref = (e["valueFrom"] or {}).get("configMapKeyRef") or {}
                    val = f"<secretKeyRef:{sref.get('name', '?')}>" if sref else f"<configMap:{cref.get('name', '?')}>"
                else:
                    val = _redact_env_value(ek, str(e.get("value", "")))
                seen_env[ek] = val

        pod_summaries.append({
            "pod": meta.get("name"),
            "namespace": meta.get("namespace"),
            "phase": status.get("phase"),
            "start_time": status.get("startTime"),
            "containers": containers_out,
        })

    recent_jobs: list[dict[str, Any]] = []
    raw_jobs = jobs_raw.get("items") if isinstance(jobs_raw.get("items"), list) else ([jobs_raw] if jobs_raw.get("kind") == "Job" else [])
    for jb in raw_jobs:
        jmeta = jb.get("metadata") or {}
        if not _k8s_meta_matches(jmeta, namespace, selector):
            continue
        jstat = jb.get("status") or {}
        recent_jobs.append({
            "job": jmeta.get("name"),
            "namespace": jmeta.get("namespace"),
            "created_at": jmeta.get("creationTimestamp", ""),
            "succeeded": jstat.get("succeeded", 0),
            "failed": jstat.get("failed", 0),
            "completion_time": jstat.get("completionTime", ""),
        })
    recent_jobs.sort(key=lambda x: x["created_at"], reverse=True)

    is_online = source_mode == "kubectl"
    # Emit copy-pasteable `feb ledger record` handoff command when namespace or commit/digest is discovered
    suggested_ns = namespace or (pod_summaries[0].get("namespace") if pod_summaries else None) or "app-dev"
    first_c = (pod_summaries[0].get("containers") or [{}])[0] if pod_summaries else {}
    matched_sha = (first_c.get("git_match") or {}).get("matched_sha") or ""
    img_ref = first_c.get("image_id") or first_c.get("image") or ""
    feb_cmd = _discover_trilogy_skills()["feb"]["cmd"]
    ledger_cmd_head = shlex.split(feb_cmd) if " " in feb_cmd else [feb_cmd]
    ledger_parts = ledger_cmd_head + ["ledger", "record", "--env", "dev", "--namespace", suggested_ns]
    if matched_sha:
        ledger_parts.extend(["--git-commit", matched_sha])
    if img_ref:
        ledger_parts.extend(["--image-digest", img_ref])
    suggested_cmd = " ".join(shlex.quote(p) for p in ledger_parts)

    return {
        "input_loaded": True,
        "cluster_reachable": is_online,
        "reachable": is_online,
        "source": source_mode,
        "pods_count": len(pod_summaries),
        "pods": pod_summaries,
        "redacted_env": dict(sorted(seen_env.items())),
        "recent_jobs": recent_jobs[:15],
        "suggested_feb_ledger_cmd": suggested_cmd,
    }


def run_triage(args: argparse.Namespace) -> dict[str, Any]:
    """并发运行全维度只读探针 + 可复用夹具搜索，生成 60 秒定位决策简报。"""
    t0 = time.monotonic()
    hints = [h.strip() for h in re.split(r"[,;\s]+", getattr(args, "hint", None) or "") if h.strip()]
    repo = os.path.abspath(args.repo)

    # D1 runs first (<1-2s) to pinpoint suspect dirs/files for scoped D2, D3, D6 & repro
    d1 = probe_fault_tree(repo, route=args.route, error_text=args.error, status=args.status, hints=hints, max_hops=args.hops)
    suspect_files = list(dict.fromkeys(s["file"] for s in d1["scopes"]))
    suspect_dirs = list(dict.fromkeys(os.path.dirname(f) for f in suspect_files))
    cp_dir = os.path.join(repo, "internal", "controlplane")
    if os.path.isdir(cp_dir) and cp_dir not in suspect_dirs:
        suspect_dirs.append(cp_dir)

    trace_file = getattr(args, "trace_file", None)
    trace_text = getattr(args, "trace_text", None)
    if not trace_file and not trace_text and args.error and (":" in args.error or "\n" in args.error):
        trace_text = args.error

    # Only treat hint as a test-runner symbol if it actually looks like TestXxx or test_xxx
    repro_symbol = hints[0] if (hints and re.match(r"^(?:Test[A-Z]\w*|test_\w+)$", hints[0])) else None

    fix_hints = list(dict.fromkeys(hints + [os.path.basename(d) for d in suspect_dirs if d]))
    with ThreadPoolExecutor(max_workers=7) as pool:
        f_d2 = pool.submit(probe_diff_radar, repo, suspect_files)
        f_d3 = pool.submit(probe_env_parity, repo, suspect_dirs or [repo], args.env_file)
        f_d4 = pool.submit(probe_log_sieve, args.log_file, args.route or args.status, args.window_sec) if args.log_file else None
        f_d6 = pool.submit(probe_lang_radar, repo, suspect_files or None)
        f_d7 = pool.submit(probe_stack_diff, repo, trace_text, trace_file) if (trace_file or trace_text) else None
        f_fix = pool.submit(probe_fixture_hunt, repo, fix_hints, 5)
        f_repro = pool.submit(cmd_locate_repro, repo, suspect_files, repro_symbol)

        d2 = f_d2.result()
        d3 = f_d3.result()
        d4 = f_d4.result() if f_d4 else None
        d6 = f_d6.result()
        d7 = f_d7.result() if f_d7 else None
        fixtures = f_fix.result()
        repro = f_repro.result()

    if not repro["repro_slices"] and d7 and d7.get("causal_suspects"):
        sfiles = [c["repo_file"] for c in d7["causal_suspects"][:3] if c.get("repo_file")]
        if sfiles:
            repro = cmd_locate_repro(repo, sfiles, repro_symbol)

    d5 = probe_playbook_match(args.status, args.route, args.error, hints, d4, d1, d6)
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    # Trilogy synergy: link fbd triage findings directly to executable feb/fbk commands
    trilogy = _discover_trilogy_skills()
    feb_cmd = trilogy["feb"]["cmd"]
    fbd_cmd = trilogy["fbd"]["cmd"]
    fbk_cmd = trilogy["fbk"]["cmd"]
    feb_state_base = Path(os.environ.get("FEB_STATE_DIR", str(Path.home() / ".cache" / "fireworks-env-bridge")))
    has_feb_contract = os.path.isfile(os.path.join(repo, "env.contract.json"))
    has_feb_ledger = (feb_state_base / "ledger.json").is_file()
    is_linked_wt = os.path.isfile(os.path.join(repo, ".git"))
    trilogy_steps: list[str] = [
        f"{feb_cmd} preflight --repo {shlex.quote(repo)} --env dev",
    ]
    if d3.get("missing_in_runtime_env") or has_feb_contract:
        trilogy_steps.append(f"{feb_cmd} parity --repo {shlex.quote(repo)} --env dev [--from-k8s-pod /tmp/pods.json]")
    if repro["repro_slices"]:
        iso = repro["repro_slices"][0].get("isolated_command")
        if iso:
            trilogy_steps.append(iso)
    elif fixtures.get("fixtures") and fixtures["fixtures"][0].get("isolated_command"):
        trilogy_steps.append(fixtures["fixtures"][0]["isolated_command"])
    trilogy_steps.append(f"{fbd_cmd} k8s-baseline --repo {shlex.quote(repo)} | {feb_cmd} ledger record --env dev --from-k8s-baseline -")
    if is_linked_wt:
        trilogy_steps.append(f"{fbk_cmd} close --worktree {shlex.quote(repo)} --apply  # after PR merge")
    else:
        trilogy_steps.append(f"{fbk_cmd} slim --root {shlex.quote(repo)} --apply  # reclaim idle caches safely")

    return {
        "version": VERSION,
        "triage_elapsed_ms": elapsed_ms,
        "within_15s_target": elapsed_ms < 15000,
        "target": {"repo": repo, "route": args.route, "status": args.status, "error": args.error, "hints": hints},
        "D1_fault_tree": d1,
        "D2_diff_radar": d2,
        "D3_env_parity": d3,
        "D4_log_sieve": d4,
        "D5_playbook_matches": d5,
        "D6_lang_radar": d6,
        "D7_stack_diff": d7,
        "reusable_fixtures": fixtures.get("fixtures", [])[:5],
        "repro_slices": repro["repro_slices"],
        "trilogy_handoff": {
            "skills": {k: v["installed"] for k, v in trilogy.items()},
            "feb_contract_present": has_feb_contract,
            "feb_ledger_present": has_feb_ledger,
            "next_actions": trilogy_steps,
        },
    }


def _print_triage_human(rep: dict[str, Any]) -> None:
    print(f"=== FBD v{rep.get('version', VERSION)} TRIAGE COMPLETE ({rep['triage_elapsed_ms']} ms) ===")
    d6 = rep.get("D6_lang_radar") or {}
    tech = d6.get("detected_tech_stack") or {}
    if tech.get("languages"):
        print(f"[技术栈] {', '.join(tech['languages'])} | 文件分布={tech.get('file_counts')}")

    d1 = rep["D1_fault_tree"]
    print(f"\n[D1 故障树] 扫描作用域={d1['entry_files_scanned']} | 错误返回点={d1['total_error_exits']} | 静默吞错点={d1['silent_collapse_exits']}")
    for s in d1["top_suspects"][:8]:
        tag = "[SILENT]" if s["silent_error_collapse"] else "[LOGGED]"
        htag = f" hints={s['matched_hints']}" if s["matched_hints"] else ""
        print(f"  - score={s['score']} {tag}{htag} {s['file']}:{s['line']}")
        if s["guard"]:
            print(f"      guard: {s['guard']}")
        print(f"      exit : {s['code']}")

    d7 = rep.get("D7_stack_diff")
    if d7 and d7.get("causal_suspects"):
        print(f"\n[D7 堆栈×Diff交集] 帧数={d7['repo_frames']}/{d7['frames_parsed']}")
        for c in d7["causal_suspects"][:5]:
            cm = c.get("last_line_commit") or {}
            cm_str = f" | commit {cm.get('sha')} ({cm.get('when')}): {cm.get('subject')}" if cm else ""
            print(f"  - score={c['score']} [{c['intersection']}] {c['repo_file']}:{c['line']}{cm_str}")

    if d6.get("findings"):
        print(f"\n[D6 语言陷阱] 命中={d6['findings_count']}")
        for fd in d6["findings"][:6]:
            print(f"  - [{fd['rule_id']}|{fd['severity']}] {fd['file']}:{fd['line']} -> {fd['title']}")

    d3 = rep["D3_env_parity"]
    if d3.get("env_file_provided"):
        print(f"\n[D3 Env 对账] 运行变量={d3['runtime_env_count']} | 代码读取={d3['code_vars_found']} | 缺失={len(d3['missing_in_runtime_env'])}")
        for m in d3["missing_in_runtime_env"][:12]:
            print(f"  - MISSING: {m['var']} (read at {', '.join(m['locations'])})")

    d4 = rep["D4_log_sieve"]
    if d4:
        print(f"\n[D4 日志降噪] 总行数={d4.get('total_lines')} | 滤除噪音={d4.get('noise_dropped')} | 非2xx汇总={len(d4.get('non_2xx_summary', []))}")
        for b in d4.get("non_2xx_summary", [])[:6]:
            print(f"  - {b['endpoint']} count={b['count']} avg_ms={b['avg_duration_ms']} fast_fail={b['fast_fail']}")

    if rep["D5_playbook_matches"]:
        print("\n[D5 病灶命中]")
        for m in rep["D5_playbook_matches"]:
            print(f"  - [{m['id']}] {m['title']} -> {m['likely_root_cause']}")

    if rep["repro_slices"]:
        print("\n[最小复现切片]")
        for r in rep["repro_slices"][:5]:
            print(f"  - {r['command']}")

    if rep.get("reusable_fixtures"):
        print("\n[现成全真 E2E 夹具（禁止从零手拼 DB 底座，直接克隆复用）]")
        for fx in rep["reusable_fixtures"][:4]:
            print(f"  - score={fx['score']} {fx['file']} ({', '.join(fx['tags'])})")
            if fx.get("isolated_command"):
                print(f"      iso: {fx['isolated_command']}")
            elif fx["run_command"]:
                print(f"      run: {fx['run_command']}")

    th = rep.get("trilogy_handoff") or {}
    if th.get("next_actions"):
        print("\n[Trilogy 协同建议 (fbk · feb · fbd)]")
        for step in th["next_actions"][:5]:
            print(f"  -> {step}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fbd", description=f"Fireworks Bug Digger v{VERSION} — 60s 多语言因果根因定位引擎")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_tr = sub.add_parser("triage", help="一键 7 维并发诊断（通常 0.5-5 秒输出完整证据包）")
    p_tr.add_argument("--repo", required=True, help="目标代码库路径")
    p_tr.add_argument("--route", help="接口路由或关键字（如 /api/v1/workspaces/tokens）")
    p_tr.add_argument("--status", help="HTTP 状态码（如 503, 500, 403）")
    p_tr.add_argument("--error", help="错误文案、错误码或函数名")
    p_tr.add_argument("--hint", help="请求上下文特征词（逗号分隔）")
    p_tr.add_argument("--log-file", help="可选：抓取到的日志文件路径")
    p_tr.add_argument("--env-file", help="可选：脱敏或真实 env 清单文件")
    p_tr.add_argument("--trace-file", help="可选：包含 Traceback/Panic 堆栈的文本文件")
    p_tr.add_argument("--trace-text", help="可选：直接传入 Traceback/Panic 字符串")
    p_tr.add_argument("--hops", type=int, default=2, help="故障树展开深度（1 或 2）")
    p_tr.add_argument("--window-sec", type=float, default=5.0, help="日志关联时间窗")
    p_tr.add_argument("--json", action="store_true", help="以 JSON 格式输出完整报告")

    p_sd = sub.add_parser("stack-diff", help="解析多语言 Traceback 帧并与最近 Git Diff 行区间做因果交集")
    p_sd.add_argument("--repo", required=True)
    p_sd.add_argument("--trace-file", help="堆栈文本文件")
    p_sd.add_argument("--trace-text", help="直接传入堆栈内容")
    p_sd.add_argument("--commits", type=int, default=8, help="对比最近 N 个提交的 diff")

    p_lp = sub.add_parser("lang-probe", help="自动识别技术栈并扫描 Go/TS/Python/Rust/Java/Shell 高频陷阱")
    p_lp.add_argument("--repo", required=True)
    p_lp.add_argument("--file", action="append", default=[], help="可选：限定疑似文件路径")
    p_lp.add_argument("--lang", action="append", default=[], help="可选：指定语言 (go/ts/python/rust/java/k8s)")

    p_bg = sub.add_parser("bisect-gen", help="生成含 exit 125 编译跳过的多语言 git bisect run 脚本")
    p_bg.add_argument("--repo", required=True)
    p_bg.add_argument("--lang", default="auto", choices=["auto", "go", "ts", "js", "python", "rust", "java", "generic"])
    p_bg.add_argument("--test-cmd", default="", help="最小复现命令")
    p_bg.add_argument("--good", default="HEAD~20")
    p_bg.add_argument("--bad", default="HEAD")

    p_th = sub.add_parser("trace-handler", help="单独抽取指定路由/函数的全部错误返回故障树")
    p_th.add_argument("--repo", required=True)
    p_th.add_argument("--query", required=True)
    p_th.add_argument("--status")
    p_th.add_argument("--hint", default="")
    p_th.add_argument("--hops", type=int, default=2)

    p_ep = sub.add_parser("env-parity", help="对比源码 Env 开关与运行清单（严格脱敏）")
    p_ep.add_argument("--repo", required=True)
    p_ep.add_argument("--scope-dir", action="append", default=[])
    p_ep.add_argument("--env-file", required=True)

    p_ls = sub.add_parser("log-sieve", help="日志降噪、快速失败归类与伴随异常关联")
    p_ls.add_argument("--log-file", required=True)
    p_ls.add_argument("--focus")
    p_ls.add_argument("--window-sec", type=float, default=5.0)

    p_lr = sub.add_parser("locate-repro", help="生成多语言最小复现单测切片命令")
    p_lr.add_argument("--repo", required=True)
    p_lr.add_argument("--file", action="append", required=True)
    p_lr.add_argument("--symbol")

    p_fh = sub.add_parser("fixture-hunt", help="搜索仓库内已有全真 E2E/DB 集成测试夹具，避免从零手拼环境耗时")
    p_fh.add_argument("--repo", required=True)
    p_fh.add_argument("--hint", default="", help="可选：关键词或模块名过滤（逗号分隔）")
    p_fh.add_argument("--limit", type=int, default=10)

    p_kb = sub.add_parser("k8s-baseline", help="只读对齐运行态 Pod 镜像 commit/退出码/脱敏 Env 与最近迁移 Job")
    p_kb.add_argument("--repo", required=True)
    p_kb.add_argument("--namespace", "-n", help="K8s namespace")
    p_kb.add_argument("--selector", "-l", help="K8s label selector（如 app=api-server）")
    p_kb.add_argument("--kubeconfig", help="kubeconfig 路径")
    p_kb.add_argument("--pod-json-file", help="可选：离线 kubectl get pods -o json 文件")
    p_kb.add_argument("--job-json-file", help="可选：离线 kubectl get jobs -o json 文件")

    p_ln = sub.add_parser("learn", help="沉淀新攻克的深层 Bug 模式到自进化手册")
    p_ln.add_argument("--id", required=True)
    p_ln.add_argument("--title", required=True)
    p_ln.add_argument("--signatures", required=True, help="逗号分隔触发指纹")
    p_ln.add_argument("--root-cause", required=True)
    p_ln.add_argument("--fast-check", required=True)
    p_ln.add_argument("--fix-pattern", required=True)

    p_doc = sub.add_parser("doctor", help="工具链可用性体检与仓库状态只读诊断")
    p_doc.add_argument("--repo", help="可选：检查目标仓库技术栈与工作区状态")
    p_doc.add_argument("--learn", action="store_true", help="查看当前已学习的全部自进化 Playbook 规则")

    p_ins = sub.add_parser("install", help="跨 Harness / 工作区纯净同步部署本 Skill（默认预览）")
    p_ins.add_argument("--target", action="append", default=[], help="自定义目标路径（可多次指定）")
    p_ins.add_argument("--apply", action="store_true", help="实际执行同步覆盖（未传则为 dry-run）")
    p_ins.add_argument("--link-bin", action="store_true", help="将 bin/fbd 软链到 ~/.local/bin/fbd")

    sub.add_parser("show-playbook", help="查看所有内置与已学习病灶规则")
    sub.add_parser("version", help="打印 fbd 版本号与能力清单")

    args = ap.parse_args(argv)
    if args.cmd == "triage":
        rep = run_triage(args)
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            _print_triage_human(rep)
    elif args.cmd == "stack-diff":
        print(json.dumps(probe_stack_diff(args.repo, args.trace_text, args.trace_file, args.commits), ensure_ascii=False, indent=2))
    elif args.cmd == "lang-probe":
        print(json.dumps(probe_lang_radar(args.repo, args.file or None, args.lang or None), ensure_ascii=False, indent=2))
    elif args.cmd == "bisect-gen":
        print(json.dumps(cmd_bisect_gen(args.repo, args.lang, args.test_cmd, args.good, args.bad), ensure_ascii=False, indent=2))
    elif args.cmd == "trace-handler":
        hints = [h.strip() for h in re.split(r"[,;\s]+", args.hint) if h.strip()]
        print(json.dumps(probe_fault_tree(args.repo, route=args.query, status=args.status, hints=hints, max_hops=args.hops), ensure_ascii=False, indent=2))
    elif args.cmd == "env-parity":
        print(json.dumps(probe_env_parity(args.repo, args.scope_dir or None, args.env_file), ensure_ascii=False, indent=2))
    elif args.cmd == "log-sieve":
        print(json.dumps(probe_log_sieve(args.log_file, args.focus, args.window_sec), ensure_ascii=False, indent=2))
    elif args.cmd == "locate-repro":
        print(json.dumps(cmd_locate_repro(args.repo, args.file, args.symbol), ensure_ascii=False, indent=2))
    elif args.cmd == "fixture-hunt":
        hints = [h.strip() for h in re.split(r"[,;\s]+", args.hint) if h.strip()]
        print(json.dumps(probe_fixture_hunt(args.repo, hints, args.limit, strict_hints=bool(hints)), ensure_ascii=False, indent=2))
    elif args.cmd == "k8s-baseline":
        print(json.dumps(probe_k8s_baseline(args.repo, args.namespace, args.selector, args.kubeconfig, args.pod_json_file, args.job_json_file), ensure_ascii=False, indent=2))
    elif args.cmd == "learn":
        sigs = [s.strip() for s in args.signatures.split(",") if s.strip()]
        print(json.dumps(cmd_learn(args.id, args.title, sigs, args.root_cause, args.fast_check, args.fix_pattern), ensure_ascii=False, indent=2))
    elif args.cmd == "doctor":
        rep = cmd_doctor(args.repo)
        if args.learn:
            rep["all_playbooks"] = _load_playbooks()
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    elif args.cmd == "install":
        print(json.dumps(cmd_install(args.target or None, apply=args.apply, link_bin=args.link_bin), ensure_ascii=False, indent=2))
    elif args.cmd == "show-playbook":
        print(json.dumps(_load_playbooks(), ensure_ascii=False, indent=2))
    elif args.cmd == "version":
        print(json.dumps({"name": "fireworks-bug-digger", "cli": "fbd", "version": VERSION}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
