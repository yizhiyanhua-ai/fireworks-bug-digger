import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SKILL_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL_ROOT / "scripts"))
import fbd  # noqa: E402


class FireworksBugDiggerTests(unittest.TestCase):
    def test_triage_builds_two_hop_fault_tree_flags_silent_503_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            pkg = repo / "internal" / "tokenapi"
            cp = repo / "internal" / "controlplane"
            pkg.mkdir(parents=True)
            cp.mkdir(parents=True)

            # Init git repo so diff-radar runs cleanly
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)

            (pkg / "keys.go").write_text(
                '''package tokenapi
import "net/http"

func serveKeys(w http.ResponseWriter, r *http.Request) {
\tswitch kind {
\tcase "workspace-tokens":
\t\tif body.TargetMemberID != "" {
\t\t\tst, _ := handler.ensureMemberReadyForKeyBinding(ctx, body.TargetMemberID)
\t\t\tif st != 0 {
\t\t\t\twriteError(w, meta, st)
\t\t\t\treturn
\t\t\t}
\t\t}
\t\tif err != nil {
\t\t\tlog.Printf("create failed: %v", err)
\t\t\twriteError(w, meta, http.StatusServiceUnavailable)
\t\t\treturn
\t\t}
\t}
}
''',
                encoding="utf-8",
            )
            (pkg / "binding.go").write_text(
                '''package tokenapi
import "net/http"

func (h *Handler) ensureMemberReadyForKeyBinding(ctx context.Context, memberID string) (int, error) {
\tif h.orgReader != nil {
\t\tif err := h.ensureDefaultDepartment(ctx, memberID); err != nil {
\t\t\treturn http.StatusServiceUnavailable, err
\t\t}
\t}
\treturn 0, nil
}
''',
                encoding="utf-8",
            )
            (pkg / "keys_test.go").write_text("package tokenapi\nimport \"testing\"\nfunc TestWorkspaceTokens(t *testing.T) {}\n", encoding="utf-8")
            (cp / "wiring.go").write_text(
                '''package controlplane
import "os"
func boot() {
\t_ = os.Getenv("ACME_CP_MEMBER_WRITE_DSN")
\t_ = os.Getenv("ACME_CP_MISSING_FEATURE_DSN")
}
''',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)

            env_file = Path(tmp) / "prod_env.txt"
            env_file.write_text(
                "ACME_CP_MEMBER_WRITE_DSN=postgres://user:supersecret@db:5432/prod\n"
                "ACME_CP_API_KEY=sk-live-verysecret-123456\n",
                encoding="utf-8",
            )

            log_file = Path(tmp) / "pod.log"
            log_file.write_text(
                "2026/12/03 01:51:20 httpx: request method=GET path=/auth/status status=401 duration_ms=0\n"
                "2026/12/03 01:51:26 financial snapshot refresh failed stage=qualification-policies sqlstate=42501\n"
                "2026/12/03 01:51:28 httpx: request method=POST path=/api/v1/workspaces/tokens status=503 duration_ms=49\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SKILL_ROOT / "scripts" / "fbd.py"),
                    "triage",
                    "--repo", str(repo),
                    "--route", "workspace-tokens",
                    "--status", "503",
                    "--hint", "TargetMemberID,DefaultDepartment",
                    "--env-file", str(env_file),
                    "--log-file", str(log_file),
                    "--json",
                ],
                capture_output=True, text=True, check=True,
            )
            rep = json.loads(proc.stdout)

            # Verify speed & zero secret leak
            self.assertLess(rep["triage_elapsed_ms"], 10000)
            self.assertNotIn("supersecret", proc.stdout)
            self.assertNotIn("sk-live-verysecret", proc.stdout)

            # Verify D1 found 2nd-hop silent 503 inside ensureMemberReadyForKeyBinding
            d1 = rep["D1_fault_tree"]
            self.assertGreaterEqual(d1["total_error_exits"], 2)
            self.assertGreaterEqual(d1["silent_collapse_exits"], 1)
            files_hit = [s["file"] for s in d1["top_suspects"]]
            self.assertTrue(any("binding.go" in f for f in files_hit), files_hit)

            # Verify D3 caught missing env var
            missing_vars = [m["var"] for m in rep["D3_env_parity"]["missing_in_runtime_env"]]
            self.assertIn("ACME_CP_MISSING_FEATURE_DSN", missing_vars)
            self.assertNotIn("ACME_CP_MEMBER_WRITE_DSN", missing_vars)

            # Verify D4 stripped /auth/status 401 noise and surfaced SQLSTATE correlation
            d4 = rep["D4_log_sieve"]
            self.assertEqual(d4["noise_dropped"], 1)
            self.assertTrue(any("sqlstate=42501" in c["text"] for c in d4["correlated_anomalies"]))

            # Verify D5 matched silent 503 playbook & repro slice returned Go test
            pb_ids = [m["id"] for m in rep["D5_playbook_matches"]]
            self.assertIn("PB-01-SILENT-503", pb_ids)
            self.assertTrue(any("go test -v ./internal/tokenapi" in r["command"] for r in rep["repro_slices"]))
            self.assertTrue(any("clean-run --cwd" in r["isolated_command"] and "feb" in r["isolated_command"] for r in rep["repro_slices"]))
            self.assertFalse(any("-run 'TargetMemberID'" in r["command"] for r in rep["repro_slices"]))
            self.assertTrue(rep["trilogy_handoff"]["next_actions"])
            self.assertIn("feb", fbd.cmd_doctor(str(repo))["trilogy_synergy"])

    def test_learn_persists_and_matches_custom_lesson(self):
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "learned.json"
            res = fbd.cmd_learn(
                lesson_id="PB-TEST-O2",
                title="循环拼接 O(N^2) 字符串卡顿",
                signatures=["scan-public-bundle", "slice", "208s"],
                root_cause="Loop slice concatenation copies GBs of strings",
                fast_check="Search .slice(0, start) inside while/for loop",
                fix_pattern="Use parts.push() + join()",
                learned_path=lp,
            )
            self.assertEqual(res["total_learned"], 1)
            hits = fbd.probe_playbook_match(
                status=None,
                route="scan-public-bundle.mjs",
                error_text="208s slice",
                hints=[],
                log_report=None,
                fault_report=None,
                learned_path=lp,
            )
            self.assertEqual(hits[0]["id"], "PB-TEST-O2")

    def test_locate_repro_detects_parent_go_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "go.work").write_text("go 1.24\n", encoding="utf-8")
            repo = root / "backend"
            pkg = repo / "internal" / "demo"
            pkg.mkdir(parents=True)
            handler = pkg / "handler.go"
            handler.write_text("package demo\n", encoding="utf-8")
            res = fbd.cmd_locate_repro(str(repo), [str(handler)], "TestDemo")
            self.assertIn("GOWORK=off go test -v ./internal/demo -run 'TestDemo'", res["repro_slices"][0]["command"])
            self.assertIn("go test -race -v", res["repro_slices"][0]["race_command"])

    def test_stack_diff_intersects_python_ts_and_rust_frames_with_git_hunk(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "poly"
            (repo / "api").mkdir(parents=True)
            (repo / "web").mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)

            py_file = repo / "api" / "worker.py"
            ts_file = repo / "web" / "client.ts"
            py_file.write_text("def handle():\n    x = 1\n    return x\n", encoding="utf-8")
            ts_file.write_text("export function run() {\n  return 1;\n}\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            # Second commit introduces bug at line 3 in worker.py and line 2 in client.ts
            py_file.write_text("def handle():\n    x = None\n    return x.strip()\n", encoding="utf-8")
            ts_file.write_text("export function run(v: any) {\n  return v.foo.bar;\n}\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "break handle and run"], cwd=repo, check=True)

            trace = (
                'Traceback (most recent call last):\n'
                '  File "/app/srv/api/worker.py", line 3, in handle\n'
                'TypeError: Cannot read properties of undefined\n'
                '    at run (/workspace/web/client.ts:2:12)\n'
            )
            sd = fbd.probe_stack_diff(str(repo), trace_text=trace, commits=3)
            self.assertEqual(sd["repo_frames"], 2)
            hits = {c["repo_file"]: c for c in sd["causal_suspects"]}
            self.assertEqual(hits["api/worker.py"]["intersection"], "EXACT_DIFF_HUNK_HIT")
            self.assertEqual(hits["web/client.ts"]["intersection"], "EXACT_DIFF_HUNK_HIT")
            self.assertEqual(hits["api/worker.py"]["last_line_commit"]["subject"], "break handle and run")

    def test_lang_probe_detects_multilang_traps_without_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "multilang"
            repo.mkdir(parents=True)
            (repo / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (repo / "tsconfig.json").write_text("{}\n", encoding="utf-8")
            (repo / "Cargo.toml").write_text("[package]\nname='demo'\n", encoding="utf-8")

            # Python: blocking call inside async def SHOULD trigger; blocking call in sync def should NOT trigger
            # Also: handled/noqa except must NOT trigger PY-BARE-EXCEPT; true silent `except:\n pass` MUST trigger
            (repo / "svc.py").write_text(
                "import time\n"
                "def ok_sync():\n"
                "    time.sleep(0.1)\n\n"
                "async def bad_async():\n"
                "    time.sleep(1.0)\n\n"
                "def ok_except_handled():\n"
                "    try:\n        return 1\n"
                "    except Exception as exc:  # noqa: BLE001 — logged upstream\n"
                "        return str(exc)\n\n"
                "def bad_silent_except():\n"
                "    try:\n        return 2\n"
                "    except Exception:\n"
                "        pass\n",
                encoding="utf-8",
            )
            # TS: empty catch + as any
            (repo / "ui.ts").write_text(
                "export function f(x: unknown) {\n"
                "  try { return (x as any).id; } catch (e) {}\n"
                "}\n",
                encoding="utf-8",
            )
            # Rust: prod unwrap SHOULD trigger; cfg(test) unwrap should NOT trigger
            (repo / "lib.rs").write_text(
                "pub fn crash() -> usize { Some(1).unwrap() }\n"
                + "\n" * 50
                + "#[cfg(test)]\nmod tests {\n  fn t() { Some(1).unwrap(); }\n}\n",
                encoding="utf-8",
            )

            res = fbd.probe_lang_radar(str(repo))
            rule_ids = [f["rule_id"] for f in res["findings"]]
            self.assertIn("PY-ASYNC-BLOCKING", rule_ids)
            self.assertIn("TS-EXPLICIT-ANY", rule_ids)
            self.assertIn("TS-EMPTY-CATCH", rule_ids)
            self.assertIn("RUST-PROD-UNWRAP", rule_ids)
            # Verify Python sync function was NOT flagged as async blocking
            py_async_hits = [f for f in res["findings"] if f["rule_id"] == "PY-ASYNC-BLOCKING"]
            self.assertEqual(len(py_async_hits), 1)
            self.assertEqual(py_async_hits[0]["line"], 6)
            # Verify handled/noqa except was skipped and true silent except pass was caught
            py_except_hits = [f for f in res["findings"] if f["rule_id"] == "PY-BARE-EXCEPT"]
            self.assertEqual(len(py_except_hits), 1)
            self.assertEqual(py_except_hits[0]["line"], 17)
            # Verify Rust #[cfg(test)] unwrap was skipped
            rust_hits = [f for f in res["findings"] if f["rule_id"] == "RUST-PROD-UNWRAP"]
            self.assertEqual(len(rust_hits), 1)
            self.assertEqual(rust_hits[0]["line"], 1)

    def test_log_sieve_parses_json_http_and_returns_kept_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            lf = Path(tmp) / "pod.log"
            lf.write_text(
                '2026-12-03T10:00:00Z method=GET path=/healthz status=200\n'
                '2026-12-03T10:00:01Z {"method":"POST","path":"/api/v1/workspaces/tokens","status":503,"duration_ms":12}\n'
                '2026-12-03T10:00:02Z install gate ready on port 8080\n',
                encoding="utf-8",
            )
            res = fbd.probe_log_sieve(str(lf), focus="/api/v1/workspaces/tokens")
            self.assertEqual(res["noise_dropped"], 1)
            self.assertEqual(res["kept_lines"], 2)
            self.assertEqual(len(res["kept_sample"]), 2)
            self.assertEqual(res["non_2xx_summary"][0]["endpoint"], "POST /api/v1/workspaces/tokens [503]")
            self.assertTrue(res["non_2xx_summary"][0]["fast_fail"])

    def test_bisect_gen_doctor_and_sandbox_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "pyrepo"
            repo.mkdir(parents=True)
            (repo / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
            (repo / "app.py").write_text("def ok(): return 1\n", encoding="utf-8")

            bg = fbd.cmd_bisect_gen(str(repo), lang="auto", test_cmd="pytest -q tests/test_ok.py", good_rev="HEAD~10")
            self.assertEqual(bg["language"], "python")
            self.assertIn("exit 125", bg["script"])
            self.assertIn("pytest -q tests/test_ok.py", bg["script"])

            doc = fbd.cmd_doctor(str(repo))
            self.assertEqual(doc["version"], fbd.VERSION)
            self.assertGreaterEqual(doc["playbooks"]["builtin"], 12)
            self.assertIn("python", doc["repo_tech"]["languages"])

            target_dir = Path(tmp) / "installed-skill"
            dry = fbd.cmd_install([str(target_dir)], apply=False)
            self.assertEqual(dry["results"][0]["status"], "would_sync")
            self.assertFalse(target_dir.exists())

            applied = fbd.cmd_install([str(target_dir)], apply=True)
            self.assertEqual(applied["results"][0]["status"], "synced")
            self.assertTrue((target_dir / "assets" / "logo.png").exists())
            self.assertTrue((target_dir / "scripts" / "fbd.py").exists())
            self.assertFalse((target_dir / "scripts" / "__pycache__").exists())

    def test_fixture_hunt_ranks_reusable_pg_e2e_fixtures_above_plain_unit_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "gorepo"
            pkg = repo / "internal" / "tokenapi"
            pkg.mkdir(parents=True)
            (repo / "go.mod").write_text("module demo\n", encoding="utf-8")
            (pkg / "unit_test.go").write_text("package tokenapi\nfunc TestSimple(t *testing.T) {}\n", encoding="utf-8")
            (pkg / "real_e2e_pg17_test.go").write_text(
                'package tokenapi\nimport "os"\n'
                'func TestFullStackPG17(t *testing.T) {\n'
                '  _ = os.Getenv("ACME_PROVISION_ROOT")\n'
                '  // NewHandlerWith bootstrap provision postgres\n'
                '}\n',
                encoding="utf-8",
            )
            res = fbd.probe_fixture_hunt(str(repo), scope_hints=["tokenapi"])
            self.assertEqual(res["reusable_fixtures_found"], 1)
            top = res["fixtures"][0]
            self.assertIn("real_e2e_pg17_test.go", top["file"])
            self.assertIn("ACME_PROVISION_ROOT", top["env_switches"])
            self.assertIn("TestFullStackPG17", top["run_command"])
            self.assertFalse(top["requires_manual_symbol"])

            # Helper-only file with TestMain (no TestXxx) must set requires_manual_symbol=True and blank run_command
            (pkg / "helper_e2e_test.go").write_text(
                "package tokenapi\nfunc TestMain(m interface{}) { // realstack postgres bootstrap\n}\n",
                encoding="utf-8",
            )
            # Add >310 dummy unit tests to verify 300-cap removal does not drop real_e2e_pg17_test.go
            dummy_dir = repo / "internal" / "z_many"
            dummy_dir.mkdir(parents=True)
            for i in range(315):
                (dummy_dir / f"a{i:03d}_test.go").write_text("package z_many\nfunc TestX(t *testing.T){}\n", encoding="utf-8")

            res_strict_miss = fbd.probe_fixture_hunt(str(repo), scope_hints=["nonexistent_module_xyz"], strict_hints=True)
            self.assertEqual(res_strict_miss["reusable_fixtures_found"], 0)
            self.assertEqual(res_strict_miss["fixtures"], [])

            res_full = fbd.probe_fixture_hunt(str(repo), scope_hints=["real_e2e_pg17_test"], strict_hints=True)
            self.assertEqual(res_full["test_files_scanned"], 318)
            self.assertEqual(res_full["fixtures"][0]["file"], "internal/tokenapi/real_e2e_pg17_test.go")

            res_helper = fbd.probe_fixture_hunt(str(repo), scope_hints=["helper_e2e_test"], strict_hints=True)
            self.assertTrue(res_helper["fixtures"][0]["requires_manual_symbol"])
            self.assertEqual(res_helper["fixtures"][0]["run_command"], "")

            # Pure unit file merely mentioning "postgres" error text must NOT trigger false positive PG fixture
            (pkg / "unavail_reason_test.go").write_text(
                'package tokenapi\nfunc TestUnavailableReason(t *testing.T) { _ = "postgres error reason" }\n',
                encoding="utf-8",
            )
            res_fp = fbd.probe_fixture_hunt(str(repo), scope_hints=["unavail_reason_test"], strict_hints=True)
            self.assertEqual(res_fp["reusable_fixtures_found"], 0)

            # JS/TS E2E test using playwright/vitest must be discovered cleanly
            fe_dir = repo / "e2e"
            fe_dir.mkdir(parents=True)
            (fe_dir / "login.spec.ts").write_text(
                "import { test } from '@playwright/test';\ntest.describe('auth', () => { test('login', async () => {}); });\n",
                encoding="utf-8",
            )
            res_js = fbd.probe_fixture_hunt(str(repo), scope_hints=["login.spec"], strict_hints=True)
            self.assertEqual(res_js["reusable_fixtures_found"], 1)
            self.assertIn("js_ts_e2e_harness", res_js["fixtures"][0]["tags"])

    def test_k8s_baseline_offline_pod_json_maps_git_sha_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "krepo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
            (repo / "a.txt").write_text("1", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "prod release target"], cwd=repo, check=True)
            sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "--short=8", "HEAD"], text=True).strip()
            (repo / "a.txt").write_text("2", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "newer main commit"], cwd=repo, check=True)

            full_image_id = "containerd://sha256:abcdef1234567890fedcba0987654321abcdef1234567890fedcba0987654321extra_long_digest_tail"
            pod_json = Path(tmp) / "pods.json"
            pod_json.write_text(
                json.dumps({
                    "items": [
                        {
                            "metadata": {"name": "api-pod-1", "namespace": "app-dev", "labels": {"app": "api"}},
                            "status": {
                                "phase": "Running",
                                "containerStatuses": [{"name": "api", "imageID": full_image_id, "ready": True, "restartCount": 1}],
                            },
                            "spec": {
                                "containers": [{
                                    "name": "api",
                                    "image": f"ghcr.io/demo/api:git-{sha}",
                                    "env": [
                                        {"name": "ACME_MODE", "value": "prod"},
                                        {"name": "ACME_PG_DSN", "value": "postgres://u:secret@db:5432/app"},
                                        {"name": "ACME_TOKEN_SECRET", "valueFrom": {"secretKeyRef": {"name": "app-sec"}}},
                                    ],
                                }]
                            },
                        },
                        {
                            "metadata": {"name": "other-pod", "namespace": "other-ns", "labels": {"app": "worker"}},
                            "spec": {"containers": [{"name": "worker", "image": "ghcr.io/demo/w:1"}]},
                        },
                    ]
                }),
                encoding="utf-8",
            )
            job_json = Path(tmp) / "jobs.json"
            job_json.write_text(
                json.dumps({
                    "items": [{
                        "metadata": {"name": "db-migrate-0049", "namespace": "app-dev", "labels": {"app": "api"}, "creationTimestamp": "2026-12-03T10:00:00Z"},
                        "status": {"succeeded": 1, "failed": 0, "completionTime": "2026-12-03T10:00:30Z"},
                    }]
                }),
                encoding="utf-8",
            )
            res = fbd.probe_k8s_baseline(
                str(repo),
                namespace="app-dev",
                selector="app=api",
                pod_json_file=str(pod_json),
                job_json_file=str(job_json),
            )
            self.assertTrue(res["input_loaded"])
            self.assertFalse(res["cluster_reachable"])
            self.assertEqual(res["pods_count"], 1)
            self.assertEqual(res["recent_jobs"][0]["job"], "db-migrate-0049")
            c0 = res["pods"][0]["containers"][0]
            self.assertEqual(c0["image_id"], full_image_id)
            self.assertEqual(c0["git_match"]["matched_sha"][:7], sha[:7])
            self.assertEqual(c0["git_match"]["head_commits_ahead"], 1)
            self.assertEqual(res["redacted_env"]["ACME_MODE"], "prod")
            self.assertIn("REDACTED", res["redacted_env"]["ACME_PG_DSN"])
            self.assertEqual(res["redacted_env"]["ACME_TOKEN_SECRET"], "<secretKeyRef:app-sec>")
            self.assertIn("ledger record --env dev --namespace app-dev --git-commit", res["suggested_feb_ledger_cmd"])

            # Fake @sha256 inside docs/ must NOT be matched as deployment baseline
            (repo / "docs").mkdir(exist_ok=True)
            (repo / "docs" / "sample.md").write_text(
                "image: ghcr.io/demo/api@sha256:9999999999999999999999999999999999999999999999999999999999999999\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "docs/sample.md"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "docs fake digest"], cwd=repo, check=True)
            pod_fake_doc = Path(tmp) / "pod_doc.json"
            pod_fake_doc.write_text(
                json.dumps({
                    "kind": "Pod",
                    "metadata": {"name": "doc-pod"},
                    "spec": {"containers": [{"name": "api", "image": "ghcr.io/demo/api@sha256:9999999999999999999999999999999999999999999999999999999999999999"}]},
                }),
                encoding="utf-8",
            )
            res_doc = fbd.probe_k8s_baseline(str(repo), pod_json_file=str(pod_fake_doc))
            self.assertEqual(res_doc["pods"][0]["containers"][0]["git_match"], {})

            # Also verify digest-pinned (@sha256:...) image matches local deployment manifest & commit
            (repo / "deploy.yaml").write_text("image: ghcr.io/demo/api@sha256:abcdef1234567890fedcba0987654321abcdef1234567890fedcba0987654321\n", encoding="utf-8")
            subprocess.run(["git", "add", "deploy.yaml"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "pin digest release"], cwd=repo, check=True)
            pod_digest = Path(tmp) / "pod_digest.json"
            pod_digest.write_text(
                json.dumps({
                    "kind": "Pod",
                    "metadata": {"name": "digest-pod"},
                    "spec": {"containers": [{"name": "api", "image": "ghcr.io/demo/api@sha256:abcdef1234567890fedcba0987654321abcdef1234567890fedcba0987654321"}]},
                }),
                encoding="utf-8",
            )
            res_d = fbd.probe_k8s_baseline(str(repo), pod_json_file=str(pod_digest))
            gm = res_d["pods"][0]["containers"][0]["git_match"]
            self.assertEqual(gm["referenced_in"], "deploy.yaml:1")
            self.assertEqual(gm["subject"], "pin digest release")


if __name__ == "__main__":
    unittest.main(verbosity=2)
