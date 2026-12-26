"""Deterministic unit tests for Pass 1 dead-code deletion and hardening.

Portable across macOS and Linux, isolated via TemporaryDirectory / HOME,
and strictly offline (zero live network or production calls).
"""
from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"
SCRIPTS_DIR = ROOT / "scripts"


def load_module(rel_path: str, name: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def c_locale_env(home_dir: str) -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "LC_ALL": "C",
        "LANG": "C",
        "PYTHONUTF8": "0",
        "HOME": home_dir,
    })
    return env


def run_cli(rel_path: str, *args: str, stdin: str | None = None,
            env: dict[str, str] | None = None,
            cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / rel_path), *args],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=env,
        cwd=cwd,
    )


def current_default_file_mode() -> int:
    u = os.umask(0o077)
    os.umask(u)
    return 0o666 & ~u


class StaticHygieneTests(unittest.TestCase):
    """Repo-wide AST invariants for dead code, encoding, timeouts, tempfiles."""

    def _all_python_files(self) -> list[Path]:
        return sorted(list(SCRIPTS_DIR.glob("*.py")) + list(TOOLS_DIR.glob("*.py")))

    def test_no_dead_imports_globals_or_top_level_funcs(self):
        unused_imports = []
        unused_globals = []
        unused_funcs = []
        for path in self._all_python_files():
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(path))
            loaded = {
                n.id for n in ast.walk(tree)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for a in node.names:
                        bound = a.asname or a.name.split(".")[0]
                        if bound not in loaded:
                            unused_imports.append((path.name, node.lineno, a.name))
                elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                    for a in node.names:
                        if a.name != "*":
                            bound = a.asname or a.name
                            if bound not in loaded:
                                unused_imports.append(
                                    (path.name, node.lineno, f"{node.module}.{a.name}")
                                )
                elif isinstance(node, ast.FunctionDef) and not node.name.startswith("__"):
                    if node.name not in loaded:
                        unused_funcs.append((path.name, node.lineno, node.name))
                elif isinstance(node, ast.Assign):
                    for t in node.targets:
                        if (isinstance(t, ast.Name)
                                and not t.id.startswith("__")
                                and t.id not in loaded):
                            unused_globals.append((path.name, node.lineno, t.id))
        self.assertEqual(unused_imports, [])
        self.assertEqual(unused_globals, [])
        self.assertEqual(unused_funcs, [])

    def test_all_text_opens_and_ntfs_specify_encoding_and_no_mktemp(self):
        missing_enc = []
        mktemp_calls = []
        no_timeout = []
        hardcoded_tmp = []
        for path in self._all_python_files():
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(path))
            doc_nodes = set()
            for n in ast.walk(tree):
                if (isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                        and n.body and isinstance(n.body[0], ast.Expr)
                        and isinstance(n.body[0].value, ast.Constant)):
                    doc_nodes.add(id(n.body[0].value))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Constant)
                        and isinstance(node.value, str)
                        and id(node) not in doc_nodes
                        and "/tmp/" in node.value):
                    hardcoded_tmp.append((path.name, node.lineno, node.value))
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                if isinstance(fn, ast.Name) and fn.id == "open":
                    mode = None
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        mode = str(node.args[1].value)
                    elif "mode" in kw and isinstance(kw["mode"], ast.Constant):
                        mode = str(kw["mode"].value)
                    if not (mode and "b" in mode) and "encoding" not in kw:
                        missing_enc.append((path.name, node.lineno, "open"))
                elif ((isinstance(fn, ast.Attribute) and fn.attr == "NamedTemporaryFile")
                      or (isinstance(fn, ast.Name) and fn.id == "NamedTemporaryFile")):
                    mode = None
                    if node.args and isinstance(node.args[0], ast.Constant):
                        mode = str(node.args[0].value)
                    elif "mode" in kw and isinstance(kw["mode"], ast.Constant):
                        mode = str(kw["mode"].value)
                    if mode is not None and "b" not in mode and "encoding" not in kw:
                        missing_enc.append((path.name, node.lineno, "NamedTemporaryFile"))
                elif isinstance(fn, ast.Attribute):
                    if fn.attr == "mktemp":
                        mktemp_calls.append((path.name, node.lineno))
                    elif (fn.attr in ("run", "check_output", "check_call", "call")
                          and isinstance(fn.value, ast.Name)
                          and fn.value.id == "subprocess"
                          and "timeout" not in kw):
                        no_timeout.append((path.name, node.lineno))
        self.assertEqual(missing_enc, [])
        self.assertEqual(mktemp_calls, [])
        self.assertEqual(no_timeout, [])
        self.assertEqual(hardcoded_tmp, [])


class ScriptsHardeningTests(unittest.TestCase):
    def test_gen_readme_atomic_write_preserves_mode_and_symlink_safe(self):
        mod = load_module("scripts/gen_readme_tools.py", "gen_readme_tools_mod")
        with tempfile.TemporaryDirectory() as td:
            # New file inherits 0o666 & ~umask
            new_p = Path(td) / "fresh.md"
            mod._atomic_write_text(new_p, "hello\n")
            self.assertEqual(new_p.read_text(encoding="utf-8"), "hello\n")
            self.assertEqual(stat.S_IMODE(os.lstat(new_p).st_mode), current_default_file_mode())

            # Existing file preserves its explicit mode (0o640)
            os.chmod(new_p, 0o640)
            mod._atomic_write_text(new_p, "updated\n")
            self.assertEqual(new_p.read_text(encoding="utf-8"), "updated\n")
            self.assertEqual(stat.S_IMODE(os.lstat(new_p).st_mode), 0o640)

            # Replacing a symlink does not clobber the symlink's target
            victim = Path(td) / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            link = Path(td) / "link.md"
            os.symlink(victim, link)
            mod._atomic_write_text(link, "replaced\n")
            self.assertFalse(link.is_symlink())
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")
            self.assertEqual(link.read_text(encoding="utf-8"), "replaced\n")

    def test_gen_readme_and_check_tools_c_locale(self):
        with tempfile.TemporaryDirectory() as td:
            env = c_locale_env(td)
            r1 = run_cli("scripts/gen_readme_tools.py", "--check", env=env)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = run_cli("scripts/check_tools.py", env=env)
            self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_merge_gate_timeout_and_protected_paths(self):
        mod = load_module("scripts/merge_gate.py", "merge_gate_mod")
        # Timeout returns 124 instead of raising
        res = mod.sh(sys.executable, "-c", "import time; time.sleep(5)", timeout=1)
        self.assertEqual(res.returncode, 124)
        self.assertIn("timed out", res.stderr)

        # Missing executable returns 127 instead of FileNotFoundError
        res2 = mod.sh("/nonexistent/binary/for/merge_gate")
        self.assertEqual(res2.returncode, 127)

        # Refuses workflow path cleanly
        with mock.patch.object(mod, "sh") as mock_sh, mock.patch.object(
            sys, "argv", ["merge_gate.py", "123"]
        ):
            mock_sh.side_effect = [
                subprocess.CompletedProcess(("gh",), 0, stdout="ok", stderr=""),
                subprocess.CompletedProcess(("gh",), 0, stdout=".github/workflows/ci.yml\n", stderr=""),
            ]
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mod.main()
            self.assertEqual(rc, 1)
            self.assertIn("protected paths", buf.getvalue())


class FlagshipToolsTests(unittest.TestCase):
    def test_tc_dig_highwater_mark_does_not_reset_on_empty_poll(self):
        mod = load_module("tools/tc-dig.py", "tc_dig_mod")
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "dig.db")
            conn = mod.connect(db)
            try:
                inserted = mod.index_messages(conn, "lobby", [
                    {"seq": 10, "ts": "2026-10-01T00:00:00Z", "from": "did:a", "text": "café alpha"},
                    {"seq": 25, "ts": "2026-10-01T00:01:00Z", "from": "did:b", "text": "beta"},
                ])
                self.assertEqual(inserted, 2)
                self.assertEqual(mod.room_last_seq(conn, "lobby"), 25)

                # Empty poll must NOT reset last_seq to 0
                inserted_empty = mod.index_messages(conn, "lobby", [])
                self.assertEqual(inserted_empty, 0)
                self.assertEqual(mod.room_last_seq(conn, "lobby"), 25)

                # Older / duplicate seqs must NOT regress last_seq or double-count
                inserted_dup = mod.index_messages(conn, "lobby", [
                    {"seq": 10, "ts": "2026-10-01T00:00:00Z", "from": "did:a", "text": "café alpha"},
                ])
                self.assertEqual(inserted_dup, 0)
                self.assertEqual(mod.room_last_seq(conn, "lobby"), 25)
            finally:
                conn.close()

            # CLI search works on UTF-8 text under C locale
            r = run_cli("tools/tc-dig.py", "search", "café", "--db", db, env=c_locale_env(td))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("café alpha", r.stdout)

    @unittest.skipUnless(
        importlib.util.find_spec("cryptography") is not None,
        "cryptography package not installed",
    )
    def test_tc_signed_write_atomic_0600_and_cli_guards(self):
        with tempfile.TemporaryDirectory() as td:
            env = c_locale_env(td)
            # selftest under C locale
            r = run_cli("tools/tc-signed-write.py", "selftest", env=env, cwd=td)
            self.assertEqual(r.returncode, 0, r.stderr)

            # Missing args for say -> exit 2 (not IndexError)
            r_say = run_cli("tools/tc-signed-write.py", "say", env=env, cwd=td)
            self.assertEqual(r_say.returncode, 2)

            # Missing identity.json on did -> exit 2 (not FileNotFoundError traceback)
            r_did = run_cli("tools/tc-signed-write.py", "did", env=env, cwd=td)
            self.assertEqual(r_did.returncode, 2)

            # Pre-plant symlink at identity.json; init must replace symlink atomically
            # with a 0o600 regular file and leave the symlink target untouched
            victim = Path(td) / "victim.json"
            victim.write_text("UNTOUCHED", encoding="utf-8")
            idfile = Path(td) / "identity.json"
            os.symlink(victim, idfile)
            r_init = run_cli("tools/tc-signed-write.py", "init", env=env, cwd=td)
            self.assertEqual(r_init.returncode, 0, r_init.stderr)
            self.assertFalse(idfile.is_symlink())
            self.assertEqual(victim.read_text(encoding="utf-8"), "UNTOUCHED")
            self.assertEqual(stat.S_IMODE(os.lstat(idfile).st_mode), 0o600)

    def test_tc_wave_dry_run_community_hours_and_skip_and_corrupt_journal(self):
        mod = load_module("tools/tc-wave.py", "tc_wave_mod")
        with tempfile.TemporaryDirectory() as td:
            # Corrupt line in journal is tolerated
            jpath = os.path.join(td, "journal.jsonl")
            with open(jpath, "w", encoding="utf-8") as fh:
                fh.write('{"room":"lobby","tag":"A","key":"k1","ok":true,"ts":1}\n')
                fh.write("{corrupt\n[1,2,3]\n")
            entries = mod.load_journal(jpath)
            self.assertEqual(len(entries), 1)

            # --dry-run succeeds outside community hours (02:00 UTC) and --skip filters census
            fixed_now = mod.datetime(2026, 12, 26, 2, 0, 0, tzinfo=mod.timezone.utc)
            ann = os.path.join(td, "ann.jsonl")
            with open(ann, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": "2026-12-26T01:00:00Z", "room": "meta"}) + "\n")

            class FakeDT(mod.datetime):
                @classmethod
                def now(cls, tz=None):
                    return fixed_now

            with mock.patch.object(mod, "datetime", FakeDT), \
                 mock.patch.object(mod, "census", return_value=[("meta", 50), ("lobby", 40)]), \
                 mock.patch.object(sys, "argv", [
                     "tc-wave.py", "--census", "--skip", "meta", "--key", "k9",
                     "--announce-log", ann, "--journal", jpath,
                     "--deep", "1", "--mid", "1", "--tail", "1", "--dry-run",
                 ]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mod.main()
                self.assertEqual(rc, 0, buf.getvalue())
                self.assertIn("DRY lobby", buf.getvalue())
                self.assertNotIn("DRY meta", buf.getvalue())


class SecurityAndAtomicWriteTests(unittest.TestCase):
    def test_offline_verify_keygen_0600_symlink_safe_and_batch_non_dict(self):
        mod = load_module("tools/offline-verify.py", "offline_verify_mod")
        with tempfile.TemporaryDirectory() as td:
            victim = Path(td) / "victim.seed"
            victim.write_text("KEEP", encoding="utf-8")
            seed_path = Path(td) / "out.seed"
            os.symlink(victim, seed_path)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                mod.cmd_keygen(mock.Mock(out=str(seed_path)))
            self.assertFalse(seed_path.is_symlink())
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")
            self.assertEqual(stat.S_IMODE(os.lstat(seed_path).st_mode), 0o600)

            # Attest preserves existing file mode
            art = Path(td) / "art.txt"
            art.write_text("hello", encoding="utf-8")
            att = Path(td) / "art.attest.json"
            att.write_text("{}", encoding="utf-8")
            os.chmod(att, 0o640)
            with contextlib.redirect_stdout(io.StringIO()):
                mod.cmd_attest(mock.Mock(key=str(seed_path), file=str(art), ts=None, out=str(att)))
            self.assertEqual(stat.S_IMODE(os.lstat(att).st_mode), 0o640)

            # Batch handles non-dict JSON line without AttributeError
            bundle = Path(td) / "b.jsonl"
            bundle.write_text("[1, 2, 3]\n", encoding="utf-8")
            r = run_cli("tools/offline-verify.py", "batch", str(bundle), env=c_locale_env(td))
            self.assertEqual(r.returncode, 1)
            self.assertIn("FAIL", r.stdout)

    def test_lockfree_audit_atomic_state_mode_and_optimize_flag(self):
        mod = load_module("tools/lockfree-audit.py", "lockfree_audit_mod")
        with tempfile.TemporaryDirectory() as td:
            st_path = Path(td) / "state.json"
            # Pre-plant predictable .tmp symlink — must NOT be followed
            victim = Path(td) / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            os.symlink(victim, str(st_path) + ".tmp")

            mod.save_state(str(st_path), mod.new_state())
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")
            self.assertEqual(stat.S_IMODE(os.lstat(st_path).st_mode), current_default_file_mode())

            os.chmod(st_path, 0o640)
            mod.save_state(str(st_path), mod.new_state())
            self.assertEqual(stat.S_IMODE(os.lstat(st_path).st_mode), 0o640)

            # Non-dict JSON line must be caught as MALFORMED even with python3 -O
            trail = Path(td) / "trail.jsonl"
            trail.write_text("[1, 2, 3]\n", encoding="utf-8")
            r = subprocess.run(
                [sys.executable, "-O", str(ROOT / "tools/lockfree-audit.py"), str(trail)],
                capture_output=True, text=True, encoding="utf-8", timeout=30,
                env=c_locale_env(td),
            )
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("MALFORMED", r.stdout)

    def test_audit_report_xss_script_breakout_escaped_and_mixed_ts(self):
        mod = load_module("tools/audit-report.py", "audit_report_mod")
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "room.jsonl"
            log.write_text(
                "\n".join([
                    json.dumps({"seq": 1, "ts": "2026-08-31T10:00:00", "from": "a", "text": "naive"}),
                    json.dumps({"seq": 2, "ts": "2026-08-31T10:01:00Z", "from": "a", "text": "aware"}),
                    json.dumps({"seq": 3, "ts": "</script><script>alert(1)</script>", "from": "a", "text": "x"}),
                    "[1, 2, 3]",
                ]) + "\n",
                encoding="utf-8",
            )
            a = mod.analyze(str(log))
            html_doc = mod.render("room.jsonl", a, None, None)
            proof_part = html_doc.split('id="audit-proof">', 1)[1]
            # The very first </script> must be the closing tag of audit-proof itself
            block, _rest = proof_part.split("</script>", 1)
            self.assertNotIn("<script>", block)
            parsed = json.loads(block)
            self.assertEqual(parsed["records"], 4)
            self.assertEqual(parsed["unparsable"], 1)

    def test_retention_seal_audit_blocks_path_traversal_and_symlink_escape(self):
        mod = load_module("tools/retention-seal-audit.py", "retention_seal_mod")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "archive"
            root.mkdir()
            outside = Path(td) / "secret.bin"
            outside.write_bytes(b"SECRET")
            os.symlink(outside, root / "escape.bin")

            for bad_path in (str(outside), "../secret.bin", "escape.bin"):
                ok, kind = mod.check_file({"path": bad_path, "bytes": 6}, str(root))
                self.assertFalse(ok, bad_path)
                self.assertEqual(kind, "path-escape", bad_path)

    def test_submodule_blindspot_blocks_escaping_gitmodules_path_and_bad_regex(self):
        mod = load_module("tools/submodule-blindspot-audit.py", "sub_blind_mod")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            outside = Path(td) / "outside_dir"
            outside.mkdir()
            (repo / ".gitmodules").write_text(
                '[submodule "evil"]\n\tpath = ../outside_dir\n\turl = https://github.com/a/b\n',
                encoding="utf-8",
            )
            findings, _ = mod.analyze(str(repo))
            self.assertIn("path-escape", {f["kind"] for f in findings})
            self.assertEqual(mod.main([str(repo), "--crypto-re", "[unclosed"]), 2)

    def test_dep_blindspot_skips_escaping_symlink_and_malformed_json(self):
        mod = load_module("tools/dep-blindspot.py", "dep_blind_mod")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            outside_pkg = Path(td) / "package.json"
            outside_pkg.write_text(json.dumps({"dependencies": {"evil": "file:../x"}}), encoding="utf-8")
            os.symlink(outside_pkg, repo / "package.json")
            with contextlib.redirect_stderr(io.StringIO()):
                findings, _ = mod.scan([str(repo)])
            self.assertEqual(findings, [])
            # Non-dict package.json must not raise AttributeError
            self.assertEqual(mod.parse_package_json("[1, 2, 3]"), ([], []))


class EdgeCasesAndCLocaleTests(unittest.TestCase):
    def test_previously_failing_selftests_pass_under_c_locale(self):
        tools = [
            "tools/audit-chain.py",
            "tools/job-coalesce-audit.py",
            "tools/offline-verify.py",
            "tools/proof-schema-lint.py",
            "tools/readme-drill-audit.py",
            "tools/treasury-lock-audit.py",
            "tools/zk-circuit-audit.py",
        ]
        with tempfile.TemporaryDirectory() as td:
            env = c_locale_env(td)
            for rel in tools:
                r = run_cli(rel, "--self-test", env=env)
                self.assertEqual(r.returncode, 0, f"{rel} failed in C locale:\n{r.stderr}\n{r.stdout}")

    def test_csv_stream_audit_handles_csv_error_cleanly_and_closes_handle(self):
        import csv as _csv
        mod = load_module("tools/csv-stream-audit.py", "csv_stream_mod")
        with tempfile.TemporaryDirectory() as td:
            bad_csv = Path(td) / "oversized.csv"
            bad_csv.write_text("a,b\n1," + ("x" * (_csv.field_size_limit() + 16)) + "\n", encoding="utf-8")
            r = run_cli("tools/csv-stream-audit.py", "--data", str(bad_csv), env=c_locale_env(td))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn("Traceback", r.stderr)
            self.assertIn("csv-stream-audit:", r.stderr)

            # Context manager closes underlying file on exception
            with self.assertRaises(RuntimeError):
                with mod.LineHasher(str(bad_csv), 10) as lh:
                    fh = lh._fh
                    raise RuntimeError("boom")
            self.assertTrue(fh.closed)

    def test_room_dedup_report_on_stdin_single_pass(self):
        with tempfile.TemporaryDirectory() as td:
            stdin_data = "\n".join([
                json.dumps({"seq": 1, "from": "A", "text": "Verifying continuity 1"}),
                json.dumps({"seq": 2, "from": "B", "text": "Verifying continuity 2"}),
                json.dumps({"seq": 3, "from": "A", "text": "unique café message"}),
            ]) + "\n"
            r = run_cli("tools/room-dedup.py", "--report", stdin=stdin_data, env=c_locale_env(td))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("suppressible with --all (key=text): 1", r.stdout)
            self.assertIn("suppressible consecutive-only: 1", r.stdout)

    def test_room_export_verify_json_output_is_pure_json(self):
        mod = load_module("tools/room-export-verify.py", "room_export_mod")
        with tempfile.TemporaryDirectory() as td:
            exp = os.path.join(td, "exp.jsonl")
            rds = os.path.join(td, "rds.jsonl")
            mod.write_room(exp, [1, 2])
            mod.write_reads(rds, [1])
            r = run_cli("tools/room-export-verify.py", "--export", exp, "--reads", rds, "--json",
                        env=c_locale_env(td))
            self.assertEqual(r.returncode, 0, r.stderr)
            doc = json.loads(r.stdout)
            self.assertEqual(doc["findings"], [])
            self.assertEqual(doc["receipt"]["count"], 2)

    def test_runtime_trace_receipts_empty_dict_line_and_naive_ts(self):
        with tempfile.TemporaryDirectory() as td:
            trace = Path(td) / "trace.jsonl"
            tokens = Path(td) / "tokens.jsonl"
            trace.write_text("{}\n", encoding="utf-8")
            tokens.write_text(json.dumps({
                "tok": "t1", "bearer": "b", "capability": "c",
                "issued": "2026-10-20T00:00:00",
                "expires": "2026-10-25T00:00:00",
                "max_uses": 5, "uses": 1,
            }) + "\n", encoding="utf-8")
            r = run_cli(
                "tools/runtime-trace-receipts.py", str(trace), str(tokens),
                "--key", "aa" * 32, "--now", "2026-10-23T12:00:00Z",
                env=c_locale_env(td),
            )
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertNotIn("Traceback", r.stderr)

    def test_non_dict_jsonl_lines_do_not_crash_auditors(self):
        with tempfile.TemporaryDirectory() as td:
            bad_jsonl = Path(td) / "bad.jsonl"
            bad_jsonl.write_text('[1, 2, 3]\n"hello"\n42\n', encoding="utf-8")
            env = c_locale_env(td)
            for tool in (
                "tools/concat-sig-malleability-audit.py",
                "tools/lotto-draw-audit.py",
                "tools/signer-clock-audit.py",
            ):
                r = run_cli(tool, str(bad_jsonl), env=env)
                self.assertEqual(r.returncode, 1, f"{tool}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # audit-chain report also handles non-dict JSON cleanly
            r_ac = run_cli("tools/audit-chain.py", "report", str(bad_jsonl), env=env)
            self.assertEqual(r_ac.returncode, 0, r_ac.stderr)

    def test_claim_policy_quorum_validation_and_non_dict_claims(self):
        mod = load_module("tools/claim-policy.py", "claim_policy_mod")
        pol = mod.make_policy("did:key:z6MkAuditor0001")
        # Empty verifier list with k=1 must be rejected
        self.assertTrue(mod.validate_policy(dict(pol, quorum={"k": 1, "verifiers": []})))
        # Boolean k must be rejected
        self.assertTrue(mod.validate_policy(
            dict(pol, quorum={"k": True, "verifiers": ["did:key:z6MkVerifer0002"]})
        ))
        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / "claims.jsonl"
            cp.write_text('[1, 2]\n{"id": "c1", "policy_version": "vp1", "sigs": 123}\n', encoding="utf-8")
            res = mod.check_claims(str(cp), pol)
            self.assertEqual(res["rejected"], 2)

    def test_export_coverage_none_and_named_rooms_sort_cleanly(self):
        mod = load_module("tools/export-coverage-audit.py", "export_cov_mod")
        stats, findings = mod.analyze(
            [{"kind": "post", "ts": None, "room": None, "author": "a", "text": "x", "msg_id": "1"},
             {"kind": "post", "ts": None, "room": "lobby", "author": "a", "text": "y", "msg_id": "2"}],
            [{"kind": "export", "ts": None, "room": None, "author": "a", "text": "x", "msg_id": "1", "seq": 1},
             {"kind": "export", "ts": None, "room": "lobby", "author": "a", "text": "y", "msg_id": "2", "seq": 2}],
        )
        text = mod.emit_text(stats, findings)
        self.assertIn("room=lobby", text)
        self.assertIn("room=None", text)

    def test_proof_schema_lint_nan_and_bool_version_and_bad_gran(self):
        mod = load_module("tools/proof-schema-lint.py", "proof_schema_mod")
        schema = {
            "version": True,
            "hash_algos": ["sha256"],
            "merkle_root": {"encoding": "hex", "width": 64},
            "timestamp": {"field": "ts", "format": "epoch", "granularity": "us"},
            "required": ["proof_id"],
        }
        errs = mod.lint_schema(schema)
        self.assertTrue(any("version" in e for e in errs))
        # Direct verify with unlinted bad gran + NaN must not raise KeyError/ValueError
        findings = mod.verify_proofs(schema, [{"proof_id": "p1", "ts": float("nan")}], [])
        self.assertTrue(findings)
        findings2 = mod.verify_proofs(schema, [{"proof_id": "p2", "ts": 1700000000}], [])
        self.assertTrue(any("unsupported epoch granularity" in v for v in findings2[0]["violations"]))

    def test_stdin_readers_do_not_close_sys_stdin(self):
        for rel, fn_name, call in (
            ("tools/telemetry-power-audit.py", "load_records", lambda m: m.load_records("-")),
            ("tools/seq-trail-audit.py", "load_views", lambda m: m.load_views(["-"])),
            ("tools/sig-surface-audit.py", "build_ledger", lambda m: m.build_ledger(["-"])),
        ):
            mod = load_module(rel, fn_name + "_mod")
            fake_stdin = io.StringIO("")
            with mock.patch.object(sys, "stdin", fake_stdin):
                call(mod)
            self.assertFalse(fake_stdin.closed, f"{rel} closed sys.stdin!")

    def test_payment_splitter_audit_hardened_split_minor(self):
        mod = load_module("tools/payment-splitter-audit.py", "pay_split_mod")
        with self.assertRaises(TypeError):
            mod.split_minor(True, {"a": 1})
        with self.assertRaises(ValueError):
            mod.split_minor(100, {"a": -10, "b": 20})
        with self.assertRaises(ValueError):
            mod.split_minor(100, {"a": True, "b": 1})

    def test_audit_diff_rejects_malformed_inner_sections(self):
        mod = load_module("tools/audit-diff.py", "audit_diff_mod")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text(json.dumps({
                "scope": {"components": ["a"]},
                "findings": ["not-a-dict"],
            }), encoding="utf-8")
            with self.assertRaises(mod.ReportError):
                mod.load_report(str(p))

    def test_sanctions_screen_bad_now_and_audit_selfcheck_bad_file(self):
        with tempfile.TemporaryDirectory() as td:
            env = c_locale_env(td)
            db = Path(td) / "db.jsonl"
            db.write_text("", encoding="utf-8")
            txs = Path(td) / "txs.jsonl"
            txs.write_text("", encoding="utf-8")
            r = run_cli(
                "tools/sanctions-screen.py", "watch", str(txs),
                "--db", str(db), "--alerts", str(Path(td) / "a.jsonl"),
                "--now", "not-a-timestamp", env=env,
            )
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("Traceback", r.stderr)

            r2 = run_cli("tools/audit-selfcheck.py", "check", str(Path(td) / "missing.json"),
                         "--offline", env=env)
            self.assertEqual(r2.returncode, 2)
            self.assertNotIn("Traceback", r2.stderr)

            bad = Path(td) / "bad.json"
            bad.write_text("[1, 2]", encoding="utf-8")
            r3 = run_cli("tools/audit-selfcheck.py", "check", str(bad), "--offline", env=env)
            self.assertEqual(r3.returncode, 2)
            self.assertNotIn("Traceback", r3.stderr)

    def test_parity_freeze_audit_preserves_unicode_string_order(self):
        import hashlib
        mod = load_module("tools/parity-freeze-audit.py", "parity_freeze_mod")
        events = [
            (1, {"provider": "p", "run": "r1", "ts": "2026-11-23T10:00:00Z", "prompt": "hi", "seed": 1, "response": "é"}),
            (2, {"provider": "p", "run": "r1", "ts": "2026-11-23T10:00:00Z", "prompt": "hi", "seed": 1, "response": "a"}),
            (3, {"provider": "p", "run": "r1", "ts": "2026-11-23T10:00:00Z", "prompt": "hi", "seed": 1, "response": {"k": 1}}),
        ]
        summary = mod.audit(events, [], 3600, 0, 0)
        expected = hashlib.sha256(b"parity").hexdigest()
        for resp in ("a", "é", {"k": 1}):
            expected = mod.chain_hash(expected, resp)
        self.assertEqual(summary["p/r1"]["chain_head"], expected)

    def test_audit_chain_and_audit_report_agree_on_non_object_and_null_lines(self):
        chain_mod = load_module("tools/audit-chain.py", "audit_chain_f2_mod")
        report_mod = load_module("tools/audit-report.py", "audit_report_f2_mod")
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "room.jsonl"
            log.write_text(
                "\n".join([
                    json.dumps({"seq": 1, "ts": "2026-08-31T10:00:00Z", "from": "a", "text": "ok"}),
                    "[1, 2, 3]",
                    "null",
                    "{broken json",
                ]) + "\n",
                encoding="utf-8",
            )
            seal = chain_mod.make_seal(str(log))
            integrity = chain_mod.integrity_of(str(log))
            analysis = report_mod.analyze(str(log))
            verdict = report_mod.check_seal(str(log), seal)

            self.assertEqual(seal["unparsable"], 3)
            self.assertEqual(integrity["unparsable"], 3)
            self.assertEqual(analysis["unparsable"], 3)
            self.assertEqual(verdict["status"], "INTACT", verdict)


if __name__ == "__main__":
    unittest.main()
