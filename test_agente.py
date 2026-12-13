import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from agente import explain, inspect_project


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_rules_and_safe_call(self):
        (self.root / "example.py").write_text("eval(x)\npickle.loads(x)\nsubprocess.run(args, shell=True)\nyaml.load(x)\nsubprocess.run(args)\n")
        rows = inspect_project(self.root)["achados"]
        self.assertEqual([r["line"] for r in rows], [1, 2, 3, 4])
        self.assertTrue(all(r["file"] == "example.py" for r in rows))

    def test_incomplete_scan(self):
        (self.root / "invalid.py").write_text("if")
        (self.root / "large.py").write_bytes(b" " * 300001)
        report = inspect_project(self.root)
        self.assertEqual(report["analisados"], 0)
        self.assertEqual(len(report["ignorados"]), 2)

    def test_ignored_tree(self):
        env = self.root / ".venv"
        env.mkdir()
        (env / "x.py").write_text("exec(x)")
        self.assertFalse(inspect_project(self.root)["achados"])

    def test_symlink(self):
        file = self.root / "source.py"
        file.write_text("pass")
        link = self.root / "link.py"
        link.symlink_to(file)
        self.assertRaises(ValueError, inspect_project, link)
        self.assertEqual(inspect_project(self.root)["analisados"], 1)

    def test_cli_json(self):
        result = subprocess.run([sys.executable, "agente.py", str(self.root), "--json"],
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["analisados"], 0)

    def test_local_ai_receives_only_counts(self):
        report = {"achados": [{"file": "privado.py", "rule": "shell_execution_review"}]}
        with patch("agente.local_model_opener") as opener:
            send = opener.return_value.open
            send.return_value = io.BytesIO(b'{"response":"ok"}')
            self.assertEqual(explain(report, "local"), "ok")
        req = send.call_args.args[0]
        self.assertEqual(req.full_url, "http://127.0.0.1:11434/api/generate")
        self.assertNotIn(b"privado.py", req.data)

    def test_baseline_tracks_moves_duplicates_and_skips(self):
        from relatorios import compare
        file = self.root / "a.py"
        other = self.root / "b.py"
        file.write_text("eval(x)\neval(x)")
        other.write_text("exec(y)")
        previous = inspect_project(self.root)
        file.write_text("\n\neval(x)\nyaml.load(z)")
        other.write_text("if")
        delta = compare(previous, inspect_project(self.root))
        self.assertEqual(delta["persistentes"], 1)
        self.assertEqual([r["rule"] for r in delta["novos"]], ["unsafe_yaml_loader_review"])
        self.assertEqual([r["file"] for r in delta["ausentes"]], ["a.py"])
        self.assertEqual([r["file"] for r in delta["sem_cobertura"]], ["b.py"])

    def test_cli_legacy_baseline(self):
        (self.root / "old.py").write_text("eval(x)")
        prev = inspect_project(self.root)
        del prev["achados"][0]["fingerprint"]
        base = self.root / "base.json"
        base.write_text(json.dumps(prev))
        result = subprocess.check_output([sys.executable, "agente.py", str(self.root),
                                          "--json", "--base", str(base)])
        self.assertEqual(json.loads(result)["comparacao"]["persistentes"], 1)

    def test_cli_sarif(self):
        (self.root / "a #.py").write_text("os.system(x)")
        result = subprocess.check_output([sys.executable, "agente.py", str(self.root), "--sarif"])
        data = json.loads(result)
        run = data["runs"][0]
        self.assertEqual(data["version"], "2.1.0")
        row = run["results"][0]
        self.assertIn(row["ruleId"], [r["id"] for r in run["tool"]["driver"]["rules"]])
        location = row["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "a%20%23.py")
        self.assertEqual(location["region"]["startLine"], 1)

    def test_bad_baseline(self):
        base = self.root / "base.json"
        base.write_text('{"achados":[null]}')
        result = subprocess.run([sys.executable, "agente.py", str(self.root), "--base", str(base)],
                                capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_inventory_evidence_and_priorities(self):
        import hashlib
        from inventario import read_inventory
        path = self.root / "inventory.xml"
        path.write_text('<!DOCTYPE nmaprun><nmaprun><host><address addr="::1" addrtype="ipv6"/>'
                        '<ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>'
                        '<port protocol="tcp" portid="21"><state state="open|filtered"/><service name="ftp"/></port>'
                        '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>')
        report = read_inventory(path)
        self.assertTrue(report["coleta_concluida"])
        self.assertEqual(report["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual([p["prioridade"] for p in report["portas"]], ["revisar primeiro", "inventário"])
        self.assertEqual(report["portas"][0]["enderecos"], ["::1"])

    def test_inventory_partial(self):
        from inventario import read_inventory
        path = self.root / "partial.xml"
        path.write_text('<nmaprun><host><ports><port protocol="tcp" portid="bad"/></ports></host></nmaprun>')
        report = read_inventory(path)
        self.assertFalse(report["coleta_concluida"])
        self.assertEqual(len(report["avisos"]), 3)

    def test_inventory_refuses_entities(self):
        from inventario import read_inventory
        path = self.root / "bad.xml"
        path.write_text('<!DOCTYPE nmaprun [<!ENTITY x "y">]><nmaprun/>')
        self.assertRaises(ValueError, read_inventory, path)

    def test_real_http_exercise_cli(self):
        output = subprocess.check_output([sys.executable, "agente.py", "--exercicio-http", "--json"])
        report = json.loads(output)
        self.assertTrue(report["aprovado"])
        self.assertEqual(report["antes"], {"http": 200, "nosniff": False})
        self.assertEqual(report["depois"], {"http": 200, "nosniff": True})

    def test_sample_does_not_execute(self):
        import hashlib
        marker = self.root / "marker"
        sample = self.root / "example.txt"
        sample.write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
                          "from subprocess import run as launch\nlaunch(['PRIVATE'])\n")
        out = subprocess.check_output([sys.executable, "agente.py", "--amostra", str(sample), "--json"])
        report = json.loads(out)
        self.assertFalse(marker.exists())
        self.assertNotIn(b"PRIVATE", out)
        self.assertEqual(report["sha256"], hashlib.sha256(sample.read_bytes()).hexdigest())
        self.assertEqual(report["indicadores"], [{"linha": 4, "categoria": "processo", "chamada": "subprocess.run"}])

    def test_sample_invalid_records_hash(self):
        sample = self.root / "invalid"
        sample.write_bytes(b"if")
        result = subprocess.run([sys.executable, "agente.py", "--amostra", str(sample), "--json"],
                                capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["estado"], "inconclusivo")

    def test_sample_size_limit(self):
        from amostras import LIMIT, inspect_sample
        sample = self.root / "oversized"
        sample.write_bytes(b" " * (LIMIT + 1))
        self.assertRaises(ValueError, inspect_sample, sample)

    def test_local_ai_disables_proxy_and_redirect(self):
        from agente import local_model_opener, NoRedirect
        from urllib.request import ProxyHandler
        with patch.dict("os.environ", {"http_proxy": "http://127.0.0.1:9"}):
            opener = local_model_opener()
        self.assertFalse(any(isinstance(h, ProxyHandler) for h in opener.handlers))
        redirect = next(h for h in opener.handlers if isinstance(h, NoRedirect))
        self.assertIsNone(redirect.redirect_request(None, None, 302, "", {}, "http://example.invalid"))

    def test_local_ai_response_size_limit(self):
        with patch("agente.local_model_opener") as opener:
            opener.return_value.open.return_value = io.BytesIO(b"x" * 1_000_001)
            self.assertRaises(ValueError, explain, {"achados": []}, "local")

    def test_baseline_size_and_symlink_limits(self):
        from relatorios import BASELINE_LIMIT, read_baseline
        file = self.root / "base.json"
        file.write_bytes(b" " * (BASELINE_LIMIT + 1))
        self.assertRaises(ValueError, read_baseline, file)
        file.write_text('{"achados":[]}')
        link = self.root / "link.json"
        link.symlink_to(file)
        self.assertRaises(ValueError, read_baseline, link)
