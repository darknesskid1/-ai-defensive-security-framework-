"""Smoke tests for the documented synthetic community examples."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent


class DemoTests(unittest.TestCase):
    def cli(self, *args):
        result = subprocess.run(
            [sys.executable, str(ROOT / "agente.py"), *args],
            cwd=ROOT, capture_output=True, text=True, check=True, timeout=20,
        )
        return json.loads(result.stdout)

    def test_source_review_and_sarif(self):
        review = self.cli("examples", "--json")
        self.assertEqual(review["analisados"], 1)
        self.assertEqual(len(review["achados"]), 1)
        self.assertEqual(review["achados"][0]["state"], "suspeito")
        sarif = self.cli("examples", "--sarif")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_synthetic_inventory(self):
        report = self.cli("--nmap-xml", "examples/inventory.xml", "--json")
        self.assertTrue(report["coleta_concluida"])
        self.assertEqual(report["hosts"], 1)
        self.assertEqual(report["portas"][0]["enderecos"], ["127.0.0.1"])

    def test_loopback_exercise(self):
        report = self.cli("--exercicio-http", "--json")
        self.assertTrue(report["aprovado"])
        self.assertFalse(report["antes"]["nosniff"])
        self.assertTrue(report["depois"]["nosniff"])
