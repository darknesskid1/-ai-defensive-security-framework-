import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch
from urllib.error import HTTPError, URLError

from downloads import inspect_download, lookup_virustotal, model_summary


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def fixture(self, folder, name, data):
        path = self.root / folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_same_name_different_hash(self):
        first = self.fixture('a', 'download.zip', b'PK\x05\x06' + bytes(18))
        second = self.fixture('b', 'download.zip', b'%PDF-1.4\nsynthetic')
        expected = hashlib.sha256(first.read_bytes()).hexdigest()
        with patch('downloads.lookup_virustotal') as network:
            a = inspect_download(first, expected, 'manifesto sintético')
            b = inspect_download(second, expected, 'manifesto sintético')
        network.assert_not_called()
        self.assertEqual(a['referencia']['estado'], 'corresponde')
        self.assertEqual(b['referencia']['estado'], 'diverge')
        self.assertEqual(b['formato']['detectado'], 'pdf')
        self.assertTrue(b['formato']['extensao_diverge'])
        self.assertEqual(a['reputacao']['estado'], 'nao_consultado')

    def test_unknown_and_limits(self):
        f = self.fixture('a', 'arquivo.exe', b'plain synthetic bytes')
        report = inspect_download(f)
        self.assertEqual(report['referencia']['estado'], 'sem_referencia')
        self.assertEqual(report['assinatura']['estado'], 'nao_verificada')
        self.assertIsNone(report['formato']['extensao_diverge'])
        with self.assertRaises(ValueError):
            inspect_download(f, 'not a digest')
        with self.assertRaises(ValueError):
            inspect_download(f, limit=8)
        link = self.root / 'link'
        link.symlink_to(f)
        with self.assertRaises(ValueError):
            inspect_download(link)

    def test_reputation_states(self):
        sha = 'a'*64
        opener = Mock()
        for code, state in [(404, 'sem_registro'), (429, 'indisponivel'), (401, 'indisponivel')]:
            opener.open.side_effect = HTTPError('https://example.test', code, '', {}, None)
            self.assertEqual(lookup_virustotal(sha, 'test', opener)['estado'], state)
        opener.open.side_effect = URLError('offline')
        self.assertEqual(lookup_virustotal(sha, 'test', opener)['estado'], 'indisponivel')
        self.assertEqual(lookup_virustotal(sha, '', opener)['motivo'], 'chave_ausente')

    def test_reputation_only_hash_and_bounded_fields(self):
        sha = 'b'*64
        opener = Mock()
        opener.open.return_value = MagicMock()
        stream = opener.open.return_value.__enter__.return_value
        stream.read.return_value = json.dumps({'data': {'id': sha, 'attributes': {
            'sha256': sha, 'last_analysis_stats': {'malicious': 0, 'harmless': 3},
            'last_analysis_date': 1700000000, 'meaningful_name': 'do not expose'}}}).encode()
        r = lookup_virustotal(sha, 'test-key', opener)
        self.assertEqual(r['estado'], 'registro_encontrado')
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, 'https://www.virustotal.com/api/v3/files/' + sha)
        self.assertEqual(req.get_method(), 'GET')
        self.assertIsNone(req.data)
        self.assertEqual(req.get_header('X-apikey'), 'test-key')
        self.assertNotIn('test-key', str(r))
        self.assertNotIn('do not expose', str(r))
        stream.read.return_value = b'not-json'
        self.assertEqual(lookup_virustotal(sha, 'test-key', opener)['estado'], 'indisponivel')

    def test_explanation_receives_no_identifiers(self):
        f = self.fixture('private', 'private-name.pdf', b'%PDF-1.4\nsynthetic')
        r = inspect_download(f, 'a'*64, 'https://private.example/')
        p = model_summary(r)
        self.assertNotIn(r['sha256'], p)
        self.assertNotIn('private', p)
        self.assertIn('diverge', p)

    def test_cli(self):
        f = self.fixture('a', 'document.pdf', b'%PDF-1.4\nsynthetic')
        result = subprocess.run([sys.executable, 'agente.py', '--download', str(f), '--json'],
                                capture_output=True, text=True, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report['formato']['detectado'], 'pdf')
        self.assertEqual(report['reputacao']['estado'], 'nao_consultado')
        plain = subprocess.check_output([sys.executable, 'agente.py', '--download', str(f)], text=True)
        self.assertIn('SHA-256:', plain)
        self.assertIn('nao_consultado', plain)


if __name__ == '__main__':
    unittest.main()
