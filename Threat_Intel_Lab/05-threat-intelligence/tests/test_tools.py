import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

generator = load('generate_fixtures')
auth = load('triage_auth')
iocs = load('check_iocs')
static = load('static_triage')

def event(time, action='authentication_failure', source='192.0.2.1', user='u', event_id='test'):
    return {'@timestamp':time, 'event':{'id':event_id,'action':action},'source':{'ip':source},'user':{'name':user}}

class AuthTests(unittest.TestCase):
    def test_fixture_count(self):
        self.assertEqual(len(generator.auth_events()), 15)
    def test_expected_source(self):
        alerts = auth.detect(generator.auth_events())
        self.assertEqual(len(alerts),1)
        self.assertEqual(alerts[0]['source_ip'],'192.0.2.10')
        self.assertEqual(alerts[0]['success_after_threshold']['event_id'],'auth-009')
    def test_negative_control(self):
        rows = [r for r in generator.auth_events() if r['source']['ip']=='192.0.2.20']
        self.assertEqual(auth.detect(rows),[])
    def test_out_of_order(self):
        self.assertEqual(auth.detect(generator.auth_events()), auth.detect(list(reversed(generator.auth_events()))))
    def test_expired_window(self):
        rows = [event(f'2026-01-01T09:{m:02}:00Z') for m in (0,6,12,18,24)]
        self.assertEqual(auth.detect(rows),[])
    def test_inclusive_boundary(self):
        rows = [event('2026-01-01T09:00:00Z'),event('2026-01-01T09:05:00Z')]
        self.assertEqual(len(auth.detect(rows,threshold=2)),1)
    def test_no_cross_user_mixing(self):
        rows=[event('2026-01-01T09:00:00Z',user=str(i)) for i in range(5)]
        self.assertEqual(auth.detect(rows),[])
    def test_late_success_not_correlated(self):
        rows=[event(f'2026-01-01T09:00:0{i}Z') for i in range(5)]
        rows.append(event('2026-01-01T09:11:00Z','authentication_success'))
        self.assertIsNone(auth.detect(rows)[0]['success_after_threshold'])
    def test_timezone_required(self):
        with self.assertRaises(ValueError):
            auth.parse_time('2026-01-01T09:00:00')
    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            auth.detect([],threshold=0)

class IOCTests(unittest.TestCase):
    def test_documentation_ip(self):
        self.assertTrue(iocs.check('ip-dst','192.0.2.44')['training_namespace'])
    def test_invalid_ip(self):
        self.assertFalse(iocs.check('ip-dst','999.1.1.1')['syntax_valid'])
    def test_training_domain(self):
        self.assertTrue(iocs.check('domain','training.invalid')['training_namespace'])
    def test_invalid_domain(self):
        self.assertFalse(iocs.check('domain','-bad.invalid')['syntax_valid'])
    def test_training_url(self):
        self.assertTrue(iocs.check('url','https://training.invalid/lab')['training_namespace'])
    def test_reject_url_credentials(self):
        self.assertFalse(iocs.check('url','https://user:pass@training.invalid/lab')['syntax_valid'])
    def test_unknown_type(self):
        self.assertFalse(iocs.check('unsupported','x')['syntax_valid'])
    def test_nontraining_namespace(self):
        self.assertFalse(iocs.check('ip-dst','127.0.0.1')['training_namespace'])

class StaticTests(unittest.TestCase):
    def test_known_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'sample.txt'; path.write_bytes(b'abc\x00hello world\n')
            result=static.triage(path)
            self.assertEqual(result['size_bytes'],16)
            self.assertEqual(result['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(result['ascii_strings'],['hello world'])
            self.assertFalse(result['executed'])
    def test_missing_file(self):
        with self.assertRaises(ValueError):
            static.triage(ROOT/'data'/'nonexistent.file')
    def test_real_benign_marker(self):
        result=static.triage(ROOT/'data'/'benign-analysis-sample.txt')
        self.assertTrue(any('BENIGN TRAINING FIXTURE' in s for s in result['ascii_strings']))

if __name__ == '__main__':
    unittest.main()
