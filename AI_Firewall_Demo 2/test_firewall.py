import tempfile
import unittest
from pathlib import Path
from firewall import Prototype, windows
from make_sample import generate


class PrototypeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.csv = self.path / 'flows.csv'
        generate(self.csv)
        self.clock = [1000.0]
        self.app = Prototype(self.path / 'db', lambda: self.clock[0])
        self.addCleanup(self.app.db.close)

    def proposal(self):
        alerts = [w for w in self.app.replay(self.csv, 20) if w['alert']]
        return self.app.propose(alerts[-1]['alert_id'], 0, 60, 'test-request')

    def test_replay_and_idempotency(self):
        first = self.app.replay(self.csv, 20)
        self.assertEqual(first, self.app.replay(self.csv, 20))
        self.assertEqual([w['flows'] for w in first], [8, 30, 55])
        self.assertEqual(self.app.db.execute('SELECT count(*) FROM alerts').fetchone()[0], 2)
        self.assertEqual(self.app.db.execute('SELECT count(*) FROM audit').fetchone()[0], 2)

    def test_proposal_never_activates_without_approval(self):
        rule = self.proposal()
        self.assertEqual(rule['state'], 'proposed')
        self.assertIsNone(rule['expires'])
        with self.assertRaises(ValueError):
            self.app.decide(rule['id'], 'approve', '')
        self.app.decide(rule['id'], 'reject', 'reviewer')
        with self.assertRaises(ValueError):
            self.app.decide(rule['id'], 'approve', 'reviewer')

    def test_approve_retry_and_undo(self):
        rule = self.proposal()
        active = self.app.decide(rule['id'], 'approve', 'reviewer')
        self.clock[0] += 10
        self.assertEqual(active, self.app.decide(rule['id'], 'approve', 'reviewer'))
        self.assertEqual(active['scope'], rule['scope'])
        self.assertEqual(self.app.decide(rule['id'], 'undo', 'reviewer')['state'], 'reversed')

    def test_expiry_survives_restart(self):
        rule = self.proposal()
        self.app.decide(rule['id'], 'approve', 'reviewer')
        self.clock[0] += 60
        second = Prototype(self.path / 'db', lambda: self.clock[0])
        self.addCleanup(second.db.close)
        second.reconcile()
        self.assertEqual(second.rule(rule['id'])['state'], 'expired')

    def test_idempotency_conflict(self):
        rule = self.proposal()
        self.assertEqual(rule, self.app.propose(rule['alert_id'], 0, 60, rule['id']))
        with self.assertRaises(ValueError):
            self.app.propose(rule['alert_id'], 0, 61, rule['id'])

    def test_invalid_input_writes_no_alerts(self):
        with self.csv.open('a') as output:
            output.write('bad,not-a-time,x,x,1,2,TCP,0,0,0,unknown\n')
        with self.assertRaisesRegex(ValueError, 'row'):
            self.app.replay(self.csv, 20)
        self.assertEqual(self.app.db.execute('SELECT count(*) FROM alerts').fetchone()[0], 0)

    def test_window_boundaries_and_duplicate(self):
        self.csv.write_text('flow_id,timestamp,source_ip,destination_ip,source_port,destination_port,protocol,bytes,packets,duration_ms\n'
                            'a,2026-10-02T12:04:59Z,192.0.2.1,198.51.100.1,123,443,TCP,10,1,1\n'
                            'a,2026-10-02T12:04:59Z,192.0.2.1,198.51.100.1,123,443,TCP,10,1,1\n'
                            'b,2026-10-02T12:05:00Z,192.0.2.1,198.51.100.1,123,443,TCP,10,1,1\n')
        self.assertEqual([w['flows'] for w in windows(self.csv)], [1, 1])


if __name__ == '__main__':
    unittest.main()
