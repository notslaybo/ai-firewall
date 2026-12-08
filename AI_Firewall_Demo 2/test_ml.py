import csv
import tempfile
import unittest
from pathlib import Path
from firewall import Prototype
from make_ml_sample import generate
from ml import Detector, dataset, evaluate, matrix, metrics, train


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        generate(cls.root)
        cls.model = cls.root / 'model.joblib'
        cls.summary = train(cls.root / 'train.csv', cls.root / 'validation.csv', cls.model)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def altered(self, name, transform):
        with (self.root / name).open(newline='') as source:
            reader = csv.DictReader(source)
            fields = reader.fieldnames
            rows = list(reader)
        for row in rows:
            transform(row)
        path = self.root / 'altered.csv'
        with path.open('w', newline='') as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        return path

    def test_no_label_or_identity_in_features(self):
        records = dataset(self.root / 'test.csv')
        before = matrix(records)
        for row in records:
            row.update(source_ip='changed', scenario_label='changed', session_id='changed')
        self.assertTrue((before == matrix(records)).all())

    def test_held_out_metrics_and_frozen_model(self):
        before = self.model.read_bytes()
        report = evaluate(self.root / 'test.csv', self.model)
        self.assertEqual(report['test']['windows'], 40)
        self.assertEqual(sum(report['isolation_forest'][k] for k in ('tp', 'tn', 'fp', 'fn')), 40)
        self.assertEqual(before, self.model.read_bytes())

    def test_training_data_rejected_as_test(self):
        with self.assertRaisesRegex(ValueError, 'overlap'):
            evaluate(self.root / 'train.csv', self.model)

    def test_session_overlap_rejected_even_with_later_times(self):
        path = self.altered('test.csv', lambda r: r.update(session_id='train-session-0'))
        with self.assertRaisesRegex(ValueError, 'sessions overlap'):
            evaluate(path, self.model)

    def test_time_overlap_rejected_with_new_sessions(self):
        path = self.altered('test.csv', lambda r: r.update(timestamp=r['timestamp'].replace('10-03', '10-01')))
        with self.assertRaisesRegex(ValueError, 'chronological'):
            evaluate(path, self.model)

    def test_suspicious_training_rejected(self):
        path = self.altered('train.csv', lambda r: r.update(scenario_label='suspicious_scenario'))
        with self.assertRaisesRegex(ValueError, 'benign'):
            train(path, self.root / 'validation.csv', self.root / 'bad.joblib')

    def test_reload_scores_and_replay_are_stable(self):
        records = dataset(self.root / 'test.csv')
        self.assertEqual(Detector(self.model).score(records), Detector(self.model).score(records))
        app = Prototype(':memory:')
        self.addCleanup(app.db.close)
        first = app.replay(self.root / 'test.csv', model=self.model)
        self.assertEqual(first, app.replay(self.root / 'test.csv', model=self.model))
        self.assertTrue(any(r['alert'] for r in first))
        self.assertEqual(app.db.execute('SELECT count(*) FROM rules').fetchone()[0], 0)
        alert = next(r for r in first if r['alert'])
        self.assertEqual(app.propose(alert['alert_id'], 0, 60, 'ml-review')['state'], 'proposed')

    def test_metrics_known_outcomes(self):
        result = metrics([True, True, False, False], [True, False, True, False])
        self.assertEqual([result[k] for k in ('tp', 'fp', 'fn', 'tn')], [1, 1, 1, 1])
        self.assertEqual(result['f1'], 0.5)


if __name__ == '__main__':
    unittest.main()
