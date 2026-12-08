



import csv
import hashlib
import ipaddress
import json
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from firewall import windows, timestamp, iso

FEATURES = ('flows', 'bytes', 'packets', 'mean_duration_ms',
            'unique_destinations', 'unique_destination_ports')
FORMAT = 'adaptive-firewall-iforest-v1'


def matrix(records):
    values = np.array([[row[name] for name in FEATURES] for row in records], dtype=float)
    if values.ndim != 2 or values.shape[1] != len(FEATURES) or not np.isfinite(values).all() or (values < 0).any():
        raise ValueError('features must be finite, nonnegative, and nonempty')
    return np.log1p(values)


def dataset(path):
    records = windows(path)
    if not records:
        raise ValueError('dataset is empty')
    annotations = {}
    with open(path, newline='') as source:
        for row in csv.DictReader(source):
            session = row.get('session_id', '').strip()
            label = row.get('scenario_label', '')
            if not session or label not in ('benign', 'suspicious_scenario'):
                raise ValueError('training/evaluation requires session_id and benign or suspicious_scenario labels')
            key = (str(ipaddress.ip_address(row['source_ip'])), iso(int(timestamp(row['timestamp']) // 300) * 300))
            if key in annotations and annotations[key] != (session, label):
                raise ValueError('each source/window must have exactly one session and label')
            annotations[key] = (session, label)
    for record in records:
        record['session_id'], record['scenario_label'] = annotations[(record['source_ip'], record['window_start'])]
    return records


def provenance(records):
    return {'sessions': sorted({r['session_id'] for r in records}),
            'start': min(timestamp(r['window_start']) for r in records),
            'end': max(timestamp(r['window_start']) for r in records) + 300,
            'windows': len(records)}


def require_later(previous, records):
    current = provenance(records)
    if set(previous['sessions']) & set(current['sessions']):
        raise ValueError('sessions overlap across dataset partitions')
    if current['start'] < previous['end']:
        raise ValueError('dataset partitions must be chronological and have no overlapping windows')


def metrics(labels, predictions):
    tp = sum(y and p for y, p in zip(labels, predictions))
    fp = sum(not y and p for y, p in zip(labels, predictions))
    fn = sum(y and not p for y, p in zip(labels, predictions))
    tn = sum(not y and not p for y, p in zip(labels, predictions))
    return {'tp': int(tp), 'fp': int(fp), 'fn': int(fn), 'tn': int(tn),
            'precision': tp / (tp + fp) if tp + fp else 0.0,
            'recall': tp / (tp + fn) if tp + fn else 0.0,
            'f1': 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
            'false_positive_rate': fp / (fp + tn) if fp + tn else None,
                                                                                            
            'false_alerts_per_benign_source_hour': fp / ((fp + tn) / 12) if fp + tn else None}


def choose_threshold(scores, labels):
    candidates = [float(np.nextafter(min(scores), -np.inf))] + sorted(set(float(s) for s in scores))
                                                                                   
    def rank(value):
        result = metrics(labels, [s > value for s in scores])
        return result['f1'], -result['fp'], value
    return max(candidates, key=rank)


def train(training_path, validation_path, output):
    training, validation = dataset(training_path), dataset(validation_path)
    if len(training) < 30 or any(r['scenario_label'] != 'benign' for r in training):
        raise ValueError('training requires at least 30 reviewed benign windows only')
    if {r['scenario_label'] for r in validation} != {'benign', 'suspicious_scenario'}:
        raise ValueError('validation requires both benign and suspicious scenario windows')
    require_later(provenance(training), validation)
    estimator = IsolationForest(n_estimators=200, max_samples='auto', contamination='auto', random_state=42, n_jobs=1)
    estimator.fit(matrix(training))
    scores = -estimator.score_samples(matrix(validation))
    labels = [r['scenario_label'] == 'suspicious_scenario' for r in validation]
    threshold = choose_threshold(scores, labels)
    counts = [r['flows'] for r in validation]
    baseline_threshold = choose_threshold(counts, labels)
    used = provenance(training + validation)
    payload = {'format': FORMAT, 'sklearn_version': sklearn.__version__, 'features': FEATURES,
               'threshold': threshold, 'baseline_threshold': baseline_threshold, 'used': used,
               'training': provenance(training), 'validation': provenance(validation),
               'training_sha256': hashlib.sha256(Path(training_path).read_bytes()).hexdigest(),
               'validation_sha256': hashlib.sha256(Path(validation_path).read_bytes()).hexdigest(),
               'baseline': {f: {'median': float(np.median([r[f] for r in training])),
                                 'min': min(r[f] for r in training), 'max': max(r[f] for r in training)} for f in FEATURES}}
    payload['model_id'] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]
    payload['estimator'] = estimator
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(payload, output)
    return {'model_id': payload['model_id'], 'training_windows': len(training),
            'validation_windows': len(validation), 'anomaly_threshold': threshold,
            'baseline_connection_threshold': baseline_threshold,
            'validation': {'isolation_forest': metrics(labels, [s > threshold for s in scores]),
                           'tuned_threshold': metrics(labels, [s > baseline_threshold for s in counts])}}


class Detector:
    def __init__(self, path):
                                                                                   
        self.bundle = joblib.load(path)
        if self.bundle.get('format') != FORMAT or tuple(self.bundle.get('features', ())) != FEATURES:
            raise ValueError('incompatible model format or feature schema')
        if self.bundle['sklearn_version'] != sklearn.__version__:
            raise ValueError('model scikit-learn version differs; retrain with this environment')

    def score(self, records):
        if not records:
            return []
        scores = -self.bundle['estimator'].score_samples(matrix(records))
        results = []
        for record, score in zip(records, scores):
            comparisons = {name: {'observed': record[name], **self.bundle['baseline'][name]} for name in FEATURES}
            results.append({'detector': FORMAT, 'model_id': self.bundle['model_id'],
                            'anomaly_score': float(score), 'threshold': self.bundle['threshold'],
                            'alert': bool(score > self.bundle['threshold']),
                            'reason': f"Anomaly score {score:.4f}; validation threshold {self.bundle['threshold']:.4f}. Higher means more unusual, not an attack probability.",
                            'baseline_comparison': comparisons})
        return results


def evaluate(path, model):
    detector = Detector(model)
    records = dataset(path)
    require_later(detector.bundle['used'], records)
    labels = [r['scenario_label'] == 'suspicious_scenario' for r in records]
    if len(set(labels)) != 2:
        raise ValueError('evaluation requires both benign and suspicious scenario windows')
    predictions = detector.score(records)
    return {'model_id': detector.bundle['model_id'], 'test': provenance(records),
            'test_sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            'unit': 'one alert per source per five-minute window',
            'isolation_forest': metrics(labels, [p['alert'] for p in predictions]),
            'tuned_threshold': metrics(labels, [r['flows'] > detector.bundle['baseline_threshold'] for r in records]),
            'original_threshold_20': metrics(labels, [r['flows'] > 20 for r in records]),
            'note': 'Labels describe supplied scenarios; synthetic results do not establish real-world detection accuracy.'}
