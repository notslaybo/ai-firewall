
import argparse
import csv
import hashlib
import ipaddress
import json
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def timestamp(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None:
        raise ValueError('timestamp must include a timezone')
    return result.timestamp()


def iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


def windows(path):
    groups, seen = {}, {}
    with open(path, newline='') as source:
        reader = csv.DictReader(source)
        required = {'flow_id', 'timestamp', 'source_ip', 'destination_ip',
                    'source_port', 'destination_port', 'protocol', 'bytes',
                    'packets', 'duration_ms'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError('missing columns: ' + ', '.join(sorted(required - set(reader.fieldnames or []))))
        for number, row in enumerate(reader, 2):
            try:
                if not row['flow_id'].strip():
                    raise ValueError('flow_id cannot be empty')
                if row['flow_id'] in seen:
                    if seen[row['flow_id']] != row:
                        raise ValueError('conflicting duplicate flow_id')
                    continue
                start = int(timestamp(row['timestamp']) // 300) * 300
                src = str(ipaddress.ip_address(row['source_ip']))
                dst = str(ipaddress.ip_address(row['destination_ip']))
                protocol = row['protocol'].upper()
                if protocol not in ('TCP', 'UDP'):
                    raise ValueError('protocol must be TCP or UDP')
                for field in ('source_port', 'destination_port'):
                    port = int(row[field])
                    if not 0 <= port <= 65535:
                        raise ValueError('port out of range')
                counts = {field: int(row[field]) for field in ('bytes', 'packets')}
                duration = float(row['duration_ms'])
                if min(counts.values()) < 0 or duration < 0 or not math.isfinite(duration):
                    raise ValueError('counts and duration must be finite and nonnegative')
                seen[row['flow_id']] = row
                group = groups.setdefault((src, start), {
                    'source_ip': src, 'window_start': iso(start), 'flows': 0,
                    'bytes': 0, 'packets': 0, 'duration_total_ms': 0,
                    'destinations': set(), 'destination_ports': set(), 'scopes': {}})
                group['flows'] += 1
                for field, value in counts.items():
                    group[field] += value
                group['duration_total_ms'] += duration
                group['destinations'].add(dst)
                group['destination_ports'].add(int(row['destination_port']))
                                                                                      
                scope = (dst, protocol, int(row['destination_port']))
                group['scopes'][scope] = group['scopes'].get(scope, 0) + 1
            except (ValueError, TypeError, KeyError, AttributeError) as error:
                raise ValueError(f'row {number}: {error}') from error
    result = []
    for key in sorted(groups):
        group = groups[key]
        group['unique_destinations'] = len(group.pop('destinations'))
        group['unique_destination_ports'] = len(group.pop('destination_ports'))
        group['mean_duration_ms'] = group.pop('duration_total_ms') / group['flows']
        group['scopes'] = [dict(destination_ip=d, protocol=p, destination_port=n, flows=c)
                           for (d, p, n), c in sorted(group['scopes'].items())]
        result.append(group)
    return result


class Prototype:
    def __init__(self, path, now=None):
        self.now = now or (lambda: datetime.now(timezone.utc).timestamp())
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, evidence TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS rules(
                id TEXT PRIMARY KEY, alert_id TEXT NOT NULL, scope TEXT NOT NULL,
                duration INTEGER NOT NULL, state TEXT NOT NULL, actor TEXT,
                expires REAL);
            CREATE TABLE IF NOT EXISTS audit(
                id INTEGER PRIMARY KEY, time TEXT NOT NULL, action TEXT NOT NULL,
                object_id TEXT NOT NULL, detail TEXT NOT NULL);
        ''')

    def event(self, action, object_id, detail):
        self.db.execute('INSERT INTO audit(time,action,object_id,detail) VALUES(?,?,?,?)',
                        (iso(self.now()), action, object_id, detail))

    def replay(self, path, threshold=20, model=None):
        if threshold < 1:
            raise ValueError('threshold must be positive')
        data = windows(path)                                                   
        if model:
            from ml import Detector
            scored = Detector(model).score(data)
        else:
            scored = [None] * len(data)
        report = []
        with self.db:
            for window, result in zip(data, scored):
                window['detector'] = 'connection-threshold-v1'
                window['threshold'] = threshold
                window['alert'] = window['flows'] > threshold
                window['reason'] = f"{window['flows']} flows in five minutes; threshold is {threshold}"
                if result is not None:
                    window.update(result)
                if window['alert']:
                    encoded = json.dumps(window, sort_keys=True)
                    alert_id = hashlib.sha256(encoded.encode()).hexdigest()[:16]
                    cursor = self.db.execute('INSERT OR IGNORE INTO alerts VALUES(?,?)', (alert_id, encoded))
                    if cursor.rowcount:
                        self.event('alert_created', alert_id, window['reason'])
                    window['alert_id'] = alert_id
                report.append(window)
        return report

    def reconcile(self):
        with self.db:
            rows = self.db.execute("SELECT id FROM rules WHERE state='active' AND expires<=?", (self.now(),)).fetchall()
            for row in rows:
                self.db.execute("UPDATE rules SET state='expired' WHERE id=?", (row['id'],))
                self.event('simulated_expiry', row['id'], 'Removed from simulated active rules')

    def propose(self, alert_id, index, duration, request_id):
        if not request_id.strip():
            raise ValueError('request ID cannot be empty')
        if not 1 <= duration <= 3600:
            raise ValueError('duration must be 1–3600 seconds')
        row = self.db.execute('SELECT evidence FROM alerts WHERE id=?', (alert_id,)).fetchone()
        if row is None:
            raise ValueError('unknown alert')
        evidence = json.loads(row['evidence'])
        if not 0 <= index < len(evidence['scopes']):
            raise ValueError('scope index out of range')
        scope = dict(evidence['scopes'][index])
        scope.pop('flows')
        scope.update(source_ip=evidence['source_ip'], source_port='any', direction='source-to-destination')
        encoded = json.dumps(scope, sort_keys=True)
        with self.db:
            existing = self.db.execute('SELECT * FROM rules WHERE id=?', (request_id,)).fetchone()
            if existing:
                if (existing['alert_id'], existing['scope'], existing['duration']) != (alert_id, encoded, duration):
                    raise ValueError('request ID already used with different parameters')
                return dict(existing)
            self.db.execute('INSERT INTO rules VALUES(?,?,?,?,?,?,?)',
                            (request_id, alert_id, encoded, duration, 'proposed', None, None))
            self.event('proposed', request_id, encoded)
        return self.rule(request_id)

    def rule(self, request_id):
        row = self.db.execute('SELECT * FROM rules WHERE id=?', (request_id,)).fetchone()
        if row is None:
            raise ValueError('unknown request ID')
        return dict(row)

    def decide(self, request_id, action, actor):
        if not actor.strip():
            raise ValueError('reviewer name cannot be empty')
        self.reconcile()
        target, allowed = {'approve': ('active', 'proposed'),
                           'reject': ('rejected', 'proposed'),
                           'undo': ('reversed', 'active')}[action]
        with self.db:
                                                                                    
            self.db.execute('BEGIN IMMEDIATE')
            row = self.rule(request_id)
            if row['state'] == target:
                return row
            if row['state'] != allowed:
                raise ValueError(f"cannot {action} a {row['state']} request")
            expires = self.now() + row['duration'] if action == 'approve' else row['expires']
            self.db.execute('UPDATE rules SET state=?,actor=?,expires=? WHERE id=?',
                            (target, actor, expires, request_id))
            self.event('simulated_' + action, request_id, actor)
        return self.rule(request_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', default=str(ROOT / 'prototype.sqlite3'))
    commands = parser.add_subparsers(dest='command', required=True)
    replay = commands.add_parser('replay')
    replay.add_argument('csv')
    replay.add_argument('--threshold', type=int, default=20)
    replay.add_argument('--model', help='Trusted locally trained joblib model; omit for threshold detector')
    training = commands.add_parser('train')
    training.add_argument('training_csv')
    training.add_argument('validation_csv')
    training.add_argument('--model', required=True)
    evaluation = commands.add_parser('evaluate')
    evaluation.add_argument('test_csv')
    evaluation.add_argument('--model', required=True)
    for name in ('alerts', 'rules', 'audit', 'cleanup'):
        commands.add_parser(name)
    proposal = commands.add_parser('propose')
    proposal.add_argument('alert_id')
    proposal.add_argument('--scope-index', type=int, default=0)
    proposal.add_argument('--duration', type=int, default=60)
    proposal.add_argument('--request-id', required=True)
    for name in ('approve', 'reject', 'undo'):
        command = commands.add_parser(name)
        command.add_argument('request_id')
        command.add_argument('--actor', required=True)
    args = parser.parse_args()
    try:
        if args.command in ('train', 'evaluate'):
            from ml import train, evaluate
            output = (train(args.training_csv, args.validation_csv, args.model)
                      if args.command == 'train' else evaluate(args.test_csv, args.model))
            print(json.dumps(output, indent=2))
            return
        app = Prototype(args.db)
        app.reconcile()
        if args.command == 'replay':
            output = app.replay(args.csv, args.threshold, args.model)
        elif args.command == 'propose':
            output = app.propose(args.alert_id, args.scope_index, args.duration, args.request_id)
        elif args.command in ('approve', 'reject', 'undo'):
            output = app.decide(args.request_id, args.command, args.actor)
        elif args.command == 'cleanup':
            output = {'mode': 'simulation', 'message': 'Expired simulated rules reconciled'}
        else:
            output = [dict(row) for row in app.db.execute('SELECT * FROM ' + args.command + ' ORDER BY id')]
        print(json.dumps({'mode': 'simulation', 'result': output}, indent=2))
    except ImportError:
        parser.exit(2, 'ML dependencies missing. Run: python3 -m pip install -r requirements.txt\n')
    except (ValueError, OSError, sqlite3.Error) as error:
        parser.exit(2, f'Error: {error}\n')


if __name__ == '__main__':
    main()
