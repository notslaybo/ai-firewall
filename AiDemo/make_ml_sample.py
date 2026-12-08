
import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path


def generate(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)
    fields = ['flow_id', 'timestamp', 'source_ip', 'destination_ip', 'source_port',
              'destination_port', 'protocol', 'bytes', 'packets', 'duration_ms',
              'session_id', 'scenario_label']
    for partition, sessions, day in [('train', 12, 1), ('validation', 4, 2), ('test', 4, 3)]:
        with (directory / (partition + '.csv')).open('w', newline='') as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for session in range(sessions):
                for window in range(10):
                    suspicious = partition != 'train' and window % 3 == 0
                    backup = not suspicious and window % 4 == 0
                    count = rng.randint(9, 18) if suspicious else rng.randint(6, 16)
                    if backup:
                        count = rng.randint(28, 45)
                    start = datetime(2026, 10, day, tzinfo=timezone.utc) + timedelta(minutes=(session * 10 + window) * 5)
                    for flow in range(count):
                        writer.writerow(dict(
                            flow_id=f'{partition}-{session}-{window}-{flow}',
                            timestamp=(start + timedelta(seconds=flow)).isoformat(),
                            source_ip='192.0.2.10', destination_ip=f'198.51.100.{flow + 1 if suspicious else 1}',
                            source_port=40000 + flow, destination_port=1000 + flow if suspicious else 443,
                            protocol='TCP', bytes=rng.randint(80, 250) if suspicious else rng.randint(3000, 6000) * (100 if backup else 1),
                            packets=rng.randint(1, 3) if suspicious else rng.randint(10, 30),
                            duration_ms=rng.randint(5, 30) if suspicious else rng.randint(500, 1500),
                            session_id=f'{partition}-session-{session}',
                            scenario_label='suspicious_scenario' if suspicious else 'benign'))


if __name__ == '__main__':
    generate(Path(__file__).resolve().parent / 'data' / 'ml_synthetic')
    print('Created synthetic train/validation/test CSVs. No network traffic generated.')
