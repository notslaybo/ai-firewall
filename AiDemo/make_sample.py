
import csv
from pathlib import Path


def generate(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='') as output:
        writer = csv.writer(output)
        writer.writerow(['flow_id', 'timestamp', 'source_ip', 'destination_ip',
                         'source_port', 'destination_port', 'protocol', 'bytes',
                         'packets', 'duration_ms', 'scenario_label'])
        for scenario, count, src, dst, port, size in [
            ('normal', 8, '192.0.2.10', '198.51.100.10', 443, 4000),
            ('benign_backup', 30, '192.0.2.20', '198.51.100.20', 443, 500000),
            ('suspicious_scenario', 55, '192.0.2.30', '203.0.113.30', 22, 180)]:
            for index in range(count):
                writer.writerow([f'{scenario}-{index}', f'2026-10-02T12:00:{index:02d}Z',
                                 src, dst, 40000 + index, port, 'TCP', size,
                                 10, 1000, scenario])


if __name__ == '__main__':
    generate(Path(__file__).resolve().parent / 'data' / 'sample_flows.csv')
    print('Created data/sample_flows.csv (synthetic; no traffic sent)')
