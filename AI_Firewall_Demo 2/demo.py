
import tempfile
from pathlib import Path
from firewall import Prototype
from make_sample import generate


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        generate(root / 'flows.csv')
        clock = [1790942400.0]
        app = Prototype(root / 'demo.sqlite3', lambda: clock[0])
        print('TEAM DOWN SOUTH — OFFLINE FIREWALL SIMULATION\n')
        report = app.replay(root / 'flows.csv', 20)
        for window in report:
            print(f"{'REVIEW' if window['alert'] else 'NORMAL'} {window['source_ip']}: {window['reason']}")
        print('\nThe backup spike also alerts: unusual does not mean malicious.')
        suspicious = report[-1]
        rule = app.propose(suspicious['alert_id'], 0, 60, 'demo-undo')
        print(f"\nProposed scope: {rule['scope']}")
        print('Before scripted approval:', rule['state'])
        print('Scripted reviewer approval:', app.decide(rule['id'], 'approve', 'demo-reviewer')['state'])
        print('Scripted undo:', app.decide(rule['id'], 'undo', 'demo-reviewer')['state'])
        expiry = app.propose(suspicious['alert_id'], 0, 60, 'demo-expiry')
        app.decide(expiry['id'], 'approve', 'demo-reviewer')
        clock[0] += 60
        app.reconcile()
        print('After advancing the demo clock 60 seconds:', app.rule(expiry['id'])['state'])
        print('\nNo packets sent or blocked. Decisions and rules were simulated.')
        app.db.close()


if __name__ == '__main__':
    main()
