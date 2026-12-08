
import json
import tempfile
from pathlib import Path
from make_ml_sample import generate


def main():
    try:
        from ml import train, evaluate
    except ImportError:
        raise SystemExit('Install ML dependencies first: python3 -m pip install -r requirements.txt')
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        generate(root)
        model = root / 'model.joblib'
        print('TEAM DOWN SOUTH — ISOLATION FOREST DEMONSTRATION')
        print('Synthetic data only. All firewall actions remain simulated.\n')
        training = train(root / 'train.csv', root / 'validation.csv', model)
        print(f"Trained on {training['training_windows']} benign windows; calibrated on {training['validation_windows']} separate windows.")
        report = evaluate(root / 'test.csv', model)
        print(json.dumps(report, indent=2))
        from firewall import Prototype
        clock = [1790942400.0]
        app = Prototype(':memory:', lambda: clock[0])
        alerts = [r for r in app.replay(root / 'test.csv', model=model) if r['alert']]
        print(f'\n{len(alerts)} model alerts entered the existing review workflow; no rules created.')
        if alerts:
            print('Example:', alerts[0]['reason'])
            rule = app.propose(alerts[0]['alert_id'], 0, 60, 'ml-demo-undo')
            print('Before approval:', rule['state'])
            print('After approval:', app.decide(rule['id'], 'approve', 'demo-reviewer')['state'])
            print('After undo:', app.decide(rule['id'], 'undo', 'demo-reviewer')['state'])
            expiry = app.propose(alerts[0]['alert_id'], 0, 60, 'ml-demo-expiry')
            app.decide(expiry['id'], 'approve', 'demo-reviewer')
            clock[0] += 60
            app.reconcile()
            print('After advancing the demo clock 60 seconds:', app.rule(expiry['id'])['state'])
        print('All decisions above were scripted; all rules are simulated.')
        app.db.close()


if __name__ == '__main__':
    main()
