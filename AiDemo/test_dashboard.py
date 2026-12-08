import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from http.server import HTTPServer
from dashboard import make_handler, prepare
from firewall import Prototype


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.database = Path(cls.temp.name) / 'dashboard.sqlite3'
        cls.report = prepare(cls.temp.name)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        app = Prototype(self.database)
        app.db.execute('DELETE FROM rules')
        app.db.commit()
        app.db.close()
        self.server = HTTPServer(('127.0.0.1', 0), make_handler(self.database, self.report, 'test-token'))
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()

    def request(self, method, path, body=None, token='test-token', origin=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port)
        headers = {'X-Demo-Token': token, 'Content-Type': 'application/json'}
        if origin:
            headers['Origin'] = origin
        connection.request(method, path, json.dumps(body) if body else None, headers)
        response = connection.getresponse()
        data = response.read().decode()
        status = response.status
        connection.close()
        return status, json.loads(data) if path.startswith('/api/') else data

    def test_ml_alert_approval_undo_rejection_and_expiry(self):
        status, state = self.request('GET', '/api/state')
        self.assertEqual(status, 200)
        self.assertEqual(len(state['alerts']), 16)
        alert = state['alerts'][0]
        body = dict(action='approve', actor='Presenter', alert_id=alert['id'], scope_index=0, duration=60, request_id='approved')
        self.assertEqual(self.request('POST', '/api/decision', body)[1]['state'], 'active')
        self.assertEqual(self.request('POST', '/api/decision', body)[1]['state'], 'active')
        body['action'] = 'undo'
        self.assertEqual(self.request('POST', '/api/decision', body)[1]['state'], 'reversed')
        body.update(action='reject', alert_id=state['alerts'][1]['id'], request_id='rejected')
        self.assertEqual(self.request('POST', '/api/decision', body)[1]['state'], 'rejected')
        body.update(action='approve', request_id='expiry', alert_id=state['alerts'][2]['id'])
        self.assertEqual(self.request('POST', '/api/decision', body)[1]['state'], 'active')
        app = Prototype(self.database)
        app.db.execute("UPDATE rules SET expires=0 WHERE id='expiry'")
        app.db.commit()
        app.db.close()
        state = self.request('GET', '/api/state')[1]
        self.assertEqual(next(r for r in state['rules'] if r['id'] == 'expiry')['state'], 'expired')
        self.assertTrue(any(e['action'] == 'simulated_expiry' for e in state['audit']))

    def test_invalid_and_cross_origin_decisions_cannot_activate(self):
        alert = self.request('GET', '/api/state')[1]['alerts'][0]
        body = dict(action='approve', actor='Presenter', alert_id=alert['id'], duration=60, request_id='bad')
        self.assertEqual(self.request('POST', '/api/decision', body, token='wrong')[0], 403)
        self.assertEqual(self.request('POST', '/api/decision', body, origin='https://example.com')[0], 403)
        body['actor'] = ''
        self.assertEqual(self.request('POST', '/api/decision', body)[0], 400)
        body.update(actor='Presenter', scope_index=999)
        self.assertEqual(self.request('POST', '/api/decision', body)[0], 400)
        self.assertEqual(self.request('GET', '/api/state')[1]['rules'], [])

    def test_dashboard_assets_and_missing_route(self):
        for route in ('/', '/dashboard.js', '/dashboard.css'):
            self.assertEqual(self.request('GET', route)[0], 200)
        self.assertEqual(self.request('GET', '/api/missing')[0], 404)


if __name__ == '__main__':
    unittest.main()
