import http.client
import json
import secrets
import tempfile
import threading
import time
import unittest
from pathlib import Path
from http.server import HTTPServer
from admin_auth import AdminAuth
from dashboard import make_handler, prepare


class AccountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = tempfile.TemporaryDirectory()
        cls.report = prepare(cls.data.name)
        cls.database = Path(cls.data.name) / 'dashboard.sqlite3'

    @classmethod
    def tearDownClass(cls):
        cls.data.cleanup()

    def setUp(self):
        self.accounts = tempfile.TemporaryDirectory()
        self.addCleanup(self.accounts.cleanup)
        self.auth = AdminAuth(self.accounts.name)
        self.password = secrets.token_urlsafe(20)
        self.server = HTTPServer(('127.0.0.1', 0), make_handler(self.database, self.report, 'csrf-test', self.auth, True))
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()

    def request(self, path, body=None, cookie='', csrf='csrf-test', origin=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port)
        headers = {'Content-Type':'application/json','X-Demo-Token':csrf,'Cookie':cookie}
        if origin: headers['Origin'] = origin
        connection.request('GET' if body is None else 'POST', path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        result = (response.status, json.loads(response.read()), response.getheader('Set-Cookie'))
        connection.close()
        return result

    def setup_admin(self):
        status, _, cookie = self.request('/api/setup', dict(username='owner', password=self.password))
        self.assertEqual(status, 200)
        return cookie.split(';')[0]

    def test_setup_password_hash_and_persisted_login(self):
        self.assertTrue(self.request('/api/session')[1]['setup_required'])
        self.assertEqual(self.request('/api/state')[0], 401)
        self.assertEqual(self.request('/api/setup', dict(username='owner',password='short'))[0], 400)
        cookie = self.setup_admin()
        saved = self.auth.path.read_text()
        self.assertNotIn(self.password, saved)
        self.assertEqual(self.auth.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.request('/api/state', cookie=cookie)[0], 200)
        self.assertEqual(self.request('/api/session', cookie=cookie)[1]['role'], 'admin')
        self.assertEqual(self.request('/api/setup', dict(username='intruder',password=self.password))[0], 400)
        self.assertEqual(self.request('/api/logout', {}, cookie)[0], 200)
        self.assertEqual(self.request('/api/state', cookie=cookie)[0], 401)
        reopened = AdminAuth(self.accounts.name)
        token = reopened.login('owner', self.password)
        self.assertEqual(reopened.user(token), 'owner')
        self.assertEqual(reopened.accounts(), [dict(username='owner',role='admin')])

    def test_admin_can_create_accounts_reviewer_cannot_and_actor_is_bound(self):
        cookie = self.setup_admin()
        for username, role in [('analyst','reviewer'),('second-admin','admin')]:
            response = self.request('/api/accounts',dict(username=username,password=self.password,role=role),cookie)
            self.assertEqual(response[0], 200)
        self.assertEqual(self.request('/api/accounts',dict(username='ANALYST',password=self.password,role='admin'),cookie)[0],400)
        self.assertEqual(self.request('/api/accounts')[0],403)
        status, _, login_cookie = self.request('/api/login',dict(username='analyst',password=self.password))
        self.assertEqual(status,200)
        reviewer = login_cookie.split(';')[0]
        self.assertEqual(self.request('/api/accounts',cookie=reviewer)[0],403)
        self.assertEqual(self.request('/api/accounts',dict(username='hacker',password=self.password,role='admin'),reviewer)[0],403)
        alert = self.request('/api/state',cookie=reviewer)[1]['alerts'][0]
        response = self.request('/api/decision',dict(action='approve',actor='forged-admin',alert_id=alert['id'],duration=15,scope_index=0,request_id=secrets.token_hex(8)),reviewer)
        self.assertEqual(response[0],200)
        self.assertEqual(response[1]['actor'],'analyst')
        status, _, other_cookie = self.request('/api/login',dict(username='second-admin',password=self.password))
        self.assertEqual(status,200)
        self.assertEqual(self.request('/api/accounts',cookie=other_cookie.split(';')[0])[0],200)

    def test_session_expiry_request_guards_and_login_throttle(self):
        cookie = self.setup_admin()
        self.assertEqual(self.request('/api/accounts',dict(username='guard',password=self.password,role='admin'),cookie,csrf='wrong')[0],403)
        self.assertEqual(self.request('/api/login',dict(username='owner',password=self.password),origin='https://foreign.invalid')[0],403)
        for _ in range(5):
            self.assertEqual(self.request('/api/login',dict(username='owner',password='wrong'))[0],400)
        self.assertIn('Too many',self.request('/api/login',dict(username='owner',password=self.password))[1]['error'])
        key = cookie.split('=',1)[1]
        self.auth.sessions[key] = ('owner',time.monotonic()-1)
        self.assertEqual(self.request('/api/state',cookie=cookie)[0],401)
        self.assertEqual(self.request('/api/decision',dict(action='approve'),cookie)[0],401)

    def test_replay_retains_alerts_and_decisions_without_duplicates(self):
        from firewall import Prototype
        cookie = self.setup_admin()
        state = self.request('/api/state',cookie=cookie)[1]
        self.assertTrue(state['persistent'])
        count = len(state['alerts'])
        prepare(self.data.name)
        after = self.request('/api/state',cookie=cookie)[1]
        self.assertEqual(len(after['alerts']),count)
        self.assertEqual(after['rules'],state['rules'])


if __name__ == '__main__':
    unittest.main()
