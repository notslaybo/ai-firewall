import argparse
import json
import secrets
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from firewall import Prototype

ROOT = Path(__file__).resolve().parent


def prepare(directory):
    from make_ml_sample import generate
    from ml import train, evaluate
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    generate(root)
    model = root / 'model.joblib'
    train(root / 'train.csv', root / 'validation.csv', model)
    report = evaluate(root / 'test.csv', model)
    app = Prototype(root / 'dashboard.sqlite3')
    try:
        app.replay(root / 'test.csv', model=model)
    finally:
        app.db.close()
    return report


def make_handler(database, report, token, auth=None, persistent=False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, body, content_type='application/json', cookie=None):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            if cookie:
                self.send_header('Set-Cookie', cookie)
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def valid_host(self):
            return self.headers.get('Host') == f'127.0.0.1:{self.server.server_port}'

        def session_token(self):
            try:
                cookie = SimpleCookie(self.headers.get('Cookie', ''))
                key = f'firewall_session_{self.server.server_port}'
                return cookie[key].value if key in cookie else ''
            except CookieError:
                return ''

        def current_user(self):
            return auth.user(self.session_token()) if auth else None

        def session_cookie(self, value, age=28800):
            return f'firewall_session_{self.server.server_port}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}'

        def do_GET(self):
            if not self.valid_host():
                return self.respond(403, {'error': 'Use the printed local URL.'})
            path = urlsplit(self.path).path
            if path in ('/', '/dashboard.js', '/dashboard.css'):
                name = {'/': 'dashboard.html', '/dashboard.js': 'dashboard.js', '/dashboard.css': 'dashboard.css'}[path]
                kind = {'/': 'text/html; charset=utf-8', '/dashboard.js': 'text/javascript; charset=utf-8', '/dashboard.css': 'text/css; charset=utf-8'}[path]
                return self.respond(200, (ROOT / name).read_text(), kind)
            if path == '/api/session':
                return self.respond(200, {'username': self.current_user(), 'setup_required': bool(auth and not auth.configured), 'auth_enabled': auth is not None, 'role': auth.role(self.current_user()) if auth else None, 'token': token})
            if path == '/api/accounts':
                if not auth or auth.role(self.current_user()) != 'admin':
                    return self.respond(403, {'error': 'Administrator access required.'})
                return self.respond(200, {'accounts': auth.accounts()})
            if path != '/api/state':
                return self.respond(404, {'error': 'Not found'})
            if auth and not self.current_user():
                return self.respond(401, {'error': 'Sign in to view alerts.'})
            app = Prototype(database)
            try:
                app.reconcile()
                alerts = [dict(id=row['id'], **json.loads(row['evidence'])) for row in app.db.execute('SELECT * FROM alerts ORDER BY id')]
                rules = [dict(row) for row in app.db.execute('SELECT * FROM rules ORDER BY rowid DESC')]
                audit = [dict(row) for row in app.db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 100')]
                return self.respond(200, {'alerts': alerts, 'rules': rules, 'audit': audit, 'report': report, 'token': token, 'now': app.now(), 'persistent': persistent, 'username': self.current_user()})
            finally:
                app.db.close()

        def do_POST(self):
            origin = f'http://127.0.0.1:{self.server.server_port}'
            if not self.valid_host() or self.headers.get('Origin') not in (None, origin) or self.headers.get('X-Demo-Token') != token:
                return self.respond(403, {'error': 'Invalid local session. Reload the dashboard.'})
            if self.path not in ('/api/decision', '/api/setup', '/api/login', '/api/logout', '/api/accounts'):
                return self.respond(404, {'error': 'Not found'})
            if self.path in ('/api/setup', '/api/login', '/api/logout', '/api/accounts'):
                if auth is None:
                    return self.respond(404, {'error': 'Account configuration unavailable.'})
                try:
                    length = int(self.headers.get('Content-Length', '0'))
                    if not 0 < length <= 8192:
                        raise ValueError('Invalid request size')
                    body = json.loads(self.rfile.read(length))
                    if not isinstance(body, dict):
                        raise ValueError('Invalid request')
                    if self.path == '/api/logout':
                        auth.logout(self.session_token())
                        return self.respond(200, {'ok': True}, cookie=self.session_cookie('', 0))
                    if self.path == '/api/accounts':
                        if auth.role(self.current_user()) != 'admin':
                            return self.respond(403, {'error': 'Administrator access required.'})
                        auth.create(body.get('username'), body.get('password'), body.get('role'), initial=False)
                        return self.respond(200, {'accounts': auth.accounts()})
                    value = (auth.create if self.path == '/api/setup' else auth.login)(body.get('username'), body.get('password'))
                    return self.respond(200, {'ok': True}, cookie=self.session_cookie(value))
                except (ValueError, TypeError) as error:
                    return self.respond(400, {'error': str(error)})
            if auth and not self.current_user():
                return self.respond(401, {'error': 'Sign in before making decisions.'})
            app = Prototype(database)
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 8192:
                    raise ValueError('Invalid request size')
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError('Invalid request')
                action = body.get('action')
                actor = self.current_user() if auth else str(body.get('actor', '')).strip()
                if not actor or len(actor) > 80:
                    raise ValueError('Enter a reviewer name (1–80 characters).')
                if action in ('approve', 'reject'):
                    rule = app.propose(str(body['alert_id']), int(body.get('scope_index', 0)), int(body.get('duration', 60)), str(body['request_id']))
                    result = app.decide(rule['id'], action, actor)
                elif action == 'undo':
                    result = app.decide(str(body['request_id']), action, actor)
                else:
                    raise ValueError('Unsupported action')
                self.respond(200, result)
            except (ValueError, TypeError, KeyError) as error:
                self.respond(400, {'error': str(error)})
            finally:
                app.db.close()
    return Handler


def serve(directory, port, persistent=False):
    from admin_auth import AdminAuth
    report = prepare(directory)
    database = Path(directory) / 'dashboard.sqlite3'
    server = HTTPServer(('127.0.0.1', port), make_handler(database, report, secrets.token_urlsafe(32), AdminAuth(directory), persistent))
    def expire():
        app = Prototype(database)
        try:
            app.reconcile()
        finally:
            app.db.close()
    server.timeout = 1
    print(f'Dashboard ready: http://127.0.0.1:{server.server_port}', flush=True)
    print('Synthetic traffic / simulated rules. Create or sign in to the local admin account.', flush=True)
    print('Accounts and alert history are saved locally. Press Ctrl+C to stop.', flush=True)
    try:
        while True:
            server.handle_request()
            expire()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--data-dir', type=Path, default=ROOT / 'dashboard-data')
    args = parser.parse_args()
    serve(args.data_dir, args.port, persistent=True)


if __name__ == '__main__':
    main()
