"""Local administrator and reviewer accounts and expiring in-memory sessions."""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path


class AdminAuth:
    def __init__(self, directory):
        self.path = Path(directory) / 'admin.json'
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.sessions = {}
        self.failures = []

    @property
    def configured(self):
        return self.path.exists()

    def create(self, username, password, role="admin", initial=True):
        if not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{3,40}', username):
            raise ValueError('Use 3–40 letters, numbers, dots, underscores, or hyphens for the username.')
        if not isinstance(password, str) or not 12 <= len(password) <= 256:
            raise ValueError('Use a password of 12–256 characters.')
        if role not in ('admin', 'reviewer'):
            raise ValueError('Choose Administrator or Reviewer.')
        salt = secrets.token_bytes(32)
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)
        record = dict(username=username, role=role, salt=salt.hex(), digest=digest.hex(), iterations=600000)
        if not initial:
            records = self.records()
            if any(user['username'].casefold() == username.casefold() for user in records):
                raise ValueError('That username already exists.')
            temporary = self.path.with_suffix('.tmp')
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as file:
                json.dump({'users': records + [record]}, file)
            os.replace(temporary, self.path)
            return username
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise ValueError('An administrator already exists. Sign in instead.')
        with os.fdopen(fd, 'w') as file:
            json.dump({'users': [record]}, file)
        return self.issue(username)

    def login(self, username, password):
        now = time.monotonic()
        self.failures = [t for t in self.failures if now-t < 60]
        if len(self.failures) >= 5:
            raise ValueError('Too many failed attempts. Wait one minute and try again.')
        if not self.configured:
            raise ValueError('Create the local administrator first.')
        records = self.records()
        record = next((user for user in records if user['username'] == username), records[0])
        if not isinstance(password, str) or len(password) > 256:
            raise ValueError('Invalid username or password.')
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(record['salt']), record['iterations'])
        if not hmac.compare_digest(str(username), record['username']) or not hmac.compare_digest(digest.hex(), record['digest']):
            self.failures.append(now)
            raise ValueError('Invalid username or password.')
        self.failures.clear()
        return self.issue(record['username'])

    def records(self):
        return json.loads(self.path.read_text())['users'] if self.configured else []

    def role(self, username):
        return next((user['role'] for user in self.records() if user['username'] == username), None)

    def accounts(self):
        return [dict(username=user['username'], role=user['role']) for user in self.records()]

    def issue(self, username):
        now = time.monotonic()
        self.sessions = {key:value for key,value in self.sessions.items() if value[1] > now}
        token = secrets.token_urlsafe(32)
        self.sessions[token] = (username, now+8*3600)
        return token

    def user(self, token):
        session = self.sessions.get(token)
        if session and session[1] > time.monotonic():
            return session[0]
        self.sessions.pop(token, None)
        return None

    def logout(self, token):
        self.sessions.pop(token, None)
