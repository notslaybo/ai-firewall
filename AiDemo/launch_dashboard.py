"""Start the local presentation dashboard and open its browser interface."""
import argparse
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def is_dashboard(port):
    try:
        # Bypass proxy settings for this loopback-only application.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f'http://127.0.0.1:{port}/', timeout=1) as response:
            if b'<title>Team Down South \xc2\xb7 Firewall review</title>' not in response.read(16384):
                return False
        import json
        with opener.open(f'http://127.0.0.1:{port}/api/session', timeout=1) as response:
            return json.load(response).get('auth_enabled') is True
    except (OSError, urllib.error.URLError):
        return False


def available(port):
    try:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', port))
        return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-browser', action='store_true', help='Check startup without opening a browser')
    args = parser.parse_args()
    child = None
    print('\nTEAM DOWN SOUTH — AI FIREWALL\n', flush=True)
    try:
        ports = range(8766, 8776)
        port = next((p for p in ports if is_dashboard(p)), None)
        if port is not None:
            print('Your dashboard is already running. Opening the existing session.', flush=True)
        else:
            port = next((p for p in ports if available(p)), None)
            if port is None:
                raise RuntimeError('Ports 8766–8775 are busy. Close an older demo and try again.')
            print('Preparing synthetic data and the AI model. Please wait…', flush=True)
            child = subprocess.Popen([sys.executable, '-u', str(ROOT / 'dashboard.py'), '--port', str(port)], cwd=ROOT)
            deadline = time.monotonic() + 90
            while not is_dashboard(port):
                if child.poll() is not None:
                    raise RuntimeError('The dashboard stopped during startup. See the error above.')
                if time.monotonic() >= deadline:
                    raise RuntimeError('Startup took longer than 90 seconds. Please try again.')
                time.sleep(0.3)
        url = f'http://127.0.0.1:{port}'
        print(f'\nDashboard: {url}', flush=True)
        if not args.no_browser and not webbrowser.open(url):
            print('Open the address above in your browser.', flush=True)
        if child:
            print('Keep this window open. Press Control+C to stop the demo.\n', flush=True)
            return child.wait()
        print('This launcher did not start another server. Stop the demo from its original window.', flush=True)
        return 0
    except KeyboardInterrupt:
        print('\nDemo stopped.', flush=True)
        return 0
    except (OSError, RuntimeError) as error:
        print(f'\nCould not launch the dashboard: {error}', file=sys.stderr)
        return 1
    finally:
        if child and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == '__main__':
    sys.exit(main())
