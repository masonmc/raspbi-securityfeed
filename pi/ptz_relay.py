#!/usr/bin/env python3
"""PTZ relay for the security grid.

Lets the grid page pan, tilt and zoom the Reolink PTZ cameras without the
browser ever seeing a camera password. Camera addresses and logins are read
from go2rtc's config (the stream with the camera's name). Only moving,
stopping and zooming are allowed; nothing else is passed through.

  GET  /cams                  -> {"front": {"zoom": {"min", "max", "pos"}}, ...}
  GET  /cam/<name>/zoom       -> {"min", "max", "pos"}
  POST /cam/<name>/move       {"op": "Left"|"Right"|"Up"|"Down"|"LeftUp"|..., "speed": 1-64}
  POST /cam/<name>/stop
  POST /cam/<name>/zoom       {"pos": n}

A move keeps going only while the page keeps re-sending it, so a lost
connection can't leave a camera spinning. Standard library only.
"""
import json
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GO2RTC_CONFIG = '/etc/go2rtc.yaml'
PTZ_CAMS = ('front', 'garageOut')
PORT = 1985
PAGE_PORT = '1984'     # only pages served by go2rtc may call this (blocks other websites)
MOVE_TIMEOUT = 1.0     # seconds a move lasts without being re-sent
LOGIN_BACKOFF = 300    # after a failed login, wait before trying again (cameras lock out)
MOVES = {'Left', 'Right', 'Up', 'Down', 'LeftUp', 'LeftDown', 'RightUp', 'RightDown'}

INSECURE = ssl._create_unverified_context()  # cameras use self-signed HTTPS certificates


class CameraError(Exception):
    pass


class Camera:
    def __init__(self, name, ip, user, password):
        self.name, self.ip, self.user, self.password = name, ip, user, password
        self.scheme = None
        self.token = None
        self.token_until = 0
        self.login_paused_until = 0
        self.lock = threading.Lock()
        self.op = None           # current move, if any
        self.move_until = 0
        self.zoom_range = None

    def _post(self, cmd, body, token=True):
        q = 'cmd=' + cmd + ('&token=' + self.token if token else '')
        req = urllib.request.Request(f'{self.scheme}://{self.ip}/cgi-bin/api.cgi?{q}',
                                     json.dumps(body).encode(), {'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=5, context=INSECURE) as resp:
            return json.load(resp)[0]

    def _login(self):
        if time.time() < self.login_paused_until:
            raise CameraError('camera login paused after a failure')
        body = [{'cmd': 'Login', 'action': 0,
                 'param': {'User': {'Version': '0', 'userName': self.user, 'password': self.password}}}]
        r = None
        for scheme in ([self.scheme] if self.scheme else ['http', 'https']):
            self.scheme = scheme
            try:
                r = self._post('Login', body, token=False)
                break
            except (OSError, ValueError):
                continue
        if r is None:
            self.scheme = None
            raise CameraError('camera unreachable')
        if r.get('code') != 0:
            self.login_paused_until = time.time() + LOGIN_BACKOFF
            print(f'{self.name}: login failed; pausing logins for {LOGIN_BACKOFF}s', flush=True)
            raise CameraError('camera login failed')
        t = r['value']['Token']
        self.token = t['name']
        self.token_until = time.time() + int(t.get('leaseTime', 3600)) - 60

    def call(self, cmd, param, action=0):
        with self.lock:
            for attempt in (0, 1):
                if not self.token or time.time() > self.token_until:
                    self._login()
                try:
                    r = self._post(cmd, [{'cmd': cmd, 'action': action, 'param': param}])
                except (OSError, ValueError) as e:
                    raise CameraError(f'camera unreachable: {e}')
                if r.get('code') == 0:
                    return r
                err = r.get('error', {})
                if err.get('rspCode') == -6 and attempt == 0:  # token expired
                    self.token = None
                    continue
                raise CameraError(f"{cmd}: {err.get('detail', 'error')}")

    # ---- PTZ ----
    def move(self, op, speed):
        self.move_until = time.time() + MOVE_TIMEOUT
        if op == self.op:
            return  # still held: just keep it going
        self.call('PtzCtrl', {'channel': 0, 'op': op, 'speed': speed})
        self.op = op

    def stop(self):
        self.op = None
        self.call('PtzCtrl', {'channel': 0, 'op': 'Stop'})

    def zoom(self):
        r = self.call('GetZoomFocus', {'channel': 0}, action=1)
        rng = r['range']['ZoomFocus']['zoom']['pos']
        self.zoom_range = (rng['min'], rng['max'])
        return {'min': rng['min'], 'max': rng['max'], 'pos': r['value']['ZoomFocus']['zoom']['pos']}

    def set_zoom(self, pos):
        if not self.zoom_range:
            self.zoom()
        lo, hi = self.zoom_range
        pos = max(lo, min(hi, int(pos)))
        self.call('StartZoomFocus', {'ZoomFocus': {'channel': 0, 'op': 'ZoomPos', 'pos': pos}})
        return pos


def load_cameras():
    cfg = open(GO2RTC_CONFIG).read()
    cams = {}
    for name in PTZ_CAMS:
        m = re.search(r'^\s*%s:\s*rtsp://([^:@/]+):([^@]*)@([^:/]+)' % re.escape(name), cfg, re.M)
        if not m:
            print(f'{name}: no stream with that name in {GO2RTC_CONFIG}; skipping', flush=True)
            continue
        user, password, ip = (urllib.parse.unquote(g) for g in m.groups())
        cams[name] = Camera(name, ip, user, password)
    return cams


CAMS = load_cameras()


def watchdog():
    """Stops any move the page has stopped re-sending."""
    while True:
        time.sleep(0.2)
        for cam in CAMS.values():
            if cam.op and time.time() > cam.move_until:
                try:
                    cam.stop()
                except CameraError as e:
                    print(f'{cam.name}: stop failed: {e}', flush=True)


class Handler(BaseHTTPRequestHandler):
    def _origin_ok(self):
        origin = self.headers.get('Origin')
        return origin is None or urllib.parse.urlsplit(origin).port == int(PAGE_PORT)

    def _send(self, code, obj=None):
        body = json.dumps(obj if obj is not None else {}).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        if self.headers.get('Origin') and self._origin_ok():
            self.send_header('Access-Control-Allow-Origin', self.headers['Origin'])
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        parts = [p for p in self.path.split('?')[0].split('/') if p]
        if parts == ['cams']:
            return None, 'cams'
        if len(parts) == 3 and parts[0] == 'cam' and parts[1] in CAMS:
            return CAMS[parts[1]], parts[2]
        return None, None

    def do_OPTIONS(self):
        if not self._origin_ok():
            return self._send(403, {'error': 'origin not allowed'})
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', self.headers.get('Origin', '*'))
        self.send_header('Access-Control-Allow-Methods', 'GET, POST')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def do_GET(self):
        if not self._origin_ok():
            return self._send(403, {'error': 'origin not allowed'})
        cam, action = self._route()
        try:
            if action == 'cams':
                out = {}
                for name, c in CAMS.items():
                    try:
                        out[name] = {'zoom': c.zoom()}
                    except CameraError as e:
                        print(f'{name}: {e}', flush=True)
                return self._send(200, out)
            if cam and action == 'zoom':
                return self._send(200, cam.zoom())
        except CameraError as e:
            return self._send(502, {'error': str(e)})
        self._send(404, {'error': 'not found'})

    def do_POST(self):
        if not self._origin_ok():
            return self._send(403, {'error': 'origin not allowed'})
        cam, action = self._route()
        try:
            length = min(int(self.headers.get('Content-Length') or 0), 1024)
            body = json.loads(self.rfile.read(length) or b'{}')
        except ValueError:
            return self._send(400, {'error': 'bad JSON'})
        if not cam:
            return self._send(404, {'error': 'not found'})
        try:
            if action == 'move':
                op = body.get('op')
                if op not in MOVES:
                    return self._send(400, {'error': 'unknown move'})
                cam.move(op, max(1, min(64, int(body.get('speed', 32)))))
                return self._send(200, {'ok': True})
            if action == 'stop':
                cam.stop()
                return self._send(200, {'ok': True})
            if action == 'zoom':
                return self._send(200, {'pos': cam.set_zoom(body['pos'])})
        except (CameraError, KeyError, TypeError, ValueError) as e:
            return self._send(502 if isinstance(e, CameraError) else 400, {'error': str(e)})
        self._send(404, {'error': 'not found'})

    def log_message(self, fmt, *args):
        pass  # quiet; errors are printed where they happen


if __name__ == '__main__':
    threading.Thread(target=watchdog, daemon=True).start()
    print(f'PTZ relay on :{PORT} for {", ".join(CAMS) or "no cameras"}', flush=True)
    ThreadingHTTPServer(('', PORT), Handler).serve_forever()
