"""Control socket for the hotkey and the command line: $XDG_RUNTIME_DIR/inkvault/ctl.sock.

The directory is 0700 and the socket 0600; the peer must be the same uid (SO_PEERCRED).
Protocol: one JSON object per line in, one JSON object per line out.
  {"cmd": "status"} | {"cmd": "fill", "delay": 0} | {"cmd": "open"} | {"cmd": "doctor"}
  {"cmd": "llm", "action": "start"|"stop", "model": "1.7b"} | {"cmd": "press", "button": "b4"}
  {"cmd": "plug", "present": true|false}   (mock only) | {"cmd": "quit"}
"""
import json
import os
import socket
import socketserver
import struct
import threading


def runtime_dir():
    base = os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid()
    return os.path.join(base, "inkvault")


def socket_path():
    return os.path.join(runtime_dir(), "ctl.sock")


def ensure_runtime_dir():
    d = runtime_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", cred)
            if uid != os.getuid():
                return
        except OSError:
            return
        line = self.rfile.readline(4096)
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError
        except ValueError:
            resp = {"ok": False, "error": "bad request"}
        else:
            try:
                resp = self.server.app.ctl(req)
            except Exception as e:
                resp = {"ok": False, "error": "%s: %s" % (e.__class__.__name__, e)}
        self.wfile.write((json.dumps(resp) + "\n").encode())


class CtlServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, app, path=None):
        self.app = app
        self.path = path or socket_path()
        ensure_runtime_dir()
        if os.path.exists(self.path):
            if ping(self.path):
                raise RuntimeError("inkvaultd is already running (%s)" % self.path)
            os.unlink(self.path)
        old = os.umask(0o177)
        try:
            super().__init__(self.path, _Handler)
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)

    def server_close(self):
        super().server_close()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def serve_in_thread(self):
        t = threading.Thread(target=self.serve_forever, name="ctl", daemon=True)
        t.start()
        return t


def call(req, path=None, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path or socket_path())
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        if not buf.strip():                      # the daemon closed without answering (stopping / killed)
            raise ConnectionError("no answer from inkvaultd")
        try:
            return json.loads(buf)
        except ValueError:
            raise ConnectionError("unreadable answer from inkvaultd")
    finally:
        s.close()


def ping(path=None):
    try:
        return bool(call({"cmd": "status"}, path, timeout=2).get("ok"))
    except (OSError, ValueError):
        return False
