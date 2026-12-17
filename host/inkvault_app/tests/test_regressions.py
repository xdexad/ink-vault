"""Regression tests: the device thread, flow stop/cleanup, state copies, control socket, launcher fallback."""
import struct
import threading
import time
import os
import unittest

from inkvault_agent.link import LinkError
from inkvault_app import flowjob
from inkvault_app.devicemgr import DeviceManager
from inkvault_app.events import Bus

GOOD = {"protocol": 4, "firmware": "0.13.0", "name": "test", "uid": "MOCK", "unlocked": True}


class FakeDev:
    def __init__(self, board):
        self.board, self.closed = board, False

    def info(self):
        if self.board.short:
            struct.unpack("<BBBBH", b"\x04\x00")           # what a short GET_INFO answer does in Device.info
        return dict(GOOD)

    def close(self):
        self.closed = True
        self.board.closed += 1


class FakeBoard:
    def __init__(self):
        self.short, self.closed, self.opened = True, 0, 0

    def open(self):
        self.opened += 1
        return FakeDev(self)

    def titles(self):
        return []


def wait(pred, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


class DeviceThreadTests(unittest.TestCase):
    def test_short_get_info_does_not_kill_the_thread(self):
        board = FakeBoard()
        mgr = DeviceManager(Bus(), mock=board, poll_s=0.1, retry_s=0.1)
        mgr.start()
        try:
            self.assertTrue(wait(lambda: board.opened >= 2))           # still retrying: the thread is alive
            self.assertEqual(board.closed, board.opened if mgr.dev is None else board.opened - 1)
            self.assertIn("cannot read", mgr.error)
            board.short = False
            self.assertTrue(wait(lambda: mgr.dev is not None))
            board.short = True                                         # now a bad answer while connected
            self.assertTrue(wait(lambda: mgr.dev is None))             # dropped after two misses, not crashed
            self.assertTrue(mgr._thread.is_alive())
        finally:
            mgr.stop()

    def test_disconnect_does_not_hang_during_an_operation(self):
        board = FakeBoard()
        board.short = False
        mgr = DeviceManager(Bus(), mock=board, poll_s=0.1, retry_s=0.1)
        mgr.start()
        try:
            self.assertTrue(wait(lambda: mgr.dev is not None))
            hold = threading.Event()
            t = threading.Thread(target=lambda: mgr.use("fill", lambda dev: hold.wait(5)))
            t.start()
            self.assertTrue(wait(lambda: mgr.busy == "fill"))
            t0 = time.monotonic()
            self.assertFalse(mgr.release(True))                       # busy: queued, answered at once
            self.assertLess(time.monotonic() - t0, 2)
            self.assertIsNotNone(mgr.dev)
            hold.set()
            t.join(5)
            self.assertTrue(wait(lambda: mgr.released and mgr.dev is None))   # done when the fill ended
            self.assertTrue(mgr.release(False))
            self.assertTrue(wait(lambda: mgr.dev is not None))
        finally:
            mgr.stop()


class FakeGrant:
    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


class FakeRunner:
    def __init__(self, exc=None):
        self.grant, self.exc = FakeGrant(), exc
        self.options, self.records, self.confirmations, self.domains = {}, [], 0, []

    def run(self):
        if self.exc:
            raise self.exc
        return type("R", (), {"status": "done", "message": "", "steps": [], "confirmations": 0, "domains": []})()


class FlowJobTests(unittest.TestCase):
    def job(self, runner):
        return flowjob.FlowJob(lambda dev, opts, sleep: runner, Bus())

    def test_stop_while_waiting_for_the_device_is_kept(self):
        r = FakeRunner()
        j = self.job(r)
        j.arm()
        j.stop()                                                       # pressed before the lock was free
        with self.assertRaises(flowjob.FlowStopped):
            j.run(object(), {})
        j.arm()                                                        # a new start forgets the old Stop
        self.assertEqual(j.run(object(), {}).status, "done")

    def test_arm_also_arms_the_engine(self):                             # only arm() clears the engine flag
        r = FakeRunner()
        r.armed = 0
        r.arm = lambda: setattr(r, "armed", r.armed + 1)
        j = self.job(r)
        j.arm()
        self.assertEqual(r.armed, 0)                                   # no runner yet on the first start
        j.run(object(), {})
        j.arm()                                                        # a resume: the existing runner is armed too
        self.assertEqual(r.armed, 1)

    def test_resume_on_a_new_connection_rebinds(self):                  # dead grant after replug
        r = FakeRunner()
        r.device, r.resume = None, lambda: r.run()
        rebound = []
        r.rebind = lambda dev: rebound.append(dev) or setattr(r, "device", dev)
        j = self.job(r)
        old_dev, new_dev = object(), object()
        j.arm()
        j.run(old_dev, {})
        r.device = old_dev
        j.arm()
        j.run(old_dev, {}, resume=True)                                # same connection: nothing to do
        self.assertEqual((rebound, r.grant.closed), ([], 0))
        j.arm()
        j.run(new_dev, {}, resume=True)                                # re-plugged: old grant ended, rebound
        self.assertEqual(rebound, [new_dev])
        self.assertEqual(r.grant.closed, 1)

    def test_grant_closed_on_error(self):
        r = FakeRunner(exc=LinkError("timeout"))
        j = self.job(r)
        j.arm()
        with self.assertRaises(LinkError):
            j.run(object(), {})
        self.assertEqual(r.grant.closed, 1)


class OpsStateTests(unittest.TestCase):
    def test_state_is_a_copy(self):
        from inkvault_app.ops import Ops
        ops = Ops(Bus(), DeviceManager(Bus(), mock=FakeBoard()))
        ops.current = {"id": 1, "kind": "pair", "state": "running", "message": ""}
        st = ops.state()["current"]
        ops._emit(sas="123456")                                        # adds a key while /api/state holds st
        self.assertNotIn("sas", st)
        self.assertEqual(ops.state()["current"]["sas"], "123456")


class ImportOpTests(unittest.TestCase):
    CSV = "name,url,username,password\nA,https://a.example,u,pa\nB,https://b.example,u,pb\n"

    def _ops(self, dev):
        from inkvault_app.ops import Ops

        class Devices:
            def use(self, kind, job):
                return job(dev)
        ops = Ops(Bus(), Devices())
        ops._load = lambda d: None
        return ops

    def test_import_one_confirmation_and_text_dropped(self):
        from inkvault_agent.tests.test_csv_import import FakeDevice
        dev = FakeDevice()
        ops = self._ops(dev)
        body = {"csv": self.CSV}
        ok, msg = ops.start("import", body)
        self.assertTrue(ok, msg)
        self.assertNotIn("csv", body)                                   # the request body does not keep the text
        self.assertTrue(wait(lambda: ops.current is None))
        self.assertEqual((len(dev.puts), dev.confirmations), (2, 1))

    def test_import_refuses_bad_input(self):
        ops = self._ops(None)
        self.assertFalse(ops.start("import", {"csv": "a,b\n1,2\n"})[0])
        self.assertFalse(ops.start("import", {})[0])


class FirmwareOpTests(unittest.TestCase):
    """Desktop app: Settings -> Update firmware (ops "firmware") against a model of the bootloader."""

    def _run(self, start_in_bootloader, blob_key=None):
        import base64
        import hashlib
        from inkvault_agent.link import fwupdate
        from inkvault_agent.tests import test_fwupdate as T
        from inkvault_app.ops import Ops
        fw_sign = T.fw_sign
        img = T.image(3 * 8192)
        blob = fw_sign.make_manifest(img, blob_key or fw_sign.dev_key(), "1.3.1") + img
        boot = T.FakeBootloader([fw_sign.pub_of(fw_sign.dev_key())], installed="1.3.0")
        state = {"boot": start_in_bootloader, "entered": 0, "gone": 0}

        class Dev:
            def enter_update(self, on_pending=None):
                on_pending and on_pending()
                state["entered"] += 1
                state["boot"] = True

        class Devices:
            def use(self, kind, job):
                return job(Dev())

            def gone(self, why):
                state["gone"] += 1

            def kick(self):
                pass

        saved = (fwupdate.find_port, fwupdate.wait_port, fwupdate.Bootloader.__init__)
        fwupdate.find_port = lambda: "/dev/fake" if state["boot"] and not boot.installed == "1.3.1" else None
        fwupdate.wait_port = lambda timeout=20.0: fwupdate.find_port()

        def init(bl, port, timeout=10.0):
            bl.s = boot
        fwupdate.Bootloader.__init__ = init
        try:
            ops = Ops(Bus(), Devices())
            seen = []
            ops.bus.publish = lambda kind, d: seen.append(d)
            body = {"ivfw_b64": base64.b64encode(blob).decode()}
            ok, msg = ops.start("firmware", body)
            self.assertTrue(ok, msg)
            self.assertNotIn("ivfw_b64", body)
            self.assertTrue(wait(lambda: ops.current is None, 30))
        finally:
            fwupdate.find_port, fwupdate.wait_port, fwupdate.Bootloader.__init__ = saved
        if boot.installed == "1.3.1":
            self.assertEqual(hashlib.sha256(boot.data).digest(), hashlib.sha256(blob).digest())
        return state, boot, seen

    def test_update_through_the_running_firmware(self):
        state, boot, seen = self._run(False)
        self.assertEqual((state["entered"], state["gone"], boot.installed), (1, 1, "1.3.1"))
        msgs = [d.get("message", "") for d in seen if isinstance(d, dict)]
        self.assertTrue(any("installed" in m for m in msgs), msgs)

    def test_device_already_in_update_mode(self):
        state, boot, _ = self._run(True)
        self.assertEqual((state["entered"], boot.installed), (0, "1.3.1"))

    def test_untrusted_key_refused_before_writing(self):
        state, boot, seen = self._run(True, blob_key=4242)
        self.assertEqual((boot.installed, boot.writes), ("1.3.0", []))
        self.assertTrue(any("does not trust" in d.get("message", "") for d in seen if isinstance(d, dict)))

    def test_bad_input_refused_at_once(self):
        from inkvault_app.ops import Ops
        ops = Ops(Bus(), None)
        self.assertFalse(ops.start("firmware", {})[0])
        self.assertFalse(ops.start("firmware", {"ivfw_b64": "@@@"})[0])
        self.assertFalse(ops.start("firmware", {"ivfw_b64": "AAAA" * 1000})[0])


class MigrateOpTests(unittest.TestCase):
    """Import SSH keys from a directory; export a backup with the words (no device needed)."""

    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp()
        self.env = {k: os.environ.get(k) for k in ("HOME", "XDG_DATA_HOME")}
        os.environ["HOME"] = self.d
        os.environ["XDG_DATA_HOME"] = os.path.join(self.d, "data")
        os.makedirs(os.path.join(self.d, "Downloads"))

    def tearDown(self):
        import shutil
        for k, v in self.env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.d)

    def test_export_writes_0600_and_drops_the_words(self):
        from inkvault_agent.tests.test_migrate import WORDS, BackupFiles, make_backup
        from inkvault_app.ops import backup_dir
        os.makedirs(backup_dir())
        name = "inkvault-backup-20261212-230000.ivbak"
        open(os.path.join(backup_dir(), name), "wb").write(make_backup(BackupFiles.ENTRIES))
        ops = ImportOpTests._ops(self, None)
        body = {"name": name, "format": "keepassxc", "words": WORDS}
        self.assertTrue(ops.start("export", body)[0])
        self.assertNotIn("words", body)
        self.assertTrue(wait(lambda: ops.current is None, 30))
        out = [f for f in os.listdir(os.path.join(self.d, "Downloads")) if f.endswith(".csv")]
        self.assertEqual(len(out), 1)
        p = os.path.join(self.d, "Downloads", out[0])
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        self.assertIn("Demo-DevHub-2958", open(p).read())
        self.assertFalse(ops.start("export", {"name": "../x", "format": "txt", "words": WORDS})[0])
        self.assertFalse(ops.start("export", {"name": name, "format": "exe", "words": WORDS})[0])
        self.assertTrue(ops.start("export", {"name": name, "format": "totp-qr", "words": WORDS})[0])   # 2FA QR page
        self.assertTrue(wait(lambda: ops.current is None, 30))
        out = [f for f in os.listdir(os.path.join(self.d, "Downloads")) if f.endswith(".html")]
        self.assertEqual(len(out), 1)
        p = os.path.join(self.d, "Downloads", out[0])
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        page = open(p).read()
        self.assertIn("default-src 'none'", page)                   # nothing loads from the network
        self.assertNotIn("<script", page)
        self.assertNotIn("http://", page.replace("http://www.w3.org/2000/svg", ""))
        self.assertEqual(page.count("<figure>"), 1)                 # DevHub is the one entry with a 2FA secret
        self.assertIn("DevHub", page)

    def test_import_ssh_keys(self):
        import shutil
        import subprocess
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not installed")
        from inkvault_agent.tests.test_migrate import NotesDevice
        ssh = os.path.join(self.d, ".ssh")
        os.mkdir(ssh, 0o700)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(ssh, "id_ed25519")],
                       check=True, stdin=subprocess.DEVNULL)
        dev = NotesDevice()
        ops = ImportOpTests._ops(self, dev)
        self.assertTrue(ops.start("import_ssh", {})[0])
        self.assertTrue(wait(lambda: ops.current is None, 30))
        self.assertEqual([it[1] for it in dev.items.values()], [b"ssh id_ed25519"])
        self.assertTrue(dev.items[1][5].startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"))


class MiscRegressionTests(unittest.TestCase):
    def test_mock_conn_takes_the_flow_grant(self):                       # no-hardware demo: one hold per sign-in
        import inspect
        from inkvault_app.devicemgr import MockBoard
        from inkvault_agent import flow as flowmod
        board = MockBoard(Bus(), approve="allow")
        conn = board.open()
        self.assertIn("flow", inspect.signature(conn.fill_begin).parameters)
        self.assertTrue(flowmod._accepts_flow(conn))

    def test_empty_control_answer_is_a_clean_error(self):                 # no CLI traceback
        import os
        import socket
        import tempfile
        from inkvault_app import ctl
        d = tempfile.mkdtemp(prefix="pbc-")
        path = os.path.join(d, "s")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)

        def answer_nothing():
            c, _ = srv.accept()
            c.recv(1024)
            c.close()
        t = threading.Thread(target=answer_nothing)
        t.start()
        try:
            with self.assertRaises(ConnectionError):
                ctl.call({"cmd": "status"}, path=path, timeout=3)
        finally:
            t.join(3)
            srv.close()
            os.unlink(path)
            os.rmdir(d)

    def test_one_page_fill_can_be_stopped_before_the_device(self):        # Stop used to be a no-op
        from inkvault_app.filljob import FillRunner
        board = FakeBoard()
        board.short = False
        bus = Bus()
        mgr = DeviceManager(bus, mock=board, poll_s=0.1, retry_s=0.1)
        mgr.start()
        try:
            self.assertTrue(wait(lambda: mgr.dev is not None))
            calls = []
            fr = FillRunner(bus, mgr, mode="stub", notifier=lambda t, b: None, flows=False, llm=False)
            fr._run_fill = lambda dev, delay=0, options=None: calls.append(1)
            after = bus.last_id
            self.assertTrue(fr.start(delay=3, source="app")[0])
            self.assertTrue(wait(lambda: fr._one_phase == "waiting"))
            self.assertEqual(fr.stop(), (True, "stopping"))
            ev = bus.wait_for(lambda e: e["type"] == "fill_result", 5, after)
            self.assertEqual(ev["data"]["status"], "cancelled")
            self.assertEqual(calls, [])                                # nothing reached the device
        finally:
            mgr.stop()

    def test_launcher_falls_back_when_the_unit_fails(self):               # hotkey fallback
        from unittest import mock
        from inkvault_app import launcher
        failed = mock.Mock(returncode=1, stderr="Failed to connect to bus")
        with mock.patch.object(launcher, "_unit_installed", return_value=True), \
                mock.patch.object(launcher.subprocess, "run", return_value=failed), \
                mock.patch.object(launcher, "_start_direct", return_value=(True, "started the daemon")) as direct:
            ok, how = launcher.start_daemon()
        self.assertTrue(ok)
        direct.assert_called_once()
        self.assertIn("Failed to connect", how)


class LayoutTitleTests(unittest.TestCase):
    def test_wrong_layout_titles(self):                                   # ml's keyboard-layout check (0ade927)
        from inkvault_app import filljob
        self.assertEqual(filljob.TITLES["wrong_layout"], "Switch to the US layout")
        self.assertEqual(flowjob.TITLES["wrong_layout"], "Switch to the US layout")
        board = FakeBoard()
        board.short = False
        bus = Bus()
        mgr = DeviceManager(bus, mock=board, poll_s=0.1, retry_s=0.1)
        mgr.start()
        notes = []
        try:
            self.assertTrue(wait(lambda: mgr.dev is not None))
            fr = filljob.FillRunner(bus, mgr, mode="stub", notifier=lambda t, b: notes.append((t, b)),
                                    flows=False, llm=False)
            fr._run_fill = lambda dev, delay=0, options=None: filljob._result(
                "wrong_layout", "The keyboard layout is not US: switch it, then press the hotkey again.", None)
            after = bus.last_id
            self.assertTrue(fr.start(source="hotkey")[0])
            ev = bus.wait_for(lambda e: e["type"] == "fill_result", 5, after)
            self.assertEqual(ev["data"]["status"], "wrong_layout")
            self.assertTrue(wait(lambda: notes))
            self.assertEqual(notes[-1][0], "InkVault — Switch to the US layout")
        finally:
            mgr.stop()


if __name__ == "__main__":
    unittest.main()
