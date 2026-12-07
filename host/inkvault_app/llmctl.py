"""llama-server lifecycle through host/tools/llm_server.sh, and doctor() health."""
import os
import subprocess
import threading
import time

from .filljob import load_agent

HERE = os.path.dirname(os.path.abspath(__file__))
LLM_SCRIPT = os.path.normpath(os.path.join(HERE, "..", "tools", "llm_server.sh"))
MODELS = ("1.7b", "0.6b")


class AgentHealth:
    def __init__(self, bus):
        self.bus = bus
        self.doctor = {}
        self.checked = None
        self.llm_action = None            # "starting 1.7b" / "stopping" while the script runs
        self.llm_message = None
        self._mu = threading.Lock()
        _, self._doctor_fn = load_agent()

    def state(self):
        return {"doctor": self.doctor, "checked": self.checked, "agent": self._doctor_fn is not None,
                "llm_action": self.llm_action, "llm_message": self.llm_message,
                "llm_script": os.path.exists(LLM_SCRIPT)}

    def refresh(self):
        if self._doctor_fn is None:
            self.doctor = {"error": "inkvault_agent not importable"}
        else:
            try:
                self.doctor = self._doctor_fn()
            except Exception as e:
                self.doctor = {"error": "%s: %s" % (e.__class__.__name__, e)}
        self.checked = time.time()
        self.bus.publish("agent", self.state())
        return self.doctor

    def refresh_async(self):
        threading.Thread(target=self.refresh, name="doctor", daemon=True).start()

    def llm(self, action, model="1.7b"):
        """start|stop llama-server in the background. Returns (accepted, message)."""
        if action not in ("start", "stop"):
            return False, "action must be start or stop"
        if action == "start" and model not in MODELS:
            return False, "model must be one of %s" % ", ".join(MODELS)
        if not os.path.exists(LLM_SCRIPT):
            return False, "llm_server.sh not found"
        with self._mu:
            if self.llm_action:
                return False, "busy: %s" % self.llm_action
            self.llm_action = "starting %s" % model if action == "start" else "stopping"
        self.bus.publish("agent", self.state())
        threading.Thread(target=self._run, args=(action, model), name="llm", daemon=True).start()
        return True, self.llm_action

    def _run(self, action, model):
        args = ["bash", LLM_SCRIPT, action] + ([model] if action == "start" else [])
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=300)
            out = (p.stdout.strip() or p.stderr.strip()).splitlines()
            self.llm_message = out[-1] if out else ("ok" if p.returncode == 0 else "failed")
        except Exception as e:
            self.llm_message = "%s: %s" % (e.__class__.__name__, e)
        finally:
            self.llm_action = None
        self.bus.publish("log", {"msg": "llama-server %s: %s" % (action, self.llm_message)})
        self.refresh()
