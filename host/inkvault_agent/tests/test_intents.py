"""Intent commands without a browser or a device.

    cd host && python3 -m unittest discover -s inkvault_agent/tests -t . -v
"""
import unittest
from types import SimpleNamespace
from unittest import mock

from inkvault_agent import intents
from inkvault_agent.model import FieldSet


class ListOnlyDevice:
    """A link library without GET (titles only)."""
    def __init__(self):
        self._entries = [(1, 1, 0, "Northwind Bank"), (2, 1, 0, "DevHub"), (3, 5, 0, "Personal"),
                         (4, 1, 0, "Router")]
        self._urls = {1: "https://northwind-bank.localhost", 2: "https://devhub.localhost",
                      4: "javascript:alert(1)"}

    def entries(self):
        return list(self._entries)


class FakeDevice(ListOnlyDevice):
    def get(self, eid):
        return {"title": dict((e[0], e[3]) for e in self._entries)[eid], "url": self._urls.get(eid)}


class ParseTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(intents.parse("Log me into DevHub"), ("login", "devhub"))
        self.assertEqual(intents.parse("please sign in to my Northwind Bank account"), ("login", "northwind bank"))
        self.assertEqual(intents.parse("open devhub"), ("login", "devhub"))
        self.assertEqual(intents.parse("fill in my address here"), ("fill_here", "address"))
        self.assertEqual(intents.parse("what is the weather"), (None, None))

    def test_match_title(self):
        titles = ["Northwind Bank", "DevHub"]
        self.assertEqual(intents.match_title("devhub", titles), "DevHub")
        self.assertEqual(intents.match_title("northwind", titles), "Northwind Bank")
        self.assertEqual(intents.match_title("dev hub", titles), "DevHub")
        self.assertEqual(intents.match_title("devhbu", titles), "DevHub")          # close spelling
        self.assertIsNone(intents.match_title("gitlab", titles))
        llm = SimpleNamespace(choose=lambda target, ts: "https://evil.example")
        self.assertIsNone(intents.match_title("my code site", titles, llm=llm))   # only titles count
        llm = SimpleNamespace(choose=lambda target, ts: "DevHub")
        self.assertEqual(intents.match_title("my code site", titles, llm=llm), "DevHub")


class RunIntentTest(unittest.TestCase):
    def run_intent(self, text, flow_result=None, dev=None):
        from inkvault_agent import flow
        opened, flows = [], []

        def fake_wait(domain, app=None, timeout=0, need_fields=True, poll=0, not_url=None):
            return FieldSet(source="atspi", domain=domain)

        def fake_flow(device, options=None, fieldset=None):
            flows.append(fieldset)
            return flow_result or flow.FlowResult("done", "Signed in on devhub.localhost.")

        with mock.patch.object(intents, "open_url", lambda url, browser=None: opened.append(url)), \
                mock.patch.object(intents, "wait_for_page", fake_wait), \
                mock.patch.object(flow, "run_flow", fake_flow), \
                mock.patch.object(intents.fillmod, "_llm_from_options", lambda o: None):
            res = intents.run_intent(dev or FakeDevice(), text, options={"llm": False})
        return res, opened, flows

    def test_url_comes_from_the_entry(self):
        res, opened, flows = self.run_intent("log me into devhub")
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(opened, ["https://devhub.localhost"])
        self.assertEqual(res.site, "DevHub")
        self.assertEqual(flows[0].domain, "devhub.localhost")          # the flow starts on that page

    def test_unknown_and_non_web_entries(self):
        res, opened, _ = self.run_intent("log me into gitlab")
        self.assertEqual(res.status, "unknown_site")
        self.assertIn("DevHub", res.message)
        self.assertEqual(opened, [])
        res, opened, _ = self.run_intent("log me into router")       # javascript: URL is never opened
        self.assertEqual(res.status, "unknown_site")
        self.assertEqual(opened, [])

    def test_flow_outcome_is_reported(self):
        from inkvault_agent import flow
        res, _, _ = self.run_intent("log me into devhub", flow.FlowResult("blocked", "Blocked by the device."))
        self.assertEqual(res.status, "blocked")
        self.assertIn("Blocked", res.message)

    def test_link_without_get(self):
        res, opened, _ = self.run_intent("log me into devhub", dev=ListOnlyDevice())
        self.assertEqual(res.status, "error")
        self.assertIn("Device.get", res.message)
        self.assertEqual(opened, [])

    def test_not_understood(self):
        res, _, _ = self.run_intent("make coffee")
        self.assertEqual(res.status, "not_understood")


if __name__ == "__main__":
    unittest.main()
