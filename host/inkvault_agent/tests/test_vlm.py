"""Visual brand signal without a model: encoded image, sanitised answer, risk only raised.

    cd host && python3 -m unittest discover -s inkvault_agent/tests -t . -v
"""
import io
import json
import unittest
from unittest import mock

from inkvault_agent import phishing, planner, vlm
from inkvault_agent.tests.test_planner import F, NORTHWIND, page

TITLES = ["Northwind Bank", "DevHub"]


def png(w=1280, h=720):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (11, 37, 69)).save(buf, "PNG")
    return buf.getvalue()


class FakeResp:
    def __init__(self, content):
        self.data = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
        self.status = 200

    def read(self, *a):
        return self.data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class VlmClientTest(unittest.TestCase):
    def test_encode_downscales(self):
        uri = vlm.Vlm.encode(png())
        self.assertTrue(uri.startswith("data:image/jpeg;base64,"))
        import base64
        from PIL import Image
        im = Image.open(io.BytesIO(base64.b64decode(uri.split(",", 1)[1])))
        self.assertEqual(im.width, vlm.MAX_WIDTH)

    def test_brand_answer_sanitised(self):
        v = vlm.Vlm()
        sent = {}

        def fake_urlopen(req, timeout=0):
            sent["body"] = json.loads(req.data)
            return FakeResp(json.dumps({"brand": "  Northwind   Bank "}))
        with mock.patch.object(vlm.urllib.request, "urlopen", fake_urlopen):
            self.assertEqual(v.brand(png()), "Northwind Bank")
        content = sent["body"]["messages"][0]["content"]
        self.assertEqual(content[0]["type"], "image_url")
        for answer in ('{"brand": null}', '{"brand": "unknown"}', "not json", '{"brand": 5}'):
            with mock.patch.object(vlm.urllib.request, "urlopen", lambda req, timeout=0, a=answer: FakeResp(a)):
                self.assertIsNone(v.brand(png()), answer)

    def test_local_only(self):
        with self.assertRaises(ValueError):
            vlm.Vlm("http://127.0.0.1.evil.example:8082")


class FakeVlm:
    def __init__(self, brand):
        self.b, self.calls = brand, 0

    def brand(self, png_bytes=None):
        self.calls += 1
        return self.b


class VisualSignalTest(unittest.TestCase):
    def test_logo_only_lookalike_gets_the_brand(self):
        # the title names no brand, the picture shows the bank's logo, the domain is foreign
        fs = page("secure-login-portal.localhost", "Sign in", NORTHWIND.fields)
        p = planner.build_plan(fs, known_titles=TITLES, vlm=FakeVlm("Northwind Bank"))
        self.assertEqual(p["page"]["looks_like"], "Northwind Bank")   # device look-alike check fires
        self.assertEqual(p["page"]["phishing"]["risk"], "medium")
        self.assertTrue(any("picture" in r for r in p["page"]["phishing"]["reasons"]))
        planner.validate(planner.public(p))
        from inkvault_agent.link import policy, wire
        from inkvault_agent.link.mock import DEFAULT_VAULT, load_vault
        decision = policy.decide(wire.plan_to_request(planner.public(p)), load_vault(DEFAULT_VAULT))
        self.assertEqual(decision.action, "block")

    def test_real_site_stays_low(self):
        p = planner.build_plan(NORTHWIND, known_titles=TITLES, vlm=FakeVlm("Northwind Bank"))
        self.assertEqual(p["page"]["phishing"]["risk"], "low")
        self.assertEqual(p["page"]["looks_like"], "Northwind Bank")

    def test_never_lowers(self):
        fs = page("n0rthwind-bank.localhost", "Sign in · Northwind Bank", NORTHWIND.fields)
        p = planner.build_plan(fs, known_titles=TITLES, vlm=FakeVlm("Totally Safe"))
        self.assertEqual(p["page"]["phishing"]["risk"], "high")
        self.assertEqual(p["page"]["looks_like"], "Northwind Bank")    # the text brand stays

    def test_picture_and_text_disagree(self):
        fs = page("contoso.localhost", "Sign in · Contoso", NORTHWIND.fields)
        risk, reasons = phishing.assess(fs, "Contoso", TITLES, visual="Fabrikam")
        self.assertEqual(risk, "medium")
        self.assertIn("picture shows Fabrikam", reasons[0])

    def test_only_on_login_like_pages(self):
        from inkvault_agent.tests.test_planner import UK, checkout
        v = FakeVlm("Northwind Bank")
        planner.build_plan(checkout(UK), known_titles=TITLES, vlm=v)
        self.assertEqual(v.calls, 0)


if __name__ == "__main__":
    unittest.main()
