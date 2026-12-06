"""Live checks against the signed-in Grok Bot desktop app.

Opt-in with GROKBOT_LIVE=1. These tests run only read-only commands, but they
wake a hibernated cloud computer.
"""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import urlsplit

import grokbot

SCRIPT = Path(__file__).with_name("grokbot.py")
NOT_READY_HINT = "Open Grok Bot, sign in, and wait until the computer is running. Then run the live tests again."


@unittest.skipUnless(os.environ.get("GROKBOT_LIVE") == "1", "set GROKBOT_LIVE=1 to test against the signed-in Grok Bot app")
class LiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            access = grokbot._decrypt_access_token()
            box = grokbot._connect(access, "aiserver.v1.GrokBotService", "EnsureSandBox", {})
        except grokbot.GrokBotError as exc:
            raise AssertionError(f"No usable Grok Bot session: {exc} {NOT_READY_HINT}") from exc
        values = [access, box.get("gatewayToken"), box.get("gatewayPortToken"), box.get("networkToken"), box.get("gatewayUrl")]
        host = urlsplit(box.get("gatewayUrl") or "").hostname
        cls.secrets = [value for value in values + [host] if isinstance(value, str) and value]

    def cli(self, *argv):
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *argv], capture_output=True, text=True, timeout=180, check=False
        )
        for secret in self.secrets:
            self.assertNotIn(secret, proc.stdout + proc.stderr, f"{argv[0]} output contains a credential")
        if proc.returncode != 0:
            self.fail(f"{argv[0]} exited {proc.returncode}: {proc.stderr.strip()}\n{NOT_READY_HINT}")
        return json.loads(proc.stdout)

    def test_status_reports_running_signed_in_computer(self):
        status = self.cli("status")
        self.assertEqual(status["access"], "SAND_ACCESS_STATE_GRANTED")
        self.assertEqual(status["box"], "SAND_BOX_RUN_STATE_RUNNING", NOT_READY_HINT)
        self.assertTrue(status["health"]["ok"], f"Gateway health check failed: {status}\n{NOT_READY_HINT}")

    def test_list_returns_bots(self):
        bots = self.cli("list")
        self.assertIsInstance(bots, list)
        for bot in bots:
            self.assertIsInstance(bot["id"], str)
            self.assertIsInstance(bot["name"], str)


if __name__ == "__main__":
    unittest.main()
