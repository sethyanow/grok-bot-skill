import contextlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.parse
import uuid
from pathlib import Path
from unittest.mock import patch

import grokbot

# Key names match a live EnsureSandBox reply. Values are synthetic.
ENSURE_SANDBOX_REPLY = {
    "cluster": "us0",
    "tenantId": "fake-tenant",
    "podId": "fake-pod",
    "vncUrl": "https://vnc.invalid",
    "terminalsFolder": "/fake/terminals",
    "imageUpdateAvailable": False,
    "gatewayUrl": "https://gateway.invalid",
    "gatewayToken": "fake-gateway-token",
    "forkVncBaseUrl": "https://fork-vnc.invalid",
    "runState": "SAND_BOX_RUN_STATE_RUNNING",
    "egressTunnelOwnership": True,
    "image": {"registryTag": "fake-tag", "staticSnapshotPath": "fake-snapshot"},
    "gatewayPortToken": "fake-port-token",
    "egressTunnelPortToken": "fake-egress-token",
    "forkVncPortToken": "fake-fork-vnc-token",
    "credentialsRefreshAfterSeconds": 3600,
}

# Encrypted with `openssl kdf` and `openssl enc`, not with the code under test.
# All decrypt to "synthetic-access-token" unless noted.
KEYCHAIN_PASSWORD = "synthetic-keychain-password"
KWALLET_PASSWORD = "synthetic-kwallet-password"
MAC_TOKEN = "djEwNfkg9T4qTl3z8IuIVMJXFx0Y1jP8cK8Mu6xNoAHWOtQ="  # v10, Keychain password, 1003 iterations
LINUX_TOKEN = "djExR9EK3UHoZgrNA9K409AoBDcr2DwoDlsBxapucGMYv9E="  # v11, KWallet password, 1 iteration
MAC_TOKENS_WITH_INVALID_PLAINTEXT = (
    "djEwRVDplftlg8FDuOAxAfSw/A==",  # padding only, so the token is empty
    "djEwG0wME2k5q3yi1zPJOuSTDA==",  # not UTF-8 after unpadding
    "djEwELOj82Tv81OGV8Nh5wr0Vw==",  # invalid padding
)

FAKE_KEYRING_COMMANDS = {
    "security": ("find-generic-password -s Grok Bot Safe Storage -a Grok Bot Key -w", KEYCHAIN_PASSWORD),
    "kwallet-query": ("-r Chromium Safe Storage -f Chromium Keys kdewallet", KWALLET_PASSWORD),
}

# kwallet-query is a Qt program. With no display it exits before it reads the wallet,
# unless Qt is told to use a platform that needs no display.
HEADLESS_QT_CHECKS = {
    "kwallet-query": (
        'if [ -z "$DISPLAY$WAYLAND_DISPLAY" ] && [ "$QT_QPA_PLATFORM" != offscreen ]; then\n'
        '  echo "qt.qpa.xcb: could not connect to display" >&2\n'
        "  exit 1\n"
        "fi\n"
    ),
}

APP_DIRS = {"darwin": "Library/Application Support/Grok Bot", "linux": ".config/Grok Bot"}


class AppHome:
    """A temporary home directory with Grok Bot app files and fake keyring commands.

    The fake commands shadow the real ones on PATH, so tests never read a real keyring.
    """

    def __init__(self, platform, *, keyring_unlocked=True, xdg_config_home=False):
        self.platform = platform
        self.keyring_unlocked = keyring_unlocked
        self.xdg_config_home = xdg_config_home

    def __enter__(self):
        self.stack = contextlib.ExitStack()
        home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        bin_dir = home / "bin"
        bin_dir.mkdir()
        for command, (expected_args, password) in FAKE_KEYRING_COMMANDS.items():
            script = bin_dir / command
            if self.keyring_unlocked:
                script.write_text(
                    f'#!/bin/sh\n{HEADLESS_QT_CHECKS.get(command, "")}'
                    f'[ "$*" = "{expected_args}" ] || exit 44\nprintf "%s\\n" "{password}"\n'
                )
            else:
                script.write_text(f'#!/bin/sh\necho "{password}"\necho "{command}: synthetic-access-token" >&2\nexit 1\n')
            script.chmod(0o755)
        self.stack.enter_context(patch.dict(os.environ, {"HOME": str(home), "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}))
        for name in ("XDG_CONFIG_HOME", "DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM"):
            os.environ.pop(name, None)
        if self.xdg_config_home:
            os.environ["XDG_CONFIG_HOME"] = str(home / "xdg")
            self.app_dir = home / "xdg" / "Grok Bot"
        else:
            self.app_dir = home / APP_DIRS.get(self.platform, "unused")
        self.app_dir.mkdir(parents=True)
        self.stack.enter_context(patch.object(grokbot.sys, "platform", self.platform))
        return self

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)

    def write(self, name, value):
        (self.app_dir / name).write_text(value if isinstance(value, str) else json.dumps(value))


def accounts_store(token):
    return {"cursor-accounts": json.dumps({"active": "current", "accounts": {"current": {"cursor-access-token": token}}})}


class FakeBackend:
    """Replaces urlopen. Routes requests by URL path and records them."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        path = urllib.parse.urlsplit(request.full_url).path
        if path not in self.routes:
            raise urllib.error.HTTPError(request.full_url, 404, "not found", {}, io.BytesIO(b"{}"))
        route = self.routes[path]
        body = json.loads(request.data) if request.data else None
        reply = route(body) if callable(route) else route
        return io.BytesIO(reply if isinstance(reply, FakeBackend.Raw) else json.dumps(reply).encode())

    @staticmethod
    def fail(error):
        def route(_):
            raise error
        return route

    @staticmethod
    def raw(payload):
        return lambda _: FakeBackend.Raw(payload)

    class Raw(bytes):
        pass

    def requests_to(self, path):
        return [r for r in self.requests if urllib.parse.urlsplit(r.full_url).path == path]


class FakeGrokBot:
    """A signed-in Grok Bot app and its backend, faked at the file, keyring and HTTP boundaries.

    A sent message starts a turn. Each listAgents call takes the next value from turn_states
    as the bot's isRunning. The bot replies when the turn ends after it was seen running.
    """

    MESSAGE_ID = "a6eb9092-1043-4839-a057-27c59f12872a"
    SECRETS = ("synthetic-access-token", "fake-gateway-token", "fake-port-token", "gateway.invalid")

    def __init__(self, *, ensure_reply=ENSURE_SANDBOX_REPLY):
        self.agents = [{"id": "agent-1", "name": "Reed", "isRunning": False}]
        self.transcript = [{"id": "old-1", "kind": "message", "role": "assistant", "text": "Earlier reply"}]
        self.delivery = "GROK_BOT_USER_MESSAGE_DELIVERY_ACCEPTED_BOX"
        self.turn_states = [False, True, False]
        self.turn = []
        self.gateway_fails_after_send = False
        self.run_state = "SAND_BOX_RUN_STATE_RUNNING"
        self.backend = FakeBackend({
            "/aiserver.v1.DashboardService/GetSandAccessStatus": {"state": "SAND_ACCESS_STATE_GRANTED"},
            "/aiserver.v1.GrokBotService/GetSandBoxRunState": lambda _: {"state": self.run_state},
            "/aiserver.v1.GrokBotService/EnsureSandBox": lambda _: self.ensure(ensure_reply),
            "/aiserver.v1.GrokBotService/SendGrokBotUserMessage": self.receive,
            "/health": {"ok": True, "isBusy": False, "activeAgentId": "agent-1"},
            "/api/listAgents": lambda _: {"agents": self.list_agents()},
            "/api/getAgentTranscript": lambda _: {"entries": list(self.transcript)},
        })

    def ensure(self, reply):
        self.run_state = "SAND_BOX_RUN_STATE_RUNNING"
        return reply

    def receive(self, body):
        self.transcript.append({"id": body["messageId"], "kind": "message", "role": "user", "text": body["text"]})
        self.turn = list(self.turn_states)
        self.seen_running = False
        return {"delivery": self.delivery}

    def list_agents(self):
        if self.gateway_fails_after_send and self.turn:
            raise urllib.error.URLError("private-url")
        if self.turn:
            running = self.turn.pop(0)
            self.seen_running = self.seen_running or running
            self.agents[0]["isRunning"] = running
            if self.seen_running and not running:
                self.turn = []
                self.transcript.append({"id": "reply-1", "kind": "message", "role": "assistant", "text": "Done"})
        return [dict(agent) for agent in self.agents]

    def run(self, *argv, platform="linux", keyring_unlocked=True):
        """Run the CLI. Return the exit code, parsed stdout, and stderr."""
        stdout, stderr = io.StringIO(), io.StringIO()
        code = 0
        with AppHome(platform, keyring_unlocked=keyring_unlocked) as app, patch.object(
            grokbot.urllib.request, "urlopen", self.backend
        ), patch.object(
            grokbot.sys, "argv", ["grokbot.py", *argv]
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            app.write("sand-secrets.json", accounts_store(MAC_TOKEN if platform == "darwin" else LINUX_TOKEN))
            app.write("desktop-status.json", {"appVersion": "1.7.0"})
            try:
                grokbot.main()
            except SystemExit as exc:
                code = exc.code
        output = json.loads(stdout.getvalue()) if stdout.getvalue() else None
        return code, output, stderr.getvalue()

    def send_message(self, command="send", **options):
        args = [command, "--name", "Reed", "--prompt", "Hello", "--message-id", self.MESSAGE_ID]
        for name, value in options.items():
            args += ["--" + name.replace("_", "-"), str(value)]
        return self.run(*args)


class SessionTest(unittest.TestCase):
    blob = MAC_TOKEN

    def decrypt(self, value, platform="darwin"):
        with AppHome(platform) as app:
            app.write("sand-secrets.json", value)
            return grokbot._decrypt_access_token()

    def test_legacy_scoped_token(self):
        self.assertEqual(self.decrypt({"cursor-access-token": "scoped:v1:" + "a" * 64 + ":" + self.blob}), "synthetic-access-token")

    def test_unscoped_token(self):
        self.assertEqual(self.decrypt({"cursor-access-token": self.blob}), "synthetic-access-token")

    def test_active_account_wins_over_stale_legacy_token(self):
        self.assertEqual(self.decrypt({
            "cursor-access-token": "stale-token",
            "cursor-accounts": json.dumps({"active": "current", "accounts": {
                "other": {"cursor-access-token": "wrong-token"},
                "current": {"cursor-access-token": self.blob},
            }}),
        }), "synthetic-access-token")

    def test_missing_active_account_never_chooses_another_account(self):
        for active in (None, "missing", [], ""):
            with self.subTest(active=active), self.assertRaises(grokbot.GrokBotError):
                self.decrypt({"cursor-accounts": json.dumps({"active": active, "accounts": {
                    "saved": {"cursor-access-token": self.blob},
                }})})

    def test_invalid_accounts_never_fall_back_to_legacy_token(self):
        for accounts in ("invalid-json", "null", "[]", "{}", {}, "", 12):
            with self.subTest(accounts=accounts), self.assertRaises(grokbot.GrokBotError):
                self.decrypt({"cursor-access-token": "scoped:v1:" + "a" * 64 + ":" + self.blob, "cursor-accounts": accounts})

    def test_malformed_store_and_envelopes_raise_controlled_errors(self):
        for value in ([], None, {}, {"cursor-access-token": "scoped:v1:missing-payload"},
                      {"cursor-access-token": self.blob + "!"}, {"cursor-access-token": "djEw"}):
            with self.subTest(value=value), self.assertRaises(grokbot.GrokBotError):
                self.decrypt(value)

    def test_empty_or_invalid_decrypted_text_is_rejected(self):
        for blob in MAC_TOKENS_WITH_INVALID_PLAINTEXT:
            with self.subTest(blob=blob), self.assertRaises(grokbot.GrokBotError):
                self.decrypt({"cursor-access-token": "scoped:v1:" + "a" * 64 + ":" + blob})

    def test_missing_store_has_actionable_error(self):
        for platform in ("darwin", "linux"):
            with self.subTest(platform=platform), AppHome(platform), self.assertRaisesRegex(grokbot.GrokBotError, "Open Grok Bot"):
                grokbot._decrypt_access_token()

    def test_linux_kwallet_session(self):
        self.assertEqual(self.decrypt(accounts_store(LINUX_TOKEN), platform="linux"), "synthetic-access-token")

    def test_linux_app_files_follow_xdg_config_home(self):
        with AppHome("linux", xdg_config_home=True) as app:
            app.write("sand-secrets.json", accounts_store(LINUX_TOKEN))
            self.assertEqual(grokbot._decrypt_access_token(), "synthetic-access-token")

    def test_locked_keyring_has_actionable_error(self):
        for platform, token, keyring in (("darwin", MAC_TOKEN, "Keychain"), ("linux", LINUX_TOKEN, "KWallet")):
            with self.subTest(platform=platform), AppHome(platform, keyring_unlocked=False) as app:
                app.write("sand-secrets.json", accounts_store(token))
                with self.assertRaisesRegex(grokbot.GrokBotError, keyring):
                    grokbot._decrypt_access_token()

    def test_token_from_another_keyring_is_reported_as_unsupported(self):
        for platform, token in (("linux", MAC_TOKEN), ("darwin", LINUX_TOKEN)):
            with self.subTest(platform=platform), self.assertRaisesRegex(grokbot.GrokBotError, "not supported"):
                self.decrypt(accounts_store(token), platform=platform)

    def test_unsupported_platform_is_reported(self):
        with AppHome("win32"), self.assertRaisesRegex(grokbot.GrokBotError, "macOS and Linux"):
            grokbot._decrypt_access_token()


class StatusTest(unittest.TestCase):
    def test_status_reports_access_box_and_health_without_a_display(self):
        for platform in ("darwin", "linux"):
            with self.subTest(platform=platform):
                code, output, _ = FakeGrokBot().run("status", platform=platform)
                self.assertEqual(code, 0)
                self.assertEqual(output["access"], "SAND_ACCESS_STATE_GRANTED")
                self.assertEqual(output["box"], "SAND_BOX_RUN_STATE_RUNNING")
                self.assertTrue(output["health"]["ok"])

    def test_keyring_failure_reports_exit_status_without_command_output(self):
        for platform, command in (("darwin", "security"), ("linux", "kwallet-query")):
            with self.subTest(platform=platform):
                code, output, stderr = FakeGrokBot().run("status", platform=platform, keyring_unlocked=False)
                self.assertEqual(code, 1)
                self.assertIsNone(output)
                message = json.loads(stderr)["error"]
                self.assertNotIn("synthetic-access-token", stderr)
                self.assertNotIn(FAKE_KEYRING_COMMANDS[command][1], stderr)
                self.assertIn(command, message)
                self.assertIn("status 1", message)

    def test_status_reports_box_state_after_waking_it(self):
        bot = FakeGrokBot()
        bot.run_state = "SAND_BOX_RUN_STATE_HIBERNATED"
        code, output, _ = bot.run("status")
        self.assertEqual(code, 0)
        self.assertEqual(output["box"], "SAND_BOX_RUN_STATE_RUNNING")

    def test_list_returns_bots(self):
        code, output, _ = FakeGrokBot().run("list")
        self.assertEqual(code, 0)
        self.assertEqual([(bot["id"], bot["name"]) for bot in output], [("agent-1", "Reed")])

    def test_output_never_contains_credentials(self):
        for argv in (["status"], ["list"], ["transcript", "--name", "Reed"]):
            with self.subTest(argv=argv):
                bot = FakeGrokBot()
                _, output, stderr = bot.run(*argv)
                for secret in FakeGrokBot.SECRETS:
                    self.assertNotIn(secret, json.dumps(output) + stderr)


class GatewayAuthTest(unittest.TestCase):
    def gateway_headers(self, ensure_reply):
        bot = FakeGrokBot(ensure_reply=ensure_reply)
        code, _, stderr = bot.run("list")
        self.assertEqual(code, 0, stderr)
        (request,) = bot.backend.requests_to("/api/listAgents")
        return {name.lower(): value for name, value in request.header_items()}

    def test_port_token_reply_authenticates_gateway_with_port_token(self):
        headers = self.gateway_headers(ENSURE_SANDBOX_REPLY)
        self.assertEqual(headers["x-anyrun-port-token"], "fake-port-token")
        self.assertEqual(headers["authorization"], "Bearer fake-gateway-token")
        self.assertNotIn("x-anyrun-network-token", headers)

    def test_network_token_reply_authenticates_gateway_with_network_token(self):
        headers = self.gateway_headers(dict(ENSURE_SANDBOX_REPLY, networkToken="fake-network-token", gatewayPortToken=""))
        self.assertEqual(headers["x-anyrun-network-token"], "fake-network-token")
        self.assertNotIn("x-anyrun-port-token", headers)

    def test_reply_without_gateway_credentials_is_reported_as_starting(self):
        bot = FakeGrokBot(ensure_reply=dict(ENSURE_SANDBOX_REPLY, gatewayPortToken="", gatewayToken=""))
        code, _, stderr = bot.run("list")
        self.assertEqual(code, 1)
        self.assertIn("starting", json.loads(stderr)["error"])


class SendTest(unittest.TestCase):
    def test_send_delivers_through_backend_and_preserves_message_id(self):
        bot = FakeGrokBot()
        code, output, _ = bot.send_message()
        self.assertEqual(code, 0)
        self.assertTrue(output["accepted"])
        self.assertEqual(output["messageId"], FakeGrokBot.MESSAGE_ID)
        (request,) = bot.backend.requests_to("/aiserver.v1.GrokBotService/SendGrokBotUserMessage")
        self.assertTrue(request.full_url.startswith(grokbot.BACKEND))
        body = json.loads(request.data)
        self.assertEqual(body["agentId"], "agent-1")
        self.assertEqual(body["text"], "Hello")
        self.assertEqual(body["messageId"], FakeGrokBot.MESSAGE_ID)
        self.assertGreater(int(body["sentAtMs"]), 0)

    def test_send_without_message_id_generates_one(self):
        bot = FakeGrokBot()
        code, output, _ = bot.run("send", "--name", "Reed", "--prompt", "Hello")
        self.assertEqual(code, 0)
        self.assertEqual(str(uuid.UUID(output["messageId"])), output["messageId"])

    def test_all_accepted_delivery_values(self):
        for delivery in (1, 2, 3, "ACCEPTED_BOX", "ACCEPTED_TEMPORAL", "DUPLICATE",
                         "GROK_BOT_USER_MESSAGE_DELIVERY_ACCEPTED_BOX",
                         "GROK_BOT_USER_MESSAGE_DELIVERY_ACCEPTED_TEMPORAL",
                         "GROK_BOT_USER_MESSAGE_DELIVERY_DUPLICATE"):
            with self.subTest(delivery=delivery):
                bot = FakeGrokBot()
                bot.delivery = delivery
                code, output, _ = bot.send_message()
                self.assertEqual(code, 0)
                self.assertTrue(output["accepted"])

    def test_refused_unknown_and_malformed_delivery_fail(self):
        for delivery in (0, 4, "REFUSED", "UNSPECIFIED", None, True, [], {}):
            with self.subTest(delivery=delivery):
                bot = FakeGrokBot()
                bot.delivery = delivery
                code, _, stderr = bot.send_message()
                self.assertEqual(code, 1)
                self.assertIn(FakeGrokBot.MESSAGE_ID, json.loads(stderr)["error"])

    def test_network_failure_during_send_includes_reusable_message_id(self):
        bot = FakeGrokBot()
        bot.backend.routes["/aiserver.v1.GrokBotService/SendGrokBotUserMessage"] = FakeBackend.fail(TimeoutError("private-url"))
        code, _, stderr = bot.send_message()
        self.assertEqual(code, 1)
        self.assertIn("--message-id " + FakeGrokBot.MESSAGE_ID, stderr)
        self.assertNotIn("private-url", stderr)


class ChatTest(unittest.TestCase):
    def test_chat_waits_through_queued_idle_state_and_returns_reply(self):
        bot = FakeGrokBot()
        code, output, _ = bot.send_message("chat", poll=0.001, timeout=30)
        self.assertEqual(code, 0)
        self.assertEqual(output["messageId"], FakeGrokBot.MESSAGE_ID)
        self.assertFalse(output["timedOut"])
        self.assertFalse(output["stillRunning"])
        self.assertIn("Done", [entry["text"] for entry in output["newEntries"]])
        self.assertNotIn("Earlier reply", [entry["text"] for entry in output["newEntries"]])

    def test_no_observed_run_is_reported_as_unconfirmed_timeout(self):
        bot = FakeGrokBot()
        bot.turn_states = [False] * 100_000
        code, output, _ = bot.send_message("chat", poll=0.001, timeout=0.05)
        self.assertEqual(code, 0)
        self.assertTrue(output["timedOut"])
        self.assertFalse(output["stillRunning"])

    def test_still_running_bot_is_reported(self):
        bot = FakeGrokBot()
        bot.turn_states = [True] * 100_000
        code, output, _ = bot.send_message("chat", poll=0.001, timeout=0.05)
        self.assertEqual(code, 0)
        self.assertTrue(output["timedOut"])
        self.assertTrue(output["stillRunning"])

    def test_poll_failure_retains_accepted_message_id(self):
        bot = FakeGrokBot()
        bot.gateway_fails_after_send = True
        code, _, stderr = bot.send_message("chat", poll=0.001, timeout=30)
        self.assertEqual(code, 1)
        error = json.loads(stderr)["error"]
        self.assertIn(FakeGrokBot.MESSAGE_ID, error)
        self.assertIn("accepted", error)
        self.assertNotIn("private-url", error)


class ErrorTest(unittest.TestCase):
    ROUTES = (
        "/aiserver.v1.DashboardService/GetSandAccessStatus",
        "/aiserver.v1.GrokBotService/EnsureSandBox",
        "/api/listAgents",
    )

    def run_with_failure(self, route, failure):
        bot = FakeGrokBot()
        bot.backend.routes[route] = failure
        argv = ["status"] if "Dashboard" in route else ["list"]
        code, output, stderr = bot.run(*argv)
        self.assertEqual(code, 1)
        self.assertIsNone(output)
        return json.loads(stderr)["error"]

    def test_network_errors_are_controlled(self):
        for route in self.ROUTES:
            for error in (urllib.error.URLError("private-url"), TimeoutError("private-url")):
                with self.subTest(route=route, error=error):
                    self.assertNotIn("private-url", self.run_with_failure(route, FakeBackend.fail(error)))

    def test_invalid_json_is_controlled(self):
        for route in self.ROUTES:
            with self.subTest(route=route):
                self.assertIn("invalid JSON", self.run_with_failure(route, FakeBackend.raw(b"not-json")))

    def test_http_error_keeps_known_code_and_drops_server_text(self):
        error = urllib.error.HTTPError(
            "https://private.invalid", 403, "secret", {}, io.BytesIO(b'{"code":"permission_denied","message":"secret"}')
        )
        message = self.run_with_failure("/api/listAgents", FakeBackend.fail(error))
        self.assertIn("HTTP 403: permission_denied", message)
        self.assertNotIn("secret", message)
        self.assertNotIn("private.invalid", message)

    def test_untrusted_error_bodies_are_never_echoed(self):
        for raw in ("private-token", '"private-token"', '["private-token"]',
                    '{"message":"private-token","details":[{"debug":{"error":"private-token"}}]}',
                    '{"error":"private-token"}', '{"code":"private-token"}'):
            with self.subTest(raw=raw):
                error = urllib.error.HTTPError("https://x.invalid", 500, "x", {}, io.BytesIO(raw.encode()))
                self.assertNotIn("private-token", self.run_with_failure("/api/listAgents", FakeBackend.fail(error)))


class ClientVersionTest(unittest.TestCase):
    def sent_version(self, platform, status_file_text):
        backend = FakeBackend({"/Service/Method": {}})
        with AppHome(platform) as app, patch.object(grokbot.urllib.request, "urlopen", backend):
            if status_file_text is not None:
                app.write("desktop-status.json", status_file_text)
            grokbot._connect("fake-access", "Service", "Method")
        (request,) = backend.requests
        return dict(request.header_items())["X-cursor-client-version"]

    def test_backend_calls_send_the_installed_app_version(self):
        status = {"version": 1, "pid": 1, "signedIn": True, "startedAtMs": 1, "appVersion": "4.5.6"}
        for platform in ("darwin", "linux"):
            with self.subTest(platform=platform):
                self.assertEqual(self.sent_version(platform, json.dumps(status)), "4.5.6")

    def test_unreadable_app_status_still_sends_a_version(self):
        for text in (None, "not-json", "[]", '{"appVersion": 7}', '{"appVersion": ""}'):
            with self.subTest(text=text):
                self.assertTrue(self.sent_version("darwin", text))


class ArgumentTest(unittest.TestCase):
    def test_invalid_arguments_fail_before_contacting_grok_bot(self):
        for args in (
            ["send", "--prompt", "Hello"],
            ["send", "--name", "Reed", "--id", "agent-1", "--prompt", "Hello"],
            ["send", "--name", "Reed", "--prompt", "Hello", "--message-id", "bad-id"],
            ["chat", "--name", "Reed", "--prompt", "Hello", "--poll", "-1"],
            ["chat", "--name", "Reed", "--prompt", "Hello", "--poll", "nan"],
            ["chat", "--name", "Reed", "--prompt", "Hello", "--poll", "inf"],
            ["chat", "--name", "Reed", "--prompt", "Hello", "--timeout", "0"],
            ["transcript", "--name", "Reed", "--limit", "-1"],
        ):
            with self.subTest(args=args):
                bot = FakeGrokBot()
                code, _, _ = bot.run(*args)
                self.assertEqual(code, 2)
                self.assertEqual(bot.backend.requests, [])


if __name__ == "__main__":
    unittest.main()
