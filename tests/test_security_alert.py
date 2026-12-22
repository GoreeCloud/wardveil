"""Tests for Wardveil alert delivery. Only loopback connections are used."""
import contextlib
import datetime as dt
import http.server
import importlib.util
import io
import json
import pathlib
import re
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


alert = load("wardveil_alert", "tools/alert/wardveil_alert.py")
NOW = dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.timezone.utc)
NTFY = {"type": "ntfy", "url": "http://127.0.0.1:2586", "topic": "alerts", "token_file": "~/token"}
SMTP = {"type": "smtp", "host": "smtp.example.com", "port": 465, "username": "sender@example.com",
        "recipient": "owner@example.com", "password_file": "~/password"}


def config(**changes):
    return {"schema": alert.CONFIG_SCHEMA, "label": "Server", "heartbeat_file": None, "reminder_hours": 24,
            "source": {"type": "pulse", "path": "~/latest.json", "max_age_minutes": 45},
            "channels": [NTFY, SMTP], **changes}


class Workspace(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = pathlib.Path(temporary.name)
        self.dir.chmod(0o700)

    def write(self, name, data, mode=0o600):
        path = self.dir / name
        path.write_text(data if type(data) is str else json.dumps(data))
        path.chmod(mode)
        return path


class ConfigTests(Workspace):
    def test_valid_and_shipped_examples(self):
        alert.load_config(self.write("c", config()))
        for name in ("alert.example.json", "watcher.example.json"):
            alert.load_config(self.write("e", (ROOT / "deploy/alert" / name).read_text()))

    def test_rejects_unsafe_configuration(self):
        ntfy = lambda **c: config(channels=[{**NTFY, **c}])
        smtp = lambda **c: config(channels=[{**SMTP, **c}])
        cases = {
            "unknown field": config(extra=1), "no channel": config(channels=[]), "duplicate": config(channels=[NTFY, NTFY]),
            "label injection": config(label="a\nBcc: x"), "public cleartext": ntfy(url="http://8.8.8.8"),
            "cleartext name": ntfy(url="http://ntfy.example.com"), "credentials in url": ntfy(url="https://u:p@example.com"),
            "path": ntfy(url="https://example.com/x"), "scheme": ntfy(url="file:///etc"), "topic": ntfy(topic="a/b"),
            "inline token": ntfy(token="secret"), "address injection": smtp(recipient="a@example.com\nBcc: b@example.com"),
            "relative secret": smtp(password_file="x"), "boolean port": smtp(port=True), "zero reminder": config(reminder_hours=0),
        }
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(alert.Blocked):
                alert.load_config(self.write("c", value))
        for url in ("https://ntfy.example.com", "http://100.64.0.1:2586", "http://[::1]:2586"):
            alert.load_config(self.write("c", ntfy(url=url)))
        with self.assertRaises(alert.Blocked):
            alert.load_config(self.write("c", config(), 0o644))


class SourceTests(Workspace):
    def read(self, data, kind="pulse"):
        path = self.write("r", data)
        return alert.read_source({"type": kind, "path": str(path), "max_age_minutes": 45}, NOW)

    def test_reports(self):
        report = {"schema": alert.PULSE_SCHEMA, "timestamp_utc": NOW.isoformat(), "open": ["reboot_required"]}
        self.assertEqual(self.read(report)[1], ["reboot_required"])
        silent = ("", ["monitor_silent"])
        self.assertEqual(self.read({**report, "timestamp_utc": (NOW - dt.timedelta(minutes=46)).isoformat()}), silent)
        self.assertEqual(self.read({**report, "timestamp_utc": (NOW + dt.timedelta(minutes=1)).isoformat()}), silent)
        self.assertEqual(self.read({**report, "open": ["bad\nsubject"]}), silent)
        self.assertEqual(self.read({**report, "schema": "x"}), silent)
        self.assertEqual(self.read("{"), silent)
        self.assertEqual(alert.read_source({"type": "pulse", "path": str(self.dir / "none"), "max_age_minutes": 45}, NOW), silent)

    def test_matches_pulse_program(self):
        pulse = load("wardveil_pulse", "tools/pulse/wardveil_pulse.py")
        self.assertEqual(alert.PULSE_SCHEMA, pulse.REPORT_SCHEMA)
        emitted = set(re.findall(r'"([a-z_]+)(?=[":])', (ROOT / "tools/pulse/wardveil_pulse.py").read_text()))
        unnamed = {n for n in emitted if re.search(r"_(unknown|stale|inactive|failed|changed|unexpected|required|unhealthy)$", n)} - set(alert.GENERAL)
        self.assertEqual(unnamed, set())


class ConfirmTests(unittest.TestCase):
    def step(self, state, stamp, *found):
        return alert.confirm(state, stamp, list(found))

    def test_flapping_is_ignored_and_real_changes_are_kept(self):
        s = alert.new_state()
        self.assertEqual(self.step(s, "1", "unit_failed:a"), [])
        self.assertEqual(self.step(s, "1", "unit_failed:a"), [])  # Same report again.
        self.assertEqual(self.step(s, "2"), [])
        self.assertEqual(self.step(s, "3", "unit_failed:a"), [])
        self.assertEqual(self.step(s, "4", "unit_failed:a"), ["unit_failed:a"])
        self.assertEqual(self.step(s, "5"), ["unit_failed:a"])
        self.assertEqual(self.step(s, "6"), [])

    def test_intrusion_signs_are_immediate(self):
        for finding in ("watched_file_changed:k", "extra_uid_zero:x", "listener_unexpected:tcp/1@any"):
            self.assertEqual(self.step(alert.new_state(), "1", finding), [finding])

    def test_silence_does_not_clear_problems(self):
        s = alert.new_state()
        self.step(s, "1", "reboot_required"); self.step(s, "2", "reboot_required")
        self.assertEqual(self.step(s, "", "monitor_silent"), ["monitor_silent", "reboot_required"])
        self.assertEqual(self.step(s, "3", "reboot_required"), ["reboot_required"])


class DeliverTests(unittest.TestCase):
    def setUp(self):
        self.sent, self.down = [], set()
        make = lambda name: lambda channel, title, body, urgent: self.send(name, title, body, urgent)
        self.senders = {"ntfy": (make("ntfy"), False), "smtp": (make("smtp"), True)}
        self.state = alert.new_state()

    def send(self, name, title, body, urgent):
        if name in self.down:
            raise OSError("private detail")
        self.sent.append((name, title, body, urgent))

    def go(self, hours, *confirmed):
        self.sent.clear()
        self.state["confirmed"] = sorted(confirmed)
        return alert.deliver(config(), self.state, NOW + dt.timedelta(hours=hours), self.senders)

    def test_messages_and_privacy(self):
        self.go(0, "unit_failed:private-name.service", "unit_failed:other.service", "listener_unexpected:tcp/4444@any")
        ntfy, smtp = self.sent
        self.assertEqual((ntfy[1], ntfy[3]), ("Server: 3 new problems", True))
        self.assertIn("A background job is failing: private-name.service", ntfy[2])
        self.assertIn("A background job is failing (2)", smtp[2])
        for private in ("private-name", "other", "4444", "tcp"):
            self.assertNotIn(private, smtp[1] + smtp[2])

    def test_no_duplicates_then_daily_reminder(self):
        self.go(0, "reboot_required")
        self.assertEqual(self.go(1, "reboot_required"), {"ntfy": "unchanged", "smtp": "unchanged"})
        self.go(24, "reboot_required")
        self.assertEqual([m[1] for m in self.sent], ["Server: 1 still open"] * 2)
        self.assertFalse(self.sent[0][3])
        self.go(25, "reboot_required")
        self.assertEqual(self.sent, [])

    def test_frequent_changes_cannot_postpone_the_reminder(self):
        self.go(0, "reboot_required")
        for hour in range(1, 24):
            self.go(hour, "reboot_required", *(["unit_failed:a"] if hour % 2 else []))
        self.go(24, "reboot_required")
        self.assertIn("Still open:\n- A restart is needed", self.sent[0][2])

    def test_one_failed_channel_is_retried_alone(self):
        self.down = {"smtp"}
        self.assertEqual(self.go(0, "reboot_required"), {"ntfy": "sent", "smtp": "failed_will_retry"})
        self.down = set()
        self.assertEqual(self.go(1, "reboot_required"), {"ntfy": "unchanged", "smtp": "sent"})
        self.assertEqual([m[0] for m in self.sent], ["smtp"])

    def test_fixed_and_all_clear(self):
        self.go(0, "reboot_required", "backup_not_fresh")
        self.go(1, "reboot_required")
        self.assertEqual(self.sent[0][1], "Server: 1 fixed, 1 still open")
        self.assertIn("1 other problem remains open.", self.sent[0][2])
        self.go(2)
        self.assertEqual(self.sent[0][1], "Server: all clear")

    def test_long_lists_are_bounded(self):
        self.go(0, *(f"unit_failed:u{i:03}" for i in range(50)))
        self.assertIn("- and 30 more", self.sent[0][2])


class TransportTests(Workspace):
    def serve(self, status=200, location=None):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                seen.append((self.path, self.headers["Authorization"], json.loads(body)))
                reply = body if status == 200 else b"{}"
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return server.server_port, seen

    def test_ntfy(self):
        token = self.write("token", "tk_example\n")
        port, seen = self.serve()
        channel = {**NTFY, "url": f"http://127.0.0.1:{port}", "token_file": str(token)}
        alert.send_ntfy(channel, "Title", "Body", True)
        self.assertEqual(seen, [("/", "Bearer tk_example", {"topic": "alerts", "title": "Title", "message": "Body", "priority": 4})])
        token.chmod(0o644)
        with self.assertRaises(ValueError):
            alert.send_ntfy(channel, "Title", "Body", True)
        self.assertEqual(len(seen), 1)

    def test_ntfy_refusal_and_redirect_are_failures(self):
        token = self.write("token", "tk_example")
        other, leaked = self.serve()
        for status, location in ((403, None), (302, f"http://127.0.0.1:{other}/")):
            port, _ = self.serve(status, location)
            with self.assertRaises(ValueError):
                alert.send_ntfy({**NTFY, "url": f"http://127.0.0.1:{port}", "token_file": str(token)}, "T", "B", False)
        self.assertEqual(leaked, [])

    def test_smtp(self):
        password = self.write("password", "app-password")
        with mock.patch.object(alert.smtplib, "SMTP_SSL") as factory:
            server = factory.return_value.__enter__.return_value
            server.send_message.return_value = {}
            alert.send_smtp({**SMTP, "password_file": str(password)}, "Title", "Body", False)
            context = factory.call_args.kwargs["context"]
            self.assertTrue(context.check_hostname and context.verify_mode == alert.ssl.CERT_REQUIRED)
            self.assertEqual(factory.call_args.kwargs["local_hostname"], "localhost")
            server.login.assert_called_once_with("sender@example.com", "app-password")
            message = server.send_message.call_args.args[0]
            self.assertEqual((message["To"], message["Subject"]), ("owner@example.com", "Title"))
            server.send_message.return_value = {"owner@example.com": (550, b"no")}
            with self.assertRaises(ValueError):
                alert.send_smtp({**SMTP, "password_file": str(password)}, "Title", "Body", False)


class MainTests(Workspace):
    def invoke(self, *extra, down=False):
        (self.dir / "state").mkdir(mode=0o700, exist_ok=True)
        output, calls = io.StringIO(), []

        def send(channel, title, body, urgent):
            if down:
                raise OSError("private detail")
            calls.append(title)

        with mock.patch.dict(alert.SENDERS, {"ntfy": (send, False)}), contextlib.redirect_stdout(output):
            code = alert.main(["--config", str(self.dir / "c"), "--state", str(self.dir / "state"), *extra])
        return code, json.loads(output.getvalue()), calls

    def prepare(self, minutes=0, kind="pulse", heartbeat=None):
        stamp = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=minutes)).isoformat()
        report = {"schema": alert.PULSE_SCHEMA if kind == "pulse" else alert.HEARTBEAT_SCHEMA, "timestamp_utc": stamp}
        self.write("r", {**report, "open": ["watched_file_changed:k"]} if kind == "pulse" else report)
        self.write("c", config(channels=[NTFY], heartbeat_file=heartbeat,
                               source={"type": kind, "path": str(self.dir / "r"), "max_age_minutes": 45}))

    def test_run_is_private_and_idempotent(self):
        self.prepare(heartbeat=str(self.dir / "beat"))
        code, result, calls = self.invoke()
        self.assertEqual((code, result, calls), (0, {"open": 1, "ntfy": "sent", "heartbeat": "written"}, ["Server: 1 new problem"]))
        self.assertEqual((self.dir / "state/state.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.invoke()[2], [])
        self.assertEqual(json.loads((self.dir / "beat").read_text())["schema"], alert.HEARTBEAT_SCHEMA)

    def test_failure_is_visible_and_retried(self):
        self.prepare()
        code, result, _ = self.invoke(down=True)
        self.assertEqual((code, result["ntfy"]), (2, "failed_will_retry"))
        self.assertNotIn("private detail", json.dumps(result))
        self.assertEqual(self.invoke()[2], ["Server: 1 new problem"])

    def test_silent_monitor_alerts_and_sends_no_heartbeat(self):
        self.prepare(minutes=60, heartbeat=str(self.dir / "beat"))
        self.assertEqual(self.invoke()[2], ["Server: 1 new problem"])
        self.assertFalse((self.dir / "beat").exists())

    def test_watcher_reports_silence_and_recovery(self):
        self.prepare(kind="heartbeat")
        self.assertEqual(self.invoke()[2], [])
        self.prepare(minutes=60, kind="heartbeat")
        self.assertEqual(self.invoke()[2], ["Server: 1 new problem"])
        self.prepare(kind="heartbeat")
        self.assertEqual(self.invoke()[2], ["Server: all clear"])

    def test_dry_run_changes_nothing(self):
        self.prepare()
        code, result, calls = self.invoke("--dry-run")
        self.assertEqual((code, calls, result["ntfy"]["title"]), (0, [], "Server: 1 new problem"))
        self.assertFalse((self.dir / "state/state.json").exists())

    def test_damaged_state_and_missing_terminal_block(self):
        self.prepare()
        self.invoke()
        self.write("state/state.json", "{}")
        self.assertEqual(self.invoke()[:2], (3, {"status": "blocked", "reason": "invalid_state"}))
        with mock.patch.object(alert.sys.stdin, "isatty", return_value=False, create=True):
            self.assertEqual(self.invoke("--store-secret", str(self.dir / "p"))[1]["reason"], "terminal_required")

    def test_store_secret(self):
        path = self.dir / "p"
        with mock.patch.object(alert.sys.stdin, "isatty", return_value=True, create=True), \
                mock.patch.object(alert.getpass, "getpass", side_effect=["abcd efgh ijkl", "abcdefghijkl", "aaaaaaaaaa", "bbbbbbbbbb"]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(alert.store_secret(path, False), 0)
            with self.assertRaises(alert.Blocked):
                alert.store_secret(path, False)
            with self.assertRaises(alert.Blocked):
                alert.store_secret(path, True)
        self.assertEqual((alert.secret(str(path)), path.stat().st_mode & 0o777), ("abcdefghijkl", 0o600))
        self.assertNotIn("abcd", output.getvalue())


class PublicationTests(unittest.TestCase):
    def test_units_cannot_be_skipped_silently(self):
        for unit in (ROOT / "deploy/alert").rglob("*.*"):
            if unit.suffix in (".timer", ".service", ".socket"):
                self.assertNotRegex(unit.read_text(), r"(?m)^\s*Condition", unit.name)

    def test_no_owner_deployment_details_are_published(self):
        for path in (*(p for p in (ROOT / "deploy/alert").rglob("*") if p.is_file()), ROOT / "tools/alert/wardveil_alert.py"):
            text = path.read_text()
            self.assertNotRegex(text, r"(?i)goreecloud-(?:vps|home)|goreecloud\.com|\.netbird\.|@gmail\.com", path.name)
            for address in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
                self.assertIn(address, ("127.0.0.1", "100.64.0.0", "100.64.0.1"), path.name)


if __name__ == "__main__":
    unittest.main()
