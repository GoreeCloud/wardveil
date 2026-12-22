"""Offline tests for the Wardveil security pulse. No host state is inspected."""
import contextlib
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("wardveil_pulse", ROOT / "tools/pulse/wardveil_pulse.py")
pulse = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pulse)

NOW = dt.datetime(2026, 12, 22, 9, 0, tzinfo=dt.timezone.utc)


def executor(table):
    """Answer by longest matching command fragment; unknown commands fail."""
    def execute(args, timeout=15):
        line = " ".join(args)
        for key in sorted(table, key=len, reverse=True):
            if key in line:
                return table[key]
        return False, ""
    return execute


def config(**changes):
    base = {
        "schema": pulse.CONFIG_SCHEMA, "expected_host": "example-host",
        "system_services": ["ssh"], "user_timers": ["example.timer"],
        "listeners": ["tcp/22@any"], "login_accounts": ["root", "operator"],
        "watched_files": [], "package_index_max_age_hours": 48,
        "health_report": None, "accepted": [],
    }
    return {**base, **changes}


class Workspace(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = pathlib.Path(temporary.name)

    def write(self, name, data, mode=0o600):
        path = self.dir / name
        path.write_text(data if type(data) is str else json.dumps(data))
        path.chmod(mode)
        return path


class ConfigTests(Workspace):
    def test_valid_and_shipped_example(self):
        self.assertEqual(pulse.load_config(self.write("c", config()), NOW)["expected_host"], "example-host")
        example = (ROOT / "deploy/pulse/pulse.example.json").read_text()
        pulse.load_config(self.write("e", example), NOW)

    def test_rejects_unsafe_or_unclear_configuration(self):
        accept = {"finding": "reboot_required", "reason": "maintenance window agreed", "expires": "2026-12-31"}
        missing = config()
        del missing["listeners"]
        cases = {
            "unknown field": config(extra=1),
            "missing field": missing,
            "wrong schema": config(schema="other"),
            "host injection": config(expected_host="a b"),
            "option as unit": config(system_services=["ssh; id"]),
            "listener without scope": config(listeners=["tcp/22"]),
            "duplicate entries": config(listeners=["tcp/22@any", "tcp/22@any"]),
            "wildcard acceptance": config(accepted=[{**accept, "finding": "*"}]),
            "no reason": config(accepted=[{**accept, "reason": " "}]),
            "endless acceptance": config(accepted=[{**accept, "expires": "2027-06-01"}]),
            "no expiry": config(accepted=[{"finding": "reboot_required", "reason": "maintenance window"}]),
            "duplicate acceptance": config(accepted=[accept, accept]),
            "bad digest": config(watched_files=[{"label": "k", "path": "/x", "sha256": "0"}]),
            "relative path": config(watched_files=[{"label": "k", "path": "x", "sha256": "0" * 64}]),
            "boolean age": config(package_index_max_age_hours=True),
        }
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(pulse.Blocked):
                pulse.load_config(self.write("c", value), NOW)

    def test_rejects_untrusted_files(self):
        with self.assertRaises(pulse.Blocked):
            pulse.load_config(self.write("open", config(), 0o644), NOW)
        with self.assertRaises(pulse.Blocked):
            pulse.load_config(self.write("dup", '{"schema":"a","schema":"b"}'), NOW)
        link = self.dir / "link"
        link.symlink_to(self.write("target", config()))
        with self.assertRaises(pulse.Blocked):
            pulse.load_config(link, NOW)


class CheckTests(Workspace):
    def test_enabled_but_skipped_timer_is_reported(self):
        # Regression: a renamed host left ConditionHost unmet. systemd skipped
        # the timer without failing it, so monitoring stopped silently.
        execute = executor({
            "list-unit-files": (True, "alive.timer enabled enabled\nskipped.timer enabled enabled\n"),
            "-- alive.timer": (True, "ActiveState=active\n"),
            "-- skipped.timer": (True, "ActiveState=inactive\n"),
        })
        self.assertEqual(pulse.check_timers(["alive.timer"], execute), ["timer_inactive:skipped.timer"])
        self.assertEqual(pulse.check_timers(["absent.timer"], execute),
                         ["timer_not_enabled:absent.timer", "timer_inactive:skipped.timer"])

    def test_unavailable_observations_are_findings(self):
        nothing = executor({})
        self.assertEqual(pulse.check_timers([], nothing), ["timers_unknown"])
        self.assertEqual(pulse.check_services(["ssh"], nothing), ["service_inactive:ssh"])
        self.assertEqual(pulse.check_failed_units(nothing), ["failed_units_unknown:system", "failed_units_unknown:user"])
        self.assertEqual(pulse.check_listeners([], nothing, (1, 0)), (["listeners_unknown"], 0))
        self.assertEqual(pulse.check_updates(nothing, None, 48, False)[0], ["package_index_stale", "updates_unknown"])
        self.assertEqual(pulse.check_php(nothing), ["php_runtime_unknown"])
        self.assertEqual(pulse.check_accounts([], "broken"), ["accounts_unknown"])
        self.assertEqual(pulse.check_accounts([], ""), ["accounts_unknown"])

    def test_failed_units(self):
        execute = executor({"--user list-units": (True, "a.service loaded failed failed A\n"),
                            "systemctl list-units": (True, "")})
        self.assertEqual(pulse.check_failed_units(execute), ["unit_failed:a.service"])

    def test_listener_scope_and_transient_sockets(self):
        text = "\n".join(f"{p} {s} 0 0 {a} {r}" for p, s, a, r in (
            ("tcp", "LISTEN", "0.0.0.0:22", "0.0.0.0:*"), ("tcp", "LISTEN", "[::]:22", "[::]:*"),
            ("tcp", "LISTEN", "127.0.0.1:9000", "0.0.0.0:*"), ("tcp", "LISTEN", "[::1]:9001", "[::]:*"),
            ("tcp", "LISTEN", "[::ffff:127.0.0.1]:9002", "*:*"), ("udp", "UNCONN", "0.0.0.0%lo:3128", "0.0.0.0:*"),
            ("tcp", "LISTEN", "*:8080", "*:*"), ("tcp", "LISTEN", "192.0.2.7:53", "0.0.0.0:*"),
            ("udp", "UNCONN", "192.0.2.7%eth0:68", "0.0.0.0:*"), ("udp", "UNCONN", "0.0.0.0:40000", "0.0.0.0:*"),
            ("tcp", "LISTEN", "0.0.0.0:40001", "0.0.0.0:*")))
        execute = executor({"ss -H": (True, text)})
        findings, transient = pulse.check_listeners(["tcp/22@any", "udp/68@bound"], execute, (32768, 60999))
        self.assertEqual(findings, ["listener_unexpected:tcp/40001@any", "listener_unexpected:tcp/53@bound",
                                    "listener_unexpected:tcp/8080@any"])
        self.assertEqual(transient, 1)
        self.assertNotIn("192.0.2.7", json.dumps(findings))
        # A private listener that becomes public is a new finding.
        public = executor({"ss -H": (True, "tcp LISTEN 0 0 0.0.0.0:53 0.0.0.0:*")})
        self.assertEqual(pulse.check_listeners(["tcp/53@bound"], public, (1, 0))[0], ["listener_unexpected:tcp/53@any"])

    def test_accounts(self):
        passwd = ("root:x:0:0:r:/root:/bin/bash\noperator:x:1000:1000::/home/o:/bin/bash\n"
                  "www:x:33:33::/:/usr/sbin/nologin\nshadow0:x:0:0::/:/bin/sh\n")
        self.assertEqual(pulse.check_accounts(["root", "operator"], passwd),
                         ["extra_uid_zero:shadow0", "login_account_unexpected:shadow0"])

    def test_watched_files(self):
        path = self.write("keys", "key-one\n")
        item = {"label": "keys", "path": str(path), "sha256": hashlib.sha256(b"key-one\n").hexdigest()}
        self.assertEqual(pulse.check_files([item]), [])
        path.write_text("key-one\nadded\n")
        self.assertEqual(pulse.check_files([item]), ["watched_file_changed:keys"])
        path.chmod(0o666)
        self.assertEqual(pulse.check_files([item]), ["watched_file_unsafe_or_missing:keys"])
        path.unlink()
        self.assertEqual(pulse.check_files([item]), ["watched_file_unsafe_or_missing:keys"])
        path.symlink_to("/dev/zero")
        self.assertEqual(pulse.check_files([item]), ["watched_file_unsafe_or_missing:keys"])

    def test_updates(self):
        text = ("Inst openssl [1] (2 Debian-Security:13/stable-security [amd64])\n"
                "Inst tool [1] (2 Vendor:stable [amd64])\nConf tool (2)\n")
        findings, other = pulse.check_updates(executor({"apt-get": (True, text)}), 5.0, 48, True)
        self.assertEqual((findings, other), (["security_updates_pending", "reboot_required"], 1))
        self.assertEqual(pulse.check_updates(executor({"apt-get": (True, "")}), 5.0, 48, False), ([], 0))
        self.assertEqual(pulse.check_updates(executor({"apt-get": (True, "")}), 49.0, 48, False)[0], ["package_index_stale"])

    def test_health_report(self):
        report = {"schema": "h.v1", "timestamp_utc": NOW.isoformat(), "sites": {"a": {"ok": True}, "b": {"ok": True}},
                  "backup": {"present": True, "age_hours": 10, "checksum_file": True}}
        def check(at=NOW, **changes):
            path = self.write("h", {**report, **changes})
            return pulse.check_health({"path": str(path), "schema": "h.v1", "max_age_minutes": 15,
                                       "sites": ["a", "b"], "backup_max_age_hours": 36}, at)
        self.assertEqual(check(), [])
        self.assertEqual(check(NOW + dt.timedelta(minutes=16)), ["health_report_stale"])
        self.assertEqual(check(NOW - dt.timedelta(seconds=1)), ["health_report_stale"])
        self.assertEqual(check(sites={"a": {"ok": True}, "b": {"ok": 1}}), ["site_unhealthy:b"])
        self.assertEqual(check(sites={"a": {"ok": True}}), ["site_unhealthy:b"])
        for hours in (None, True, -1, 36.1):
            self.assertEqual(check(backup={"present": True, "age_hours": hours, "checksum_file": True}), ["backup_not_fresh"])
        self.assertEqual(check(backup=None), ["health_report_unreadable"])
        self.assertEqual(pulse.check_health(None, NOW), [])


class EvaluationTests(unittest.TestCase):
    def accept(self, finding, expires="2026-12-31"):
        return {"finding": finding, "reason": "documented decision", "expires": expires}

    def test_acceptance_is_exact_visible_and_expires(self):
        rule = [self.accept("backup_not_fresh")]
        today = NOW.date()
        result = pulse.evaluate(["backup_not_fresh"], rule, None, today)
        self.assertEqual((result["status"], result["open"]), ("ok_with_accepted", []))
        self.assertEqual(result["accepted"], [{"finding": "backup_not_fresh", "expires": "2026-12-31"}])
        self.assertEqual(pulse.evaluate(["backup_not_fresh", "reboot_required"], rule, None, today)["open"], ["reboot_required"])
        after = pulse.evaluate(["backup_not_fresh"], rule, None, dt.date(2027, 1, 1))
        self.assertEqual((after["status"], after["expired_acceptances"]), ("attention", ["backup_not_fresh"]))
        self.assertEqual(pulse.evaluate([], rule, None, today)["unused_acceptances"], ["backup_not_fresh"])
        self.assertEqual(pulse.evaluate([], [], None, today)["status"], "ok")

    def test_changes(self):
        result = pulse.evaluate(["a", "b"], [], ["b", "c"], NOW.date())
        self.assertEqual((result["new_since_last"], result["resolved_since_last"]), (["a"], ["c"]))
        self.assertEqual(pulse.evaluate(["a"], [], None, NOW.date())["new_since_last"], [])


class MainTests(Workspace):
    def invoke(self, *extra, host="example-host", findings=()):
        output = io.StringIO()
        self.write("c", config())
        state = self.dir / "state"
        state.mkdir(mode=0o700, exist_ok=True)
        with mock.patch.object(pulse.socket, "gethostname", return_value=host), \
                mock.patch.object(pulse, "observe", return_value=(list(findings), {})), \
                contextlib.redirect_stdout(output):
            code = pulse.main(["--config", str(self.dir / "c"), "--state", str(state), *extra])
        return code, json.loads(output.getvalue()), state

    def test_report_is_private_and_tracks_changes(self):
        code, report, state = self.invoke(findings=["reboot_required"])
        self.assertEqual((code, report["status"], report["new_since_last"]), (2, "attention", []))
        self.assertEqual((state / "latest.json").stat().st_mode & 0o777, 0o600)
        code, report, _ = self.invoke()
        self.assertEqual((code, report["status"], report["resolved_since_last"]), (0, "ok", ["reboot_required"]))
        self.assertEqual(sorted(p.name for p in state.iterdir()), ["latest.json"])
        self.assertIn("alert_delivery", report["not_covered"])

    def test_no_write_and_wrong_host(self):
        code, _, state = self.invoke("--no-write")
        self.assertEqual((code, list(state.iterdir())), (0, []))
        code, report, state = self.invoke(host="renamed-host")
        self.assertEqual((code, report["reason"], list(state.iterdir())), (3, "wrong_host", []))

    def test_unsafe_state_directory_blocks(self):
        (self.dir / "state").mkdir()
        (self.dir / "state").chmod(0o755)
        code, report, _ = self.invoke()
        self.assertEqual((code, report["reason"]), (3, "untrusted_state_directory"))

    def test_freshness_check_detects_a_stopped_pulse(self):
        self.assertEqual(self.invoke("--check-fresh", "45")[0], 2)
        _, _, state = self.invoke()
        self.assertEqual(self.invoke("--check-fresh", "45")[0], 0)
        self.assertEqual(self.invoke("--check-fresh", "0")[0], 2)
        report = json.loads((state / "latest.json").read_text())
        report["timestamp_utc"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=46)).isoformat()
        (state / "latest.json").write_text(json.dumps(report))
        self.assertEqual(self.invoke("--check-fresh", "45")[0], 2)


class UnitContractTests(unittest.TestCase):
    def test_units_cannot_be_skipped_silently(self):
        for name in ("wardveil-pulse.timer", "wardveil-pulse.service"):
            text = (ROOT / "deploy/pulse" / name).read_text()
            self.assertNotRegex(text, r"(?m)^\s*Condition", name)

    def test_service_is_confined(self):
        text = (ROOT / "deploy/pulse/wardveil-pulse.service").read_text()
        for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=read-only", "UMask=0077",
                     "RestrictAddressFamilies=AF_UNIX AF_NETLINK", "ReadWritePaths=%h/.local/state/wardveil-pulse"):
            self.assertIn(line, text.splitlines())

    def test_no_owner_deployment_details_are_published(self):
        for path in (*(ROOT / "deploy/pulse").iterdir(), ROOT / "tools/pulse/wardveil_pulse.py"):
            text = path.read_text()
            self.assertNotRegex(text, r"(?i)goreecloud-(?:vps|home)|\.goreecloud\.com|\.netbird\.", path.name)
            for address in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
                self.assertIn(address, ("0.0.0.0", "127.0.0.1"), path.name)


if __name__ == "__main__":
    unittest.main()
