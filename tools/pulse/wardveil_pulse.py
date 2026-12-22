#!/usr/bin/env python3
"""Wardveil security pulse: a read-only, local-only host check.

It makes no network requests, changes no host settings and reads no user
content. It writes one private report to its own state directory. Every
problem is a named finding. A known problem can be accepted only by its exact
name, with a reason and an expiry date. Anything not observed is a finding,
never a pass. This is not proof that a host is free from compromise.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import pathlib
import re
import socket
import stat
import subprocess
import sys

CONFIG_SCHEMA = "goreecloud.wardveil.pulse-config.v1"
REPORT_SCHEMA = "goreecloud.wardveil.security-pulse.v2"
MAX_ACCEPTANCE_DAYS = 90
MAX_OUTPUT = 1 << 20
NOT_COVERED = (
    "container_state", "malware_scanner", "firewall_enforcement",
    "offsite_recovery", "alert_delivery", "root_only_configuration",
)
EXIT_OK, EXIT_ATTENTION, EXIT_BLOCKED = 0, 2, 3
UNIT = re.compile(r"[A-Za-z0-9:_.@\\-]{1,200}")
LISTENER = re.compile(r"(?:tcp|udp)/[0-9]{1,5}@(?:any|bound)")
NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
FINDING = re.compile(r"[a-z_]{1,40}(?::[A-Za-z0-9:_.@/\\-]{1,220})?")
DIGEST = re.compile(r"[a-f0-9]{64}")


class Blocked(Exception):
    """The pulse cannot run safely. The message is a fixed, sanitized code."""


def run(args: list[str], timeout: int = 15) -> tuple[bool, str]:
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    for key in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, env=env,
                              timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return False, ""
    if len(proc.stdout) > MAX_OUTPUT:
        return False, ""
    return proc.returncode == 0, proc.stdout


def private_json(path: pathlib.Path, limit: int) -> dict:
    """Read a bounded, owner-only, regular JSON object. Links are refused."""
    def unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("duplicate field")
        return out

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                or st.st_nlink != 1 or st.st_mode & 0o077):
            raise ValueError("untrusted file")
        raw = handle.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("invalid size")
    data = json.loads(raw, object_pairs_hook=unique)
    if type(data) is not dict:
        raise ValueError("not an object")
    return data


def _strings(value, pattern: re.Pattern) -> list[str]:
    if (type(value) is not list or len(value) > 256 or len(set(map(str, value))) != len(value)
            or not all(type(v) is str and pattern.fullmatch(v) for v in value)):
        raise ValueError("invalid list")
    return value


def _hours(value) -> int:
    if type(value) is not int or not 1 <= value <= 24 * 30:
        raise ValueError("invalid age")
    return value


def load_config(path: pathlib.Path, now: dt.datetime) -> dict:
    """Load strict configuration. Unknown or missing fields block the run."""
    try:
        c = private_json(path, 65536)
        fields = {"schema", "expected_host", "system_services", "user_timers",
                  "listeners", "login_accounts", "watched_files",
                  "package_index_max_age_hours", "health_report", "accepted"}
        if set(c) != fields or c["schema"] != CONFIG_SCHEMA:
            raise ValueError("fields")
        if type(c["expected_host"]) is not str or not NAME.fullmatch(c["expected_host"]):
            raise ValueError("host")
        _strings(c["system_services"], UNIT)
        _strings(c["user_timers"], UNIT)
        _strings(c["listeners"], LISTENER)
        _strings(c["login_accounts"], NAME)
        _hours(c["package_index_max_age_hours"])
        if type(c["watched_files"]) is not list or len(c["watched_files"]) > 32:
            raise ValueError("watched files")
        for item in c["watched_files"]:
            if (set(item) != {"label", "path", "sha256"} or not NAME.fullmatch(item["label"])
                    or not item["path"].startswith(("/", "~/")) or not DIGEST.fullmatch(item["sha256"])):
                raise ValueError("watched file")
        if len({i["label"] for i in c["watched_files"]}) != len(c["watched_files"]):
            raise ValueError("watched labels")
        h = c["health_report"]
        if h is not None:
            if (set(h) != {"path", "schema", "max_age_minutes", "sites", "backup_max_age_hours"}
                    or not h["path"].startswith(("/", "~/")) or type(h["schema"]) is not str
                    or type(h["max_age_minutes"]) is not int or not 1 <= h["max_age_minutes"] <= 1440):
                raise ValueError("health report")
            _strings(h["sites"], NAME)
            _hours(h["backup_max_age_hours"])
        if type(c["accepted"]) is not list or len(c["accepted"]) > 64:
            raise ValueError("accepted")
        latest = now.date() + dt.timedelta(days=MAX_ACCEPTANCE_DAYS)
        for item in c["accepted"]:
            if (set(item) != {"finding", "reason", "expires"} or not FINDING.fullmatch(item["finding"])
                    or type(item["reason"]) is not str or not 10 <= len(item["reason"].strip()) <= 300
                    or dt.date.fromisoformat(item["expires"]) > latest):
                raise ValueError("acceptance")
        if len({i["finding"] for i in c["accepted"]}) != len(c["accepted"]):
            raise ValueError("duplicate acceptance")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise Blocked("invalid_or_untrusted_config") from None
    return c


def check_services(names: list[str], execute) -> list[str]:
    return [f"service_inactive:{n}" for n in names
            if not execute(["systemctl", "is-active", "--quiet", n])[0]]


def check_timers(required: list[str], execute) -> list[str]:
    """Report every enabled user timer that is not running.

    systemd skips a unit with an unmet Condition*= without failing it. An
    enabled timer can then stay inactive indefinitely with no failed unit.
    """
    ok, text = execute(["systemctl", "--user", "list-unit-files", "--type=timer",
                        "--state=enabled", "--no-legend", "--plain"])
    if not ok:
        return ["timers_unknown"]
    enabled = sorted({line.split()[0] for line in text.splitlines() if line.split()})
    findings = [f"timer_not_enabled:{t}" for t in required if t not in enabled]
    for timer in enabled:
        if not UNIT.fullmatch(timer) or "@." in timer:
            continue
        ok, text = execute(["systemctl", "--user", "show", "-p", "ActiveState", "--", timer])
        if not ok or text.strip() != "ActiveState=active":
            findings.append(f"timer_inactive:{timer}")
    return findings


def check_failed_units(execute) -> list[str]:
    findings = []
    for scope, extra in (("system", []), ("user", ["--user"])):
        ok, text = execute(["systemctl", *extra, "list-units", "--state=failed",
                            "--no-legend", "--plain"])
        if not ok:
            findings.append(f"failed_units_unknown:{scope}")
            continue
        for line in text.splitlines():
            unit = line.split()[0] if line.split() else ""
            if UNIT.fullmatch(unit):
                findings.append(f"unit_failed:{unit}")
    return findings


def parse_listeners(text: str) -> set[str]:
    """Normalize ss output without retaining addresses."""
    found = set()
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            raise ValueError("unexpected listener output")
        address, _, port = parts[4].rpartition(":")
        address, _, interface = address.strip("[]").partition("%")
        address = address.rstrip("]")
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError("unexpected listener port")
        bare = address.removeprefix("::ffff:")
        if interface.rstrip("]") == "lo" or bare.startswith("127.") or bare == "::1":
            continue
        scope = "any" if address in ("0.0.0.0", "*", "::", "") else "bound"
        found.add(f"{parts[0]}/{int(port)}@{scope}")
    return found


def check_listeners(allowed: list[str], execute, ephemeral: tuple[int, int]) -> tuple[list[str], int]:
    """Compare non-loopback listeners with the reviewed list.

    Unconnected client sockets look like UDP listeners on short-lived ports.
    They are counted, not reported, so they cannot bury a real change.
    """
    ok, text = execute(["ss", "-H", "-lntu"])
    try:
        if not ok or not text.strip():
            raise ValueError("no output")
        found = parse_listeners(text)
    except ValueError:
        return ["listeners_unknown"], 0
    findings, transient = [], 0
    for item in sorted(found - set(allowed)):
        port = int(item.split("/")[1].split("@")[0])
        if item.startswith("udp/") and ephemeral[0] <= port <= ephemeral[1]:
            transient += 1
        else:
            findings.append(f"listener_unexpected:{item}")
    return findings, transient


def check_accounts(expected: list[str], passwd: str) -> list[str]:
    findings, login = [], set()
    try:
        for line in passwd.splitlines():
            if not line:
                continue
            name, _, uid, _, _, _, shell = line.split(":")
            if int(uid) == 0 and name != "root":
                findings.append(f"extra_uid_zero:{name}")
            if shell.rsplit("/", 1)[-1] not in ("nologin", "false", "sync", "shutdown", "halt"):
                login.add(name)
    except ValueError:
        return ["accounts_unknown"]
    if not login:
        return ["accounts_unknown"]
    findings += [f"login_account_unexpected:{n}" for n in sorted(login - set(expected))]
    return findings


def file_digest(path: pathlib.Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022 or st.st_size > 1 << 20:
            raise ValueError("unsafe watched file")
        return hashlib.sha256(handle.read((1 << 20) + 1)).hexdigest()


def check_files(items: list[dict]) -> list[str]:
    findings = []
    for item in items:
        try:
            if file_digest(pathlib.Path(item["path"]).expanduser()) != item["sha256"]:
                findings.append(f"watched_file_changed:{item['label']}")
        except (OSError, ValueError, RuntimeError):
            findings.append(f"watched_file_unsafe_or_missing:{item['label']}")
    return findings


def check_updates(execute, index_age_hours: float | None, max_age: int, reboot: bool) -> tuple[list[str], int | None]:
    findings, other = [], None
    if index_age_hours is None or not 0 <= index_age_hours <= max_age:
        findings.append("package_index_stale")
    ok, text = execute(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], 60)
    if not ok:
        findings.append("updates_unknown")
    else:
        pending = [line for line in text.splitlines() if line.startswith("Inst ")]
        security = [line for line in pending if re.search(r"(?i)security", line)]
        other = len(pending) - len(security)
        if security:
            findings.append("security_updates_pending")
    if reboot:
        findings.append("reboot_required")
    return findings, other


def check_php(execute) -> list[str]:
    ok_packages, packages = execute(["dpkg-query", "-W", "-f=${Package}\\n"])
    ok_processes, processes = execute(["ps", "-eo", "comm="])
    if not ok_packages or not ok_processes:
        return ["php_runtime_unknown"]
    if (re.search(r"(?m)^(?:php(?:[0-9.-]|$)|libapache2-mod-php)", packages)
            or re.search(r"(?mi)^(?:php-fpm[0-9.]*|php-cgi|lsphp|frankenphp)$", processes)):
        return ["php_runtime_present"]
    return []


def check_health(config: dict | None, now: dt.datetime) -> list[str]:
    if config is None:
        return []
    try:
        data = private_json(pathlib.Path(config["path"]).expanduser(), 16384)
        age = (now - dt.datetime.fromisoformat(data["timestamp_utc"])).total_seconds()
        if data["schema"] != config["schema"] or not 0 <= age <= config["max_age_minutes"] * 60:
            return ["health_report_stale"]
        findings = [f"site_unhealthy:{s}" for s in config["sites"]
                    if type(data["sites"].get(s)) is not dict or data["sites"][s].get("ok") is not True]
        backup = data["backup"]
        hours = backup["age_hours"]
        if not (backup["present"] is True and backup["checksum_file"] is True
                and type(hours) in (int, float) and math.isfinite(hours)
                and 0 <= hours + age / 3600 <= config["backup_max_age_hours"]):
            findings.append("backup_not_fresh")
        return findings
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return ["health_report_unreadable"]


def evaluate(findings: list[str], accepted: list[dict], previous: list[str] | None, today: dt.date) -> dict:
    current = sorted(set(findings))
    active = {a["finding"]: a for a in accepted if dt.date.fromisoformat(a["expires"]) >= today}
    expired = sorted(a["finding"] for a in accepted if a["finding"] not in active)
    open_findings = [f for f in current if f not in active]
    excused = [{"finding": f, "expires": active[f]["expires"]} for f in current if f in active]
    known = None if previous is None else set(previous)
    return {
        "status": "attention" if open_findings else "ok_with_accepted" if excused else "ok",
        "open": open_findings,
        "accepted": excused,
        "expired_acceptances": expired,
        "unused_acceptances": sorted(set(active) - set(current)),
        "new_since_last": [] if known is None else sorted(set(current) - known),
        "resolved_since_last": [] if known is None else sorted(known - set(current)),
    }


def index_age_hours(now: dt.datetime, root: str = "/var/lib/apt/lists") -> float | None:
    try:
        times = [p.stat().st_mtime for p in pathlib.Path(root).glob("*Release")]
        # The directory changes whenever apt refreshes, including unchanged indexes.
        times.append(pathlib.Path(root).stat().st_mtime)
        partial = pathlib.Path(root, "partial")
        if partial.exists():
            times.append(partial.stat().st_mtime)
        return (now.timestamp() - max(times)) / 3600
    except (OSError, ValueError):
        return None


def ephemeral_range() -> tuple[int, int]:
    try:
        low, high = map(int, pathlib.Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
        return low, high
    except (OSError, ValueError):
        return 1, 0  # Unknown: treat no port as transient.


def observe(config: dict, now: dt.datetime) -> tuple[list[str], dict]:
    findings = check_services(config["system_services"], run)
    findings += check_timers(config["user_timers"], run)
    findings += check_failed_units(run)
    listeners, transient = check_listeners(config["listeners"], run, ephemeral_range())
    findings += listeners
    try:
        findings += check_accounts(config["login_accounts"], pathlib.Path("/etc/passwd").read_text())
    except (OSError, UnicodeError):
        findings.append("accounts_unknown")
    findings += check_files(config["watched_files"])
    updates, other = check_updates(run, index_age_hours(now), config["package_index_max_age_hours"],
                                   os.path.lexists("/run/reboot-required"))
    findings += updates
    findings += check_php(run)
    findings += check_health(config["health_report"], now)
    return findings, {"transient_udp_sockets": transient, "other_updates_pending": other}


def write_report(state: pathlib.Path, report: dict) -> None:
    st = os.lstat(state)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise Blocked("untrusted_state_directory")
    temporary = state / f".latest.{os.getpid()}"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(report, handle, sort_keys=True, indent=1)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, state / "latest.json")
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def read_report(state: pathlib.Path) -> dict | None:
    try:
        data = private_json(state / "latest.json", 262144)
        if data["schema"] != REPORT_SCHEMA or not all(type(f) is str for f in data["all_findings"]):
            raise ValueError("report")
        return data
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None


def report_is_fresh(report: dict | None, now: dt.datetime, minutes: int) -> bool:
    try:
        age = (now - dt.datetime.fromisoformat(report["timestamp_utc"])).total_seconds()
        return 0 <= age <= minutes * 60
    except (TypeError, KeyError, ValueError):
        return False


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Wardveil read-only host security pulse")
    parser.add_argument("--config", type=pathlib.Path,
                        default=pathlib.Path.home() / ".config/wardveil/pulse.json")
    parser.add_argument("--state", type=pathlib.Path,
                        default=pathlib.Path.home() / ".local/state/wardveil-pulse")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--no-write", action="store_true", help="print the report without saving it")
    mode.add_argument("--check-fresh", type=int, metavar="MINUTES",
                      help="only verify that a recent report exists; for use by another monitor")
    args = parser.parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc)
    if args.check_fresh is not None:
        fresh = 1 <= args.check_fresh <= 1440 and report_is_fresh(read_report(args.state), now, args.check_fresh)
        print(json.dumps({"pulse_fresh": fresh}))
        return EXIT_OK if fresh else EXIT_ATTENTION
    try:
        config = load_config(args.config, now)
        if socket.gethostname().split(".")[0] != config["expected_host"]:
            raise Blocked("wrong_host")
        previous = read_report(args.state)
        findings, observations = observe(config, now)
        report = {
            "schema": REPORT_SCHEMA,
            "timestamp_utc": now.isoformat(timespec="seconds"),
            "read_only": True, "network_requests": False,
            **evaluate(findings, config["accepted"], previous and previous["all_findings"], now.date()),
            "all_findings": sorted(set(findings)),
            "observations": observations,
            "not_covered": list(NOT_COVERED),
        }
        if not args.no_write:
            write_report(args.state, report)
    except Blocked as error:
        print(json.dumps({"schema": REPORT_SCHEMA, "status": "blocked", "reason": str(error)}))
        return EXIT_BLOCKED
    except OSError:
        print(json.dumps({"schema": REPORT_SCHEMA, "status": "blocked", "reason": "state_unavailable"}))
        return EXIT_BLOCKED
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return EXIT_ATTENTION if report["status"] == "attention" else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
