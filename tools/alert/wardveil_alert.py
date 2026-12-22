#!/usr/bin/env python3
"""Wardveil alert: deliver changes in the security pulse to phone and email.

It reads one local report and sends one short message when problems start, end
or stay open. Each channel keeps its own state, so a failed channel is retried
without repeating messages on a working one. It never changes the host.
"""
from __future__ import annotations

import argparse
import datetime as dt
import email.message
import email.utils
import fcntl
import getpass
import http.client
import ipaddress
import json
import os
import pathlib
import re
import smtplib
import socket
import ssl
import stat
import sys
import urllib.parse

CONFIG_SCHEMA = "goreecloud.wardveil.alert-config.v1"
STATE_SCHEMA = "goreecloud.wardveil.alert-state.v1"
HEARTBEAT_SCHEMA = "goreecloud.wardveil.heartbeat.v1"
PULSE_SCHEMA = "goreecloud.wardveil.security-pulse.v2"
EXIT_OK, EXIT_ATTENTION, EXIT_BLOCKED = 0, 2, 3
TIMEOUT = 20
MAX_LINES = 20
OVERLAY = ipaddress.ip_network("100.64.0.0/10")
FINDING = re.compile(r"[a-z_]{1,40}(?::[A-Za-z0-9:_.@/\\-]{1,220})?")
ADDRESS = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}")
# Wording for channels that leave the operator's own infrastructure. It must
# not name hosts, units, ports, accounts, sites or files.
GENERAL = {
    "service_inactive": "A required service is stopped",
    "unit_failed": "A background job is failing",
    "timer_inactive": "A scheduled job is not running",
    "timer_not_enabled": "A scheduled job is missing",
    "timers_unknown": "Scheduled jobs could not be checked",
    "failed_units_unknown": "Background jobs could not be checked",
    "listener_unexpected": "An unreviewed network service is listening",
    "listeners_unknown": "Network services could not be checked",
    "extra_uid_zero": "An unexpected administrator account exists",
    "login_account_unexpected": "An unexpected login account exists",
    "accounts_unknown": "Accounts could not be checked",
    "watched_file_changed": "A protected file changed",
    "watched_file_unsafe_or_missing": "A protected file is missing or unsafe",
    "security_updates_pending": "Security updates are waiting",
    "package_index_stale": "Update information is out of date",
    "updates_unknown": "Updates could not be checked",
    "reboot_required": "A restart is needed",
    "php_runtime_present": "Software that needs review is installed",
    "php_runtime_unknown": "Installed software could not be checked",
    "health_report_stale": "The health report stopped updating",
    "health_report_unreadable": "The health report could not be read",
    "site_unhealthy": "A website or service is not responding correctly",
    "backup_not_fresh": "There is no fresh backup",
    "monitor_silent": "Security monitoring stopped reporting",
}
# Reported on first sight. Everything else must appear in two reports, because
# a job that is restarting can look failed or healthy for a moment.
IMMEDIATE = {"extra_uid_zero", "login_account_unexpected", "watched_file_changed",
             "watched_file_unsafe_or_missing", "listener_unexpected", "monitor_silent"}


class Blocked(Exception):
    """Unsafe or invalid setup. The message is a fixed, sanitized code."""


def private_bytes(path: pathlib.Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                or st.st_nlink != 1 or st.st_mode & 0o077):
            raise ValueError("untrusted file")
        raw = handle.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("invalid size")
    return raw


def private_json(path: pathlib.Path, limit: int) -> dict:
    def unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("duplicate field")
        return out

    data = json.loads(private_bytes(path, limit), object_pairs_hook=unique)
    if type(data) is not dict:
        raise ValueError("not an object")
    return data


def write_private(path: pathlib.Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def secret(path: str) -> str:
    value = private_bytes(pathlib.Path(path).expanduser(), 1024).decode("ascii").strip()
    if not value or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError("invalid secret")
    return value


def clean_url(value: str) -> urllib.parse.SplitResult:
    """Require TLS, except on loopback or a private overlay address."""
    url = urllib.parse.urlsplit(value)
    if not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ("", "/"):
        raise ValueError("url")
    if url.scheme == "http":
        address = ipaddress.ip_address(url.hostname)
        if not address.is_loopback and not (address.version == 4 and address in OVERLAY):
            raise ValueError("cleartext url")
    elif url.scheme != "https":
        raise ValueError("url scheme")
    url.port  # Raises ValueError when invalid.
    return url


def is_path(value) -> bool:
    return type(value) is str and value.startswith(("/", "~/"))


def load_config(path: pathlib.Path) -> dict:
    try:
        c = private_json(path, 16384)
        if set(c) != {"schema", "label", "source", "heartbeat_file", "reminder_hours", "channels"} or c["schema"] != CONFIG_SCHEMA:
            raise ValueError("fields")
        if type(c["label"]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ]{0,30}", c["label"]):
            raise ValueError("label")
        s = c["source"]
        if (set(s) != {"type", "path", "max_age_minutes"} or s["type"] not in ("pulse", "heartbeat") or not is_path(s["path"])
                or type(s["max_age_minutes"]) is not int or not 5 <= s["max_age_minutes"] <= 1440):
            raise ValueError("source")
        if c["heartbeat_file"] is not None and not is_path(c["heartbeat_file"]):
            raise ValueError("heartbeat")
        if type(c["reminder_hours"]) is not int or not 1 <= c["reminder_hours"] <= 168:
            raise ValueError("reminder")
        if type(c["channels"]) is not list or not 1 <= len(c["channels"]) <= 4:
            raise ValueError("channels")
        for ch in c["channels"]:
            if ch["type"] == "ntfy":
                if (set(ch) != {"type", "url", "topic", "token_file"} or not is_path(ch["token_file"])
                        or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ch["topic"])):
                    raise ValueError("ntfy")
                clean_url(ch["url"])
            elif ch["type"] == "smtp":
                if (set(ch) != {"type", "host", "port", "username", "recipient", "password_file"}
                        or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", ch["host"]) or type(ch["port"]) is not int
                        or not 0 < ch["port"] < 65536 or not is_path(ch["password_file"])
                        or not ADDRESS.fullmatch(ch["username"]) or not ADDRESS.fullmatch(ch["recipient"])):
                    raise ValueError("smtp")
            else:
                raise ValueError("channel type")
        if len({ch["type"] for ch in c["channels"]}) != len(c["channels"]):
            raise ValueError("duplicate channel")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise Blocked("invalid_or_untrusted_config") from None
    return c


def read_source(source: dict, now: dt.datetime) -> tuple[str, list[str]]:
    """Return a report identity and its open findings.

    A missing, old or unreadable report is itself the finding.
    """
    try:
        data = private_json(pathlib.Path(source["path"]).expanduser(), 262144)
        stamp = data["timestamp_utc"]
        age = (now - dt.datetime.fromisoformat(stamp)).total_seconds()
        if not 0 <= age <= source["max_age_minutes"] * 60:
            raise ValueError("stale")
        if source["type"] == "heartbeat":
            if data["schema"] != HEARTBEAT_SCHEMA:
                raise ValueError("schema")
            return stamp, []
        found = data["open"]
        if data["schema"] != PULSE_SCHEMA or type(found) is not list or len(found) > 512 or not all(
                type(f) is str and FINDING.fullmatch(f) for f in found):
            raise ValueError("report")
        return stamp, sorted(set(found))
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return "", ["monitor_silent"]


def kind(finding: str) -> str:
    return finding.partition(":")[0]


def confirm(state: dict, stamp: str, found: list[str]) -> list[str]:
    """Return confirmed open findings, updating the shared observation state."""
    confirmed = set(state["confirmed"])
    if not stamp:
        # The report is missing: say so, but do not call other problems fixed.
        state["confirmed"] = sorted(confirmed | {"monitor_silent"})
        return state["confirmed"]
    if stamp != state["stamp"]:
        current, last = set(found), set(state["last"])
        immediate = {f for f in current if kind(f) in IMMEDIATE}
        kept = {f for f in confirmed if f in current or f in last}
        state["confirmed"] = sorted((kept | (current & last) | immediate) - {"monitor_silent"})
        state["stamp"], state["last"] = stamp, sorted(current)
    return state["confirmed"]


def compose(label: str, started: list[str], ended: list[str], still: list[str], reminder: bool, general: bool) -> tuple[str, str]:
    def lines(items: list[str]) -> list[str]:
        if general:
            counts: dict[str, int] = {}
            for item in items:
                text = GENERAL.get(kind(item), "A security check needs attention")
                counts[text] = counts.get(text, 0) + 1
            out = [text + (f" ({n})" if n > 1 else "") for text, n in counts.items()]
        else:
            out = [GENERAL.get(kind(i), kind(i)) + (": " + i.partition(":")[2] if ":" in i else "") for i in items]
        return ["- " + o for o in out[:MAX_LINES]] + ([f"- and {len(out) - MAX_LINES} more"] if len(out) > MAX_LINES else [])

    total = len(started) + len(still)
    if started:
        title = f"{label}: {len(started)} new problem" + ("s" if len(started) != 1 else "")
    elif ended and not total:
        title = f"{label}: all clear"
    elif ended:
        title = f"{label}: {len(ended)} fixed, {total} still open"
    else:
        title = f"{label}: {total} still open"
    body = []
    for heading, items in (("New:", started), ("Fixed:", ended), ("Still open:", still if reminder else [])):
        if items:
            body += [heading, *lines(items), ""]
    if still and not reminder:
        body.append(f"{len(still)} other problem" + ("s remain" if len(still) != 1 else " remains") + " open.")
    return title, "\n".join(body).strip()


def send_ntfy(channel: dict, title: str, body: str, urgent: bool) -> None:
    url = clean_url(channel["url"])
    maker = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    options = {"context": ssl.create_default_context()} if url.scheme == "https" else {}
    connection = maker(url.hostname, url.port, timeout=TIMEOUT, **options)
    try:
        # http.client never follows redirects, so the token cannot be forwarded.
        payload = json.dumps({"topic": channel["topic"], "title": title, "message": body, "priority": 4 if urgent else 3})
        connection.request("POST", "/", payload.encode(), {
            "Authorization": "Bearer " + secret(channel["token_file"]), "Content-Type": "application/json"})
        response = connection.getresponse()
        raw = response.read(65536)
        if response.status != 200 or json.loads(raw).get("topic") != channel["topic"]:
            raise ValueError("not accepted")
    finally:
        connection.close()


def send_smtp(channel: dict, title: str, body: str, urgent: bool) -> None:
    message = email.message.EmailMessage()
    message["Subject"], message["From"], message["To"] = title, channel["username"], channel["recipient"]
    message["Date"] = email.utils.formatdate()
    message["Message-ID"] = email.utils.make_msgid(domain=channel["username"].rpartition("@")[2])
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(body + "\n\nDetails are on the server. This message never asks you to sign in.\n")
    # The local name is fixed so that the host name is not sent to the provider.
    with smtplib.SMTP_SSL(channel["host"], channel["port"], local_hostname="localhost", timeout=TIMEOUT,
                          context=ssl.create_default_context()) as server:
        server.login(channel["username"], secret(channel["password_file"]))
        if server.send_message(message):
            raise ValueError("not accepted")


SENDERS = {"ntfy": (send_ntfy, False), "smtp": (send_smtp, True)}
FAILURES = (OSError, ValueError, http.client.HTTPException, smtplib.SMTPException, UnicodeError, AttributeError)


def new_state() -> dict:
    return {"schema": STATE_SCHEMA, "stamp": "", "last": [], "confirmed": [], "channels": {}}


def load_state(path: pathlib.Path) -> dict:
    try:
        s = private_json(path, 1 << 20)
        good = lambda v: type(v) is list and all(type(i) is str and FINDING.fullmatch(i) for i in v)
        if (set(s) != set(new_state()) or s["schema"] != STATE_SCHEMA or type(s["stamp"]) is not str
                or not good(s["last"]) or not good(s["confirmed"])
                or not all(set(c) == {"open", "sent"} and good(c["open"]) and type(c["sent"]) is int for c in s["channels"].values())):
            raise ValueError("state")
        return s
    except FileNotFoundError:
        return new_state()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise Blocked("invalid_state") from None


def deliver(config: dict, state: dict, now: dt.datetime, senders=SENDERS) -> dict[str, str]:
    results = {}
    current, seconds = set(state["confirmed"]), int(now.timestamp())
    for channel in config["channels"]:
        name = channel["type"]
        previous = state["channels"].get(name, {"open": [], "sent": 0})
        known = set(previous["open"])
        started, ended, still = sorted(current - known), sorted(known - current), sorted(current & known)
        reminder = bool(still) and seconds - previous["sent"] >= config["reminder_hours"] * 3600
        if not (started or ended or reminder):
            results[name] = "unchanged"
            continue
        send, general = senders[name]
        title, body = compose(config["label"], started, ended, still, reminder, general)
        try:
            send(channel, title, body, bool(started))
        except FAILURES:
            results[name] = "failed_will_retry"
            continue
        # Only a listed reminder restarts its clock, so frequent small changes
        # cannot postpone the full list forever.
        listed = reminder or not still
        state["channels"][name] = {"open": sorted(current), "sent": seconds if listed else previous["sent"]}
        results[name] = "sent"
    return results


def store_secret(path: pathlib.Path, replace: bool) -> int:
    """Ask for a password without showing it. Nothing is printed or logged."""
    if not sys.stdin.isatty():
        raise Blocked("terminal_required")
    if path.exists() and not replace:
        raise Blocked("secret_exists")
    st = os.lstat(path.parent)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise Blocked("untrusted_directory")
    first = getpass.getpass("Password (hidden): ").replace(" ", "")
    if first != getpass.getpass("Again: ").replace(" ", ""):
        raise Blocked("entries_differ")
    if not 8 <= len(first) <= 256 or any(ord(c) < 33 or ord(c) > 126 for c in first):
        raise Blocked("unsuitable_password")
    write_private(path, first + "\n")
    print("Saved.")
    return EXIT_OK


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Wardveil alert delivery")
    home = pathlib.Path.home()
    parser.add_argument("--config", type=pathlib.Path, default=home / ".config/wardveil/alert.json")
    parser.add_argument("--state", type=pathlib.Path, default=home / ".local/state/wardveil-alert")
    parser.add_argument("--replace", action="store_true", help="allow --store-secret to replace a saved password")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--test", action="store_true", help="send one test message on every channel")
    mode.add_argument("--dry-run", action="store_true", help="show what would be sent; send and save nothing")
    mode.add_argument("--store-secret", type=pathlib.Path, metavar="FILE", help="save a password typed at a hidden prompt")
    args = parser.parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        if args.store_secret is not None:
            return store_secret(args.store_secret.expanduser(), args.replace)
        config = load_config(args.config)
        if args.test:
            results = {}
            for channel in config["channels"]:
                try:
                    SENDERS[channel["type"]][0](channel, f"{config['label']}: test alert", "Alerts from this server can reach you here.", False)
                    results[channel["type"]] = "sent"
                except FAILURES:
                    results[channel["type"]] = "failed"
            print(json.dumps({"test": results}, sort_keys=True))
            return EXIT_OK if set(results.values()) == {"sent"} else EXIT_ATTENTION
        st = os.lstat(args.state)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise Blocked("untrusted_state_directory")
        with open(os.open(args.state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), "r+") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Blocked("already_running") from None
            state = load_state(args.state / "state.json")
            stamp, found = read_source(config["source"], now)
            confirm(state, stamp, found)
            if args.dry_run:
                previews = {}
                def preview(channel, title, body, urgent):
                    previews[channel["type"]] = {"title": title, "body": body}
                deliver(config, state, now, {n: (preview, g) for n, (_, g) in SENDERS.items()})
                print(json.dumps(previews, indent=1, sort_keys=True))
                return EXIT_OK
            results = deliver(config, state, now)
            write_private(args.state / "state.json", json.dumps(state, sort_keys=True) + "\n")
            if config["heartbeat_file"] is not None and stamp:
                try:
                    write_private(pathlib.Path(config["heartbeat_file"]).expanduser(), json.dumps(
                        {"schema": HEARTBEAT_SCHEMA, "timestamp_utc": now.isoformat(timespec="seconds")}) + "\n")
                    results["heartbeat"] = "written"
                except OSError:
                    results["heartbeat"] = "failed_will_retry"
        print(json.dumps({"open": len(state["confirmed"]), **results}, sort_keys=True))
        return EXIT_ATTENTION if "failed_will_retry" in results.values() else EXIT_OK
    except Blocked as error:
        print(json.dumps({"status": "blocked", "reason": str(error)}))
        return EXIT_BLOCKED
    except OSError:
        print(json.dumps({"status": "blocked", "reason": "state_unavailable"}))
        return EXIT_BLOCKED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
