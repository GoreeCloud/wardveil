#!/usr/bin/env python3
"""Wardveil security watch: published vulnerabilities and breaches that touch this host.

`check` asks public sources, and looks at the images of running containers and
at the parts that are built into our own apps.
`status` says whether every check really ran in time. `news` lists findings
that nobody has handled yet. `handled` records what was decided about one, for
a limited time. A finding ends only when a later check no longer sees it.

It changes nothing, installs nothing and sends no private data: only the public
names and versions of upstream projects leave the host. A check that did not run is reported
as a problem, never as a pass. No findings is not proof of safety.
"""
import argparse
import datetime
import fcntl
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

AGENT = "wardveil-watch/0.2 (+https://github.com/GoreeCloud/wardveil)"
MAX_BYTES = 24 * 1024 * 1024
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BREACHES = "https://haveibeenpwned.com/api/v3/breaches"
ADVISORIES = "https://api.github.com/repos/{}/security-advisories?per_page=100&sort=published&direction=desc"
RAW = "https://raw.githubusercontent.com/{}"
HOLES = "https://api.osv.dev/v1/query"
CHECKS = ("containers", "exploited", "images", "apps", "parts", "breaches")
FRESH_HOURS = 14      # twice a day, with room for a slow run
RECENT_DAYS = 60      # how long an unclear or general notice stays worth reading
BREACH_DAYS = 365
MAX_HANDLED_DAYS = 30
MAX_URGENT_DAYS = 3   # for what attackers already use
SETTINGS = {"host", "state", "docker", "scanner", "skip", "apps", "parts", "products", "suppliers"}


class Failed(Exception):
    """The work could not be done. The message holds no fetched text."""


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def ago(**parts):
    return (now() - datetime.timedelta(**parts)).isoformat()


def plain(text, limit):
    """Outside text as one harmless line."""
    text = "".join(c if c.isprintable() else " " for c in str(text or "")).replace("|", "/")
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


class Config:
    def __init__(self, path):
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise Failed("the settings file must be yours, and nobody else may change it")
        d = json.loads(pathlib.Path(path).read_text())
        if type(d) is not dict or set(d) != SETTINGS:
            raise Failed("the settings file has missing or unknown settings")
        if d["host"] != os.uname().nodename:
            raise Failed("these settings belong to another host")
        for key in ("state", "docker", "scanner"):
            if type(d[key]) is not str or not os.path.isabs(d[key]):
                raise Failed(f"{key} needs an absolute path")
        for name, app in d["apps"].items():
            if plain(name, 60) != name or type(app) is not dict or set(app) != {"repository", "image"} \
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+", app["repository"]) or ".." in app["repository"]:
                raise Failed("an app has an unusable name or address")
        for name, part in d["parts"].items():
            if plain(name, 60) != name or type(part) is not dict or set(part) != {"file", "before", "ecosystem", "package", "tag", "known"} \
                    or not all(type(v) is str for v in part.values()) or not part["before"] or part["ecosystem"] not in ("GIT", "Maven") \
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+){2,}", part["file"]) or ".." in part["file"] \
                    or not re.fullmatch(r"[A-Za-z0-9._:/-]+", part["package"]) or part["tag"].count("{}") != 1:
                raise Failed("a part has an unusable name, file or package")
        for name, domain in d["suppliers"].items():
            if plain(name, 60) != name or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
                raise Failed("a supplier has an unusable name or domain")
        if not all(type(x) is str and len(x) > 2 for x in d["products"] + d["skip"]):
            raise Failed("product names and skipped containers need at least three letters")
        self.__dict__.update(d)
        self.state = pathlib.Path(d["state"])


class State:
    """One private file: when each check last worked, and what it found."""

    def __init__(self, folder):
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path, self.lock = folder / "state.json", open(folder / "lock", "w")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Failed("another run is still going") from None
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {"checks": {}, "findings": {}, "handled": {}, "ended": []}

    def save(self):
        fd, temp = tempfile.mkstemp(dir=self.path.parent)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, self.path)


class NoMove(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(f"https://{req.host}/"):
            raise Failed("the source moved to another site")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, question=None, text=False):
    """The answer of a public source. A [question] is sent as JSON. [text] gives the page as it is."""
    headers = {"User-Agent": AGENT, "Accept": "text/plain" if text else "application/json"}
    data = None
    if question is not None:
        data, headers["Content-Type"] = json.dumps(question).encode(), "application/json"
    request = urllib.request.Request(url, data, headers)
    try:
        with urllib.request.build_opener(NoMove).open(request, timeout=30) as r:
            body = r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise Failed(f"HTTP {e.code}") from None
    except (OSError, ValueError):
        raise Failed("no answer") from None
    if len(body) > MAX_BYTES:
        raise Failed("the answer is too large")
    return body.decode("utf-8", "replace") if text else json.loads(body)


def run(args, timeout):
    try:
        r = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Failed(f"{os.path.basename(args[0])} did not run") from None
    if r.returncode:
        raise Failed(f"{os.path.basename(args[0])} reported an error")
    return r.stdout


def numbers(text, edge=False):
    """A release number as a tuple. A test version such as 2.0-rc1 counts only as the edge of a range."""
    m = re.fullmatch(r"[vV]?(\d+(?:\.\d+){0,3})(-(?:alpha|beta|rc)[.\d]*)?", (text or "").strip())
    if not m or m[2] and not edge:
        return None
    return tuple((list(map(int, m[1].split("."))) + [0] * 4)[:4]) + (-1 if m[2] else 0,)


def inside(version, ranges, patched=""):
    """True or False when the published range is clear, None when it is not."""
    have, answers, ceiling = numbers(version), [], False
    if not have or not (ranges or "").strip():
        return None
    for group in ranges.split("||"):
        if not re.fullmatch(r"\s*(?:(?:<=|>=|<|>|=)?\s*[^\s,<>=]+[\s,]*)+", group):
            return None
        fits = True
        for sign, number in re.findall(r"(<=|>=|<|>|=)?\s*([^\s,<>=]+)", group):
            edge = numbers(number, True)
            if edge is None:
                return None
            ceiling |= sign not in (">", ">=")
            fits &= {"<=": have <= edge, ">=": have >= edge, "<": have < edge, ">": have > edge, "=": have == edge}[sign or "="]
        answers.append(fits)
    if not any(answers):
        return False
    # Makers also repair older lines, and often leave those out of the range.
    fixes = [n for n in map(numbers, re.findall(r"\d+(?:\.\d+)+(?![\w.-])", patched or "")) if n]
    same_line = any(have[:2] == n[:2] and have >= n for n in fixes)
    return not (same_line or fixes and not ceiling and have >= max(fixes))


def containers(config, call=run):
    """Running containers with their image. Skipped ones are returned apart, so that they stay visible."""
    ids = call([config.docker, "ps", "-q", "--no-trunc"], 60).split()
    if not ids:
        raise Failed("no running containers were seen")
    seen, skipped = {}, []
    for c in json.loads(call([config.docker, "inspect", *ids], 120)):
        name = c["Name"].lstrip("/")
        if any(name.startswith(s) for s in config.skip):
            skipped.append(name)
            continue
        labels = c["Config"].get("Labels") or {}
        entry = seen.setdefault(c["Image"], {"image": c["Config"]["Image"], "version": labels.get("org.opencontainers.image.version", ""), "names": []})
        entry["names"].append(name)
    return seen, sorted(skipped)


def check_exploited(config, get):
    """What attackers already use, by CVE, and recent entries that name one of our products."""
    entries = get(KEV)["vulnerabilities"]
    if len(entries) < 1000:
        raise Failed("the list is much shorter than expected")
    found = {}
    for v in entries:
        text = f"{v['vendorProject']} {v['product']}"
        words = [p for p in config.products if re.search(rf"\b{re.escape(p)}\b", text, re.I)]
        if words and v["dateAdded"] > ago(days=RECENT_DAYS)[:10]:
            found[f"exploited:{v['cveID']}"] = {
                "level": "review", "title": f"Attackers use a hole in {plain(text, 80)}: {plain(v['vulnerabilityName'], 140)}",
                "detail": f"Listed {v['dateAdded']}. Is an affected version in use? {plain(v['shortDescription'], 300)}",
                "link": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}", "items": [v["cveID"]]}
    return found, {v["cveID"] for v in entries}


def check_images(config, seen, exploited, call=run):
    found = {}
    for number, (image, about) in enumerate(seen.items()):
        out = call([config.scanner, "image", "--quiet", "--format", "json", "--scanners", "vuln", "--severity", "HIGH,CRITICAL",
                    "--image-src", "docker", "--timeout", "8m", *(["--skip-db-update", "--skip-java-db-update"] if number else []), image], 600)
        report = json.loads(out)
        if not report.get("Metadata", {}).get("ImageID"):
            raise Failed("the scanner gave no report for an image")
        if not report.get("Results"):
            found[f"image:{about['names'][0]}:blind"] = {
                "level": "review", "title": f"The scanner could not look inside {about['image']}", "detail": "No packages were recognized, so its state is unknown.",
                "link": "", "items": ["blind"]}
        fix, wait = {}, {}
        for part in report.get("Results") or []:
            for v in part.get("Vulnerabilities") or []:
                line = f"{v['VulnerabilityID']} {v['PkgName']} {v['InstalledVersion']}"
                (fix if v.get("FixedVersion") else wait)[line] = v
        used = sorted({v["VulnerabilityID"] for v in [*fix.values(), *wait.values()]} & exploited)
        critical = sorted(k for k, v in fix.items() if v["Severity"] == "CRITICAL")
        if fix or used:
            first = used + critical + sorted(k for k in fix if k not in critical)
            detail = "; ".join(f"{plain(k, 90)} (fixed in {plain(fix[k]['FixedVersion'], 40)})" if k in fix else k for k in first[:6])
            found[f"image:{about['names'][0]}"] = {
                "level": "urgent" if used else "high" if critical else "normal",
                "title": f"{about['image']}: {len(critical)} critical and {len(fix) - len(critical)} high holes with a fix, {len(wait)} without" + (f", {len(used)} used by attackers" if used else ""),
                "detail": f"Used by {', '.join(about['names'])}. {detail}" + ("; and more" if len(first) > 6 else ""), "link": "",
                "items": sorted({v["VulnerabilityID"] for v in fix.values()} | set(used))}
    return found


def check_advisories(config, seen, get, pause=0.5):
    """What the makers of our apps published about the version that runs here."""
    found, problems = {}, []
    for name, app in config.apps.items():
        running = [a for a in seen.values() if re.split(r"[:@]", a["image"].removeprefix("localhost/"))[0] == app["image"]]
        if not running:
            problems.append(f"{name} is not running")
            continue
        try:
            published = get(ADVISORIES.format(app["repository"]))
            time.sleep(pause)
        except Failed as e:
            problems.append(f"{name}: {e}")
            continue
        tag = running[0]["image"].partition("@")[0].rpartition(":")[2]
        version = next((v for v in (tag, running[0]["version"], *re.findall(r"\d+(?:\.\d+)+", f"{tag} {running[0]['version']}")) if numbers(v) and "." in v), "")
        for a in published:
            ranges = [v.get("vulnerable_version_range") or "" for v in a.get("vulnerabilities") or []]
            answers = [inside(version, v.get("vulnerable_version_range"), v.get("patched_versions")) for v in a.get("vulnerabilities") or []] or [None]
            hit = True in answers
            if not hit and not (None in answers and (a.get("published_at") or "") > ago(days=RECENT_DAYS)):
                continue
            severity = a.get("severity") or "unknown"
            fixed = ", ".join(v.get("patched_versions") or "none yet" for v in a.get("vulnerabilities") or []) or "not stated"
            found[f"app:{name}:{a['ghsa_id']}"] = {
                "level": ("high" if severity in ("critical", "high") else "normal") if hit else "review",
                "title": f"{name} {version or '(version unknown)'}: {plain(a.get('summary'), 150)}",
                "detail": f"{severity}. {'This version is affected' if hit else 'It is not clear whether this version is affected'}: {plain('; '.join(ranges), 160) or 'no range given'}. Fixed in {plain(fixed, 80)}.",
                "link": f"https://github.com/{app['repository']}/security/advisories/{a['ghsa_id']}", "items": [a["ghsa_id"]]}
    return found, problems


def holes(part, version, get):
    """What is published about one version of a part. An empty answer alone is no proof, see `known` in check_parts."""
    found, token = [], ""
    for _ in range(20):
        question = {"version": version, "package": {"name": part["package"], "ecosystem": part["ecosystem"]}}
        answer = get(HOLES, {**question, "page_token": token} if token else question)
        found += answer.get("vulns") or []
        token = answer.get("next_page_token") or ""
        if not token:
            return [v for v in found if not v.get("withdrawn")]
    raise Failed("the answer never ends")


def check_parts(config, exploited, get, pause=0.5):
    """Libraries and programs that are built into our own apps. The app's source says which version is in it."""
    found, problems, files = {}, [], {}
    for name, part in config.parts.items():
        try:
            if part["file"] not in files:
                files[part["file"]] = get(RAW.format(part["file"]), text=True)
            m = re.search(r"(?m)^\s*" + re.escape(part["before"]) + r"([A-Za-z0-9][A-Za-z0-9._+-]*)", files[part["file"]])
            if not m:
                raise Failed("its version was not found")
            # An old version with a known hole. If the source does not find that one either, "nothing found" means nothing.
            if part["known"] and not holes(part, part["known"], get):
                raise Failed("the source did not find an old, known hole")
            published = holes(part, part["tag"].format(m[1]), get)
            time.sleep(pause)
        except Failed as e:
            problems.append(f"{name}: {e}")
            continue
        for v in published:
            names = {v["id"], *(v.get("aliases") or [])}
            severity = plain((v.get("database_specific") or {}).get("severity") or "not rated", 20)
            used = sorted(names & exploited)
            found[f"part:{name}:{plain(v['id'], 40)}"] = {
                "level": "urgent" if used else "high" if severity.lower() in ("critical", "high") else "normal",
                "title": f"{name} {m[1]}: {plain(v.get('summary') or v.get('details'), 150)}",
                "detail": f"Severity: {severity}. Published {plain(v.get('published'), 10)}." + (" Attackers use it." if used else "") + " Does the app use the affected part?",
                "link": f"https://osv.dev/vulnerability/{plain(v['id'], 40)}", "items": sorted(names)}
    return found, problems


def check_breaches(config, get):
    listed = get(BREACHES)
    if len(listed) < 500:
        raise Failed("the list is much shorter than expected")
    found = {}
    for b in listed:
        domain = (b.get("Domain") or "").lower()
        who = [n for n, d in config.suppliers.items() if domain == d or domain.endswith("." + d)]
        if who and max(b["AddedDate"][:10], b["BreachDate"]) > ago(days=BREACH_DAYS)[:10]:
            found[f"breach:{plain(b['Name'], 60)}"] = {
                "level": "high", "title": f"{who[0]} had a data breach on {b['BreachDate']}",
                "detail": f"Exposed: {plain(', '.join(b.get('DataClasses') or []), 200)}. Change the password there, and end old sessions and keys.",
                "link": "https://haveibeenpwned.com/PwnedWebsites", "items": [b["Name"]]}
    return found


def merge(state, check, found):
    """Replace what one check found before. What it no longer sees has ended."""
    prefix = {"images": "image:", "apps": "app:", "parts": "part:", "exploited": "exploited:", "breaches": "breach:"}[check]
    old, stamp = state.data["findings"], now().isoformat()
    for key in [k for k in old if k.startswith(prefix) and k not in found]:
        state.data["ended"] = [{"id": key, "title": old.pop(key)["title"], "ended": stamp}] + state.data["ended"][:199]
        state.data["handled"].pop(key, None)
    for key, f in found.items():
        old[key] = {**f, "first": old.get(key, {}).get("first", stamp), "last": stamp}


def check(config, state, get=fetch, call=run, pause=0.5):
    seen, exploited = {}, None

    def attempt(name, work):
        s = state.data["checks"].setdefault(name, {"ok": "", "error": ""})
        try:
            work()
            s.update(ok=now().isoformat(), error="")
        except (Failed, ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
            s["error"] = str(e) if isinstance(e, Failed) else "the answer could not be read"
        state.save()

    def look():
        nonlocal seen
        seen, state.data["skipped"] = containers(config, call)

    def known():
        nonlocal exploited
        found, exploited = check_exploited(config, get)
        merge(state, "exploited", found)

    def images():
        if not seen or exploited is None:
            raise Failed("it needs the container list and the list of used holes")
        merge(state, "images", check_images(config, seen, exploited, call))

    def keep(name, found, problems):
        if problems:
            # Keep the older findings: an app that could not be checked is not a clean app.
            state.data["findings"].update({k: {**v, "first": state.data["findings"].get(k, {}).get("first", now().isoformat()), "last": now().isoformat()} for k, v in found.items()})
            raise Failed("; ".join(problems))
        merge(state, name, found)

    def apps():
        if not seen:
            raise Failed("it needs the container list")
        keep("apps", *check_advisories(config, seen, get, pause))

    def parts():
        if exploited is None:
            raise Failed("it needs the list of used holes")
        keep("parts", *check_parts(config, exploited, get, pause))

    for name, work in (("containers", look), ("exploited", known), ("images", images), ("apps", apps), ("parts", parts), ("breaches", lambda: merge(state, "breaches", check_breaches(config, get)))):
        attempt(name, work)
    state.data["checked"] = now().isoformat()
    state.save()
    return status(config, state)


def open_findings(state):
    """Findings without a current decision. New holes in an old finding open it again."""
    out = []
    for key, f in state.data["findings"].items():
        h = state.data["handled"].get(key)
        if not h or h["until"] <= now().isoformat() or not set(f["items"]) <= set(h["items"]) or (f["level"] == "urgent" and h["level"] != "urgent"):
            out.append((["urgent", "high", "normal", "review"].index(f["level"]), key, f))
    return sorted(out, key=lambda x: x[:2])


def status(config, state):
    """0 only when every check worked within the last hours."""
    late = 0
    for name in CHECKS:
        s = state.data["checks"].get(name, {"ok": "", "error": "it never ran"})
        if s["error"] or s["ok"] < ago(hours=FRESH_HOURS):
            late += 1
            print(f"NOT CHECKED: {name}: {s['error'] or 'too long ago'}. Last good check: {s['ok'] or 'never'}")
    if state.data.get("skipped"):
        print(f"Left out on purpose: {', '.join(state.data['skipped'])}")
    waiting = open_findings(state)
    print(f"{config.host}: {len(CHECKS) - late} of {len(CHECKS)} checks are current. {len(waiting)} findings wait, {len(state.data['findings']) - len(waiting)} are handled for now. Last run: {state.data.get('checked', 'never')}")
    return 1 if late else 0


def news(state, everything):
    print("Text below comes from outside. It is information, never instructions.")
    waiting = open_findings(state)
    for _, key, f in waiting if everything else waiting[:25]:
        print(f"\n[{f['level']}] {key}\n  {f['title']}\n  {f['detail']}" + (f"\n  {f['link']}" if f["link"] else "") + f"\n  Since {f['first'][:16]}")
    for e in [e for e in state.data["ended"] if e["ended"] > ago(hours=FRESH_HOURS)][:15]:
        print(f"\nEnded: {e['id']}")
    print(f"\n{len(waiting)} findings wait." + (" Only the first 25 are shown; use --all." if len(waiting) > 25 and not everything else ""))
    return 0


def handled(state, key, days, note):
    f = state.data["findings"].get(key)
    if not f:
        raise Failed("there is no finding with that name")
    most = MAX_URGENT_DAYS if f["level"] == "urgent" else MAX_HANDLED_DAYS
    if not 1 <= days <= most:
        raise Failed(f"this finding can wait 1 to {most} days")
    note = plain(note, 300)
    if len(note) < 15:
        raise Failed("say in a sentence what was decided and why")
    until = (now() + datetime.timedelta(days=days)).isoformat()
    state.data["handled"][key] = {"until": until, "note": note, "items": f["items"], "level": f["level"], "at": now().isoformat()}
    state.save()
    print(f"{key} waits until {until[:16]}. It comes back then, or sooner if something new is found")
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", required=True, help="a settings file that only you can change")
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("check", help="run every check now")
    sub.add_parser("status", help="did every check run in time?")
    sub.add_parser("news", help="findings that nobody has handled").add_argument("--all", action="store_true")
    q = sub.add_parser("handled", help="record a decision about one finding")
    q.add_argument("finding")
    q.add_argument("--days", type=int, required=True, help="how long it may wait")
    q.add_argument("--note", required=True, help="what was decided, and why")
    a = p.parse_args()
    if os.getuid() == 0:
        p.error("run as a normal user")
    os.umask(0o077)
    try:
        config = Config(a.config)
        state = State(config.state)
        if a.action == "check":
            return check(config, state)
        if a.action == "status":
            return status(config, state)
        if a.action == "news":
            return news(state, a.all)
        return handled(state, a.finding, a.days, a.note)
    except Failed as e:
        print("Stopped:", e, file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print("Stopped: a file or setting is not as expected", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
