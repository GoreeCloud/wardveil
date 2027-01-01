"""Offline tests with invented sources. Nothing here touches the network or Docker."""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = next(p for p in (HERE.parent / "tools/watch/wardveil_watch.py", HERE / "wardveil_watch.py") if p.exists())
spec = importlib.util.spec_from_file_location("wardveil_watch", SOURCE)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
TODAY = w.now().date().isoformat()


def hole(cve="CVE-2026-1", severity="HIGH", fixed="2"):
    return {"VulnerabilityID": cve, "PkgName": "lib", "InstalledVersion": "1", "FixedVersion": fixed, "Severity": severity}


class Watch(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = pathlib.Path(temp.name)
        self.settings = {"host": os.uname().nodename, "state": str(self.dir / "state"), "docker": "/x/docker", "scanner": "/x/scan", "skip": ["test-"],
                         "apps": {"Vault": {"repository": "a/vault", "image": "v/vault"}},
                         "parts": {"Phone: lib": {"file": "a/phone/main/versions.txt", "before": "LIB=", "ecosystem": "GIT", "package": "example.org/a/lib", "tag": "v{}", "known": "0.1"}},
                         "products": ["Docker"], "suppliers": {"Shop": "shop.example"}}
        self.holes, self.results, self.scans, self.broken = [], True, [], set()
        self.kev = [{"cveID": f"CVE-2000-{n}", "vendorProject": "Old", "product": "Thing", "dateAdded": "2020-01-01", "vulnerabilityName": "n", "shortDescription": "d"} for n in range(1000)]
        self.breaches = [{"Name": f"B{n}", "Domain": f"b{n}.example", "AddedDate": "2020-01-01T00:00:00Z", "BreachDate": "2020-01-01", "DataClasses": []} for n in range(500)]
        self.advisories = []
        self.versions, self.published, self.asked = "# LIB=9\nLIB=1.2\n", {"0.1": [{"id": "OLD-1"}]}, []
        self.image = "v/vault:1.5.0"

    def config(self, **change):
        path = self.dir / "settings.json"
        path.write_text(json.dumps({**self.settings, **change}))
        path.chmod(0o600)
        return w.Config(path)

    def get(self, url, question=None, text=False):
        if url == w.HOLES:
            self.asked.append(question)
            if "holes" in self.broken:
                raise w.Failed("no answer")
            pages = self.published.get(question["version"], [])
            page = int(question.get("page_token", 0))
            return {"vulns": pages[page:page + 1], **({"next_page_token": str(page + 1)} if page + 1 < len(pages) else {})}
        if text:
            self.assertEqual(url, "https://raw.githubusercontent.com/a/phone/main/versions.txt")
            return self.versions
        name = "kev" if url == w.KEV else "breaches" if url == w.BREACHES else "advisories"
        if name in self.broken:
            raise w.Failed("no answer")
        return {"vulnerabilities": self.kev} if name == "kev" else getattr(self, name)

    def call(self, args, timeout):
        if args[1] == "ps":
            return "one\ntwo\n"
        if args[1] == "inspect":
            return json.dumps([{"Name": "/vault", "Image": "sha256:1", "Config": {"Image": self.image, "Labels": None}},
                               {"Name": "/test-thing", "Image": "sha256:2", "Config": {"Image": "t", "Labels": {}}}])
        self.scans.append(args[-1])
        if "scan" in self.broken:
            raise w.Failed("scan reported an error")
        return json.dumps({"Metadata": {"ImageID": "sha256:1"}, "Results": [{"Vulnerabilities": self.holes}] if self.results else None})

    def run_check(self, **change):
        config = self.config(**change)
        self.state = w.State(config.state)
        self.addCleanup(self.state.lock.close)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = w.check(config, self.state, self.get, self.call, 0)
        self.state.lock.close()
        self.out = out.getvalue()
        return code

    def levels(self):
        return {k: f["level"] for _, k, f in w.open_findings(self.state)}

    def test_quiet_day(self):
        self.assertEqual(self.run_check(), 0)
        self.assertEqual(self.levels(), {})
        self.assertEqual(self.scans, ["sha256:1"])
        self.assertIn("Left out on purpose: test-thing", self.out)

    def test_levels_of_an_image(self):
        for holes, level in (([hole()], "normal"), ([hole(severity="CRITICAL")], "high"), ([hole(cve="CVE-2000-5", fixed="")], "urgent")):
            self.holes = holes
            self.assertEqual(self.run_check(), 0)
            self.assertEqual(self.levels(), {"image:vault": level})
        self.holes = [hole(fixed="")]
        self.run_check()
        self.assertEqual(self.levels(), {})
        self.assertEqual(self.state.data["ended"][0]["id"], "image:vault")

    def test_unreadable_image_is_not_clean(self):
        self.results = False
        self.run_check()
        self.assertEqual(self.levels(), {"image:vault:blind": "review"})

    def test_a_failed_check_is_never_a_pass(self):
        self.holes = [hole()]
        self.run_check()
        for broken in ("scan", "kev", "breaches", "advisories", "holes"):
            self.broken = {broken}
            self.assertEqual(self.run_check(), 1, broken)
            self.assertIn("NOT CHECKED", self.out)
            self.assertIn("image:vault", self.levels(), "an older finding must stay when its check fails")

    def test_short_lists_are_refused(self):
        self.kev = self.kev[:10]
        self.assertEqual(self.run_check(), 1)
        self.setUp()
        self.breaches = self.breaches[:10]
        self.assertEqual(self.run_check(), 1)

    def test_advisories(self):
        def one(ranges, severity="high", when=TODAY):
            self.advisories = [{"ghsa_id": "GHSA-1", "severity": severity, "published_at": when + "T00:00:00Z", "summary": "s",
                                "vulnerabilities": [{"vulnerable_version_range": ranges, "patched_versions": "1.6.0"}]}]
            self.assertEqual(self.run_check(), 0)
            return self.levels().get("app:Vault:GHSA-1")
        self.assertEqual(one("< 1.6.0"), "high")
        self.assertEqual(one(">= 1.0, <= 1.5.0", "low", "2020-01-01"), "normal")
        self.assertIsNone(one("< 1.5.0"))
        self.assertIsNone(one(">= 1.0, < 1.4.9"))
        self.assertEqual(one("before the summer"), "review")
        self.assertIsNone(one("before the summer", when="2020-01-01"))
        self.assertEqual(one("= 1.5"), "high")
        self.image = "v/vault:latest"
        self.assertEqual(one("< 1.0.0"), "review")

    def test_ranges_as_makers_write_them(self):
        for version, ranges, patched, answer in (
                ("9.1.2", ">= 5.0.0", "9.3.0, 9.1.2, 7.2.7", False), ("9.1.1", ">= 5.0.0", "9.3.0, 9.1.2, 7.2.7", True),
                ("9.2.0", "<= 9.2.0", "9.3.0, 9.1.2", True), ("9.1.2", "<= 9.2.0", "9.3.0, 9.1.2", False),
                ("3.6.2", ">=2.13.1", "2.13.2", False), ("2.13.1", ">=2.13.1", "2.13.2", True), ("3.6.2", ">=2.13.1", "", True),
                ("3.9.4", ">= 3.3.0 < 3.9.0", "3.9.0", False), ("3.5.0", ">= 3.3.0 < 3.9.0", "3.9.0", True),
                ("9.2.2", ">= 7.2.4, <= 9.2.0-rc2", "", False), ("9.1.9", ">= 7.2.4, <= 9.2.0-rc2", "", True), ("9.2.0", "< 9.2.0-rc2", "", False),
                ("1.5.0", "<= 1.5.0", "1.4.0", True), ("1.5.0", ">= 1.0", "1.6.0-beta", True),
                ("7.2.1", "7.2.x, 4.0.x", "7.2.5", None), ("1.0-rc1", "< 2.0", "", None), ("1.0", "", "", None), ("1.0", "all < two", "", None),
                ("1.0", "< 0.5 || >= 1.0, < 1.1", "", True), ("0.7", "< 0.5 || >= 1.0, < 1.1", "", False)):
            self.assertIs(w.inside(version, ranges, patched), answer, (version, ranges, patched))

    def test_a_pinned_image_keeps_its_version(self):
        self.image = "localhost/v/vault:1.5.0-alpine@sha256:" + "a" * 64
        self.advisories = [{"ghsa_id": "GHSA-1", "severity": "low", "published_at": TODAY, "summary": "s", "vulnerabilities": [{"vulnerable_version_range": "< 1.5.1", "patched_versions": ""}]}]
        self.run_check()
        self.assertEqual(self.levels(), {"app:Vault:GHSA-1": "normal"})

    def test_an_app_that_does_not_run_is_a_problem(self):
        self.image = "v/other:1"
        self.assertEqual(self.run_check(), 1)
        self.assertIn("Vault is not running", self.out)

    def test_parts_of_our_own_apps(self):
        self.assertEqual(self.run_check(), 0)
        self.assertEqual(self.levels(), {})
        self.assertEqual([q["version"] for q in self.asked], ["0.1", "v1.2"], "a comment is not a version")
        self.published["v1.2"] = [{"id": "CVE-2026-5", "summary": "s"}, {"id": "GHSA-6", "database_specific": {"severity": "HIGH"}},
                                  {"id": "GHSA-7", "aliases": ["CVE-2000-5"]}, {"id": "CVE-2026-8", "withdrawn": TODAY}]
        self.assertEqual(self.run_check(), 0)
        self.assertEqual(self.levels(), {"part:Phone: lib:GHSA-7": "urgent", "part:Phone: lib:GHSA-6": "high", "part:Phone: lib:CVE-2026-5": "normal"})
        self.versions = "LIB=1.3\n"
        self.run_check()
        self.assertEqual(self.levels(), {}, "a newer version ends them")

    def test_an_answer_about_parts_has_to_prove_itself(self):
        self.published["v1.2"] = [{"id": "CVE-2026-5"}]
        self.run_check()
        for versions, known, says in (("LIB=1.2\n", [], "old, known hole"), ("OTHER=1.2\n", [{"id": "OLD-1"}], "version was not found")):
            self.versions, self.published = versions, {"0.1": known}
            self.assertEqual(self.run_check(), 1)
            self.assertIn(says, self.out)
            self.assertIn("part:Phone: lib:CVE-2026-5", self.levels(), "an older finding must stay when its check fails")

    def test_products_and_suppliers(self):
        self.kev.append({**self.kev[0], "cveID": "CVE-2026-9", "vendorProject": "Docker", "product": "Engine", "dateAdded": TODAY})
        self.kev.append({**self.kev[0], "cveID": "CVE-2026-8", "vendorProject": "Dockerish", "product": "Engine", "dateAdded": TODAY})
        self.breaches.append({**self.breaches[0], "Name": "Shop", "Domain": "shop.example", "BreachDate": TODAY})
        self.breaches.append({**self.breaches[0], "Name": "Other", "Domain": "notshop.example", "BreachDate": TODAY})
        self.run_check()
        self.assertEqual(self.levels(), {"exploited:CVE-2026-9": "review", "breach:Shop": "high"})

    def decide(self, days, key="image:vault", note="Waits for the maker to publish it"):
        with contextlib.redirect_stdout(io.StringIO()):
            w.handled(self.state, key, days, note)

    def test_a_decision_is_limited(self):
        self.holes = [hole()]
        self.run_check()
        for days, key, note in ((0, "image:vault", "x" * 20), (31, "image:vault", "x" * 20), (5, "image:vault", "short"), (5, "image:none", "x" * 20)):
            with self.assertRaises(w.Failed):
                self.decide(days, key, note)
        self.decide(30)
        self.assertEqual(self.levels(), {})
        self.run_check()
        self.assertEqual(self.levels(), {}, "the decision must outlive the next check")
        self.holes.append(hole("CVE-2026-2"))
        self.run_check()
        self.assertIn("image:vault", self.levels(), "a new hole must open it again")

    def test_an_old_decision_ends(self):
        self.holes = [hole()]
        self.run_check()
        self.decide(1)
        self.state.data["handled"]["image:vault"]["until"] = "2020-01-01T00:00:00+00:00"
        self.assertIn("image:vault", self.levels())

    def test_urgent_waits_three_days_at_most(self):
        self.holes = [hole("CVE-2026-1")]
        self.run_check()
        self.decide(30)
        self.kev.append({**self.kev[0], "cveID": "CVE-2026-1"})
        self.run_check()
        self.assertEqual(self.levels(), {"image:vault": "urgent"}, "attackers starting to use it must open it again")
        with self.assertRaises(w.Failed):
            self.decide(4)
        self.decide(3)

    def test_stale_is_late(self):
        self.run_check()
        self.state.data["checks"]["breaches"]["ok"] = w.ago(hours=15)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w.status(self.config(), self.state), 1)

    def test_settings_are_strict(self):
        for change in ({"host": "other"}, {"docker": "docker"}, {"skip": [""]}, {"extra": 1}, {"suppliers": {"X": "https://x"}},
                       {"apps": {"A": {"repository": "a/..", "image": "x"}}}, {"parts": {"A": {}}},
                       *({"parts": {"A": {**self.settings["parts"]["Phone: lib"], **bad}}} for bad in (
                           {"file": "a/phone/../x/y"}, {"file": "https://x/y/z/a"}, {"before": ""}, {"ecosystem": "Other"}, {"tag": "v"}, {"package": "a b"}, {"known": 1}))):
            with self.assertRaises(w.Failed, msg=str(change)):
                self.config(**change)
        path = self.dir / "settings.json"
        path.write_text(json.dumps(self.settings))
        path.chmod(0o666)
        with self.assertRaises(w.Failed):
            w.Config(path)

    def test_outside_text_is_one_line(self):
        self.assertEqual(w.plain("a\n\x1b[31mb | c", 50), "a [31mb / c")


if __name__ == "__main__":
    unittest.main()
