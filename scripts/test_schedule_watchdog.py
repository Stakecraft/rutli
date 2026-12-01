#!/usr/bin/env python3
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/schedule-watchdog.py. Run: python3 scripts/test_schedule_watchdog.py

The API responses are the ones recorded on 2026-12-01 (testdata/schedule-watchdog), cut down to the
fields the script reads; each test changes a copy of them.
"""

import copy
import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("schedule_watchdog", HERE / "schedule-watchdog.py")
sw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sw)

RECORDED = json.loads((HERE / "testdata" / "schedule-watchdog" / "recorded-2026-12-01.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 1, 21, 0, tzinfo=timezone.utc)
DAILY, WEEKLY = sw.DAY, sw.WEEK
PERIODS = {"proptest.yml": DAILY, "quality.yml": DAILY, "fuzz.yml": DAILY, "runner-guard.yml": DAILY,
           "ci.yml": WEEKLY, "load.yml": WEEKLY, "mutants.yml": WEEKLY, "cache-usage.yml": WEEKLY,
           "image-build-check.yml": WEEKLY, "upstream-releases.yml": WEEKLY}


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def green():
    """The recorded state with the two red runs of that day turned into successes."""
    data = copy.deepcopy(RECORDED)
    for file in ("proptest.yml", "quality.yml"):
        data[file]["runs"][0]["conclusion"] = "success"
    return data


class FakeApi:
    def __init__(self, data, issue=None):
        self.data, self.issue = data, issue
        self.created, self.comments, self.bodies = [], [], []

    def workflow(self, file):
        return self.data[file]["workflow"]

    def scheduled_runs(self, file):
        return self.data[file]["runs"]

    def open_issue(self):
        return self.issue

    def create_issue(self, body):
        self.created.append(body)
        self.issue = {"number": 7, "title": sw.TITLE, "body": body}
        return 7

    def set_body(self, number, body):
        self.bodies.append(body)
        self.issue["body"] = body

    def comment(self, number, body):
        self.comments.append(body)


def kinds(data, now=NOW):
    return {r["file"]: r["kind"] for r in sw.collect(FakeApi(data), PERIODS, now)}


class CronTests(unittest.TestCase):
    def test_lines(self):
        text = 'on:\n  schedule:\n    # - cron: "1 1 * * *"\n    - cron: "0 2 * * *"\n    - cron: \'0 6 * * 1\' # weekly\n    - cron: 30 7 * * 1\n'
        self.assertEqual(sw.cron_lines(text), ["0 2 * * *", "0 6 * * 1", "30 7 * * 1"])
        self.assertEqual(sw.cron_lines("on:\n  push:\n"), [])

    def test_schedule_without_readable_cron_is_an_error(self):
        with self.assertRaises(sw.CronError):
            sw.cron_lines("on:\n  schedule: [{cron: '0 2 * * *'}]\n  schedule:\n")

    def test_periods(self):
        self.assertEqual(sw.period_minutes(["0 2 * * *"]), DAILY)
        self.assertEqual(sw.period_minutes(["0 6 * * 1"]), WEEKLY)
        self.assertEqual(sw.period_minutes(["0 6 * * 7"]), WEEKLY)
        self.assertEqual(sw.period_minutes(["0 2 * * *", "0 6 * * 1"]), DAILY)
        self.assertEqual(sw.period_minutes(["17 3,9,15,21 * * *"]), 6 * sw.HOUR)
        self.assertEqual(sw.period_minutes(["*/15 * * * *"]), 15)
        self.assertEqual(sw.period_minutes(["0 5 * * 1-5"]), 3 * DAILY)
        self.assertEqual(sw.period_minutes(["0 5 * * 1,4"]), 4 * DAILY)

    def test_allowed_age(self):
        self.assertEqual(sw.allowed_age(DAILY), 48 * sw.HOUR)
        self.assertEqual(sw.allowed_age(WEEKLY), 8 * DAILY)

    def test_unsupported_cron_is_an_error(self):
        for cron in ("0 2 1 * *", "0 2 * 6 *", "0 2 * * MON", "@daily", "0 2 * *", "61 2 * * *", "0 2 * * 8", "*/0 2 * * *", "5/ 2 * * *"):
            with self.assertRaises(sw.CronError, msg=cron):
                sw.period_minutes([cron])


class RepositoryTests(unittest.TestCase):
    """The workflow files as they are: every schedule is readable and this workflow is left out."""

    def test_every_schedule_is_read(self):
        directory = HERE.parent / ".github" / "workflows"
        watched = sw.scheduled_workflows(directory)
        with_schedule = {p.name for p in directory.glob("*.yml") if any(sw.SCHEDULE_KEY.match(line) for line in p.read_text(encoding="utf-8").splitlines())}
        self.assertIn(sw.SELF, with_schedule)
        self.assertEqual(set(watched), with_schedule - {sw.SELF})
        self.assertEqual(watched["proptest.yml"], DAILY)
        self.assertEqual(watched["quality.yml"], DAILY)
        self.assertEqual(watched["mutants.yml"], WEEKLY)

    def test_a_new_scheduled_workflow_is_watched(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "new.yml").write_text('on:\n  schedule:\n    - cron: "5 4 * * 2"\n', encoding="utf-8")
            Path(d, "plain.yml").write_text("on:\n  push:\n", encoding="utf-8")
            Path(d, sw.SELF).write_text('on:\n  schedule:\n    - cron: "17 3 * * *"\n', encoding="utf-8")
            self.assertEqual(sw.scheduled_workflows(d), {"new.yml": WEEKLY})
            Path(d, "bad.yml").write_text('on:\n  schedule:\n    - cron: "0 0 1 * *"\n', encoding="utf-8")
            with self.assertRaises(sw.CronError):
                sw.scheduled_workflows(d)


class CheckTests(unittest.TestCase):
    def test_recorded_day(self):
        k = kinds(RECORDED)
        self.assertEqual(k.pop("proptest.yml"), "cancelled")
        self.assertEqual(k.pop("quality.yml"), "failure")
        self.assertEqual(k.pop("upstream-releases.yml"), "pending")  # merged the day before, weekly
        self.assertEqual(set(k.values()), {"ok"})

    def test_all_green(self):
        results = sw.collect(FakeApi(green()), PERIODS, NOW)
        self.assertEqual(sw.findings_of(results), [])

    def test_red_conclusions(self):
        for conclusion in ("failure", "cancelled", "timed_out", "startup_failure", "skipped", None):
            data = green()
            data["fuzz.yml"]["runs"][0]["conclusion"] = conclusion
            self.assertEqual(kinds(data)["fuzz.yml"], str(conclusion))

    def test_latest_run_counts_whatever_the_order(self):
        data = green()
        data["fuzz.yml"]["runs"][1]["conclusion"] = "failure"
        self.assertEqual(kinds(data)["fuzz.yml"], "ok")
        data["fuzz.yml"]["runs"].reverse()
        self.assertEqual(kinds(data)["fuzz.yml"], "ok")

    def test_missing_daily(self):
        data = green()
        last = sw.parse_time(data["fuzz.yml"]["runs"][0]["created_at"])
        self.assertEqual(kinds(data, last + timedelta(hours=48))["fuzz.yml"], "ok")
        res = [r for r in sw.collect(FakeApi(data), PERIODS, last + timedelta(hours=48, minutes=1)) if r["file"] == "fuzz.yml"][0]
        self.assertEqual(res["kind"], "missing")
        self.assertIn(data["fuzz.yml"]["runs"][0]["html_url"], res["text"])

    def test_missing_weekly(self):
        data = green()
        last = sw.parse_time(data["mutants.yml"]["runs"][0]["created_at"])
        self.assertEqual(kinds(data, last + timedelta(days=8))["mutants.yml"], "ok")
        self.assertEqual(kinds(data, last + timedelta(days=8, minutes=1))["mutants.yml"], "missing")

    def test_in_progress(self):
        data = green()
        run = data["fuzz.yml"]["runs"][0]
        run.update(status="in_progress", conclusion=None)
        self.assertEqual(kinds(data)["fuzz.yml"], "pending")
        run.update(status="queued")
        self.assertEqual(kinds(data)["fuzz.yml"], "pending")

    def test_stuck(self):
        data = green()
        started = NOW - timedelta(hours=25)
        data["fuzz.yml"]["runs"][0].update(status="in_progress", conclusion=None, created_at=iso(started), run_started_at=iso(started))
        self.assertEqual(kinds(data)["fuzz.yml"], "stuck")
        # A re-run of an older run counts from its own start.
        data["fuzz.yml"]["runs"][0]["run_started_at"] = iso(NOW - timedelta(hours=1))
        self.assertEqual(kinds(data)["fuzz.yml"], "pending")

    def test_never_ran(self):
        data = green()
        self.assertEqual(kinds(data)["upstream-releases.yml"], "pending")
        created = sw.parse_time(data["upstream-releases.yml"]["workflow"]["created_at"])
        self.assertEqual(kinds(data, created + timedelta(days=8, minutes=1))["upstream-releases.yml"], "never")

    def test_disabled(self):
        data = green()
        data["ci.yml"]["workflow"]["state"] = "disabled_inactivity"
        self.assertEqual(kinds(data)["ci.yml"], "disabled")


class ReportTests(unittest.TestCase):
    def results(self, data, now=NOW):
        return sw.collect(FakeApi(data), PERIODS, now)

    def test_green_and_no_issue_writes_nothing(self):
        api = FakeApi(green())
        sw.report(api, self.results(green()), NOW)
        self.assertEqual((api.created, api.comments, api.bodies), ([], [], []))

    def test_findings_open_one_issue_then_stay_quiet(self):
        api = FakeApi(RECORDED)
        results = self.results(RECORDED)
        self.assertEqual(sw.report(api, results, NOW), "opened #7")
        body = api.created[0]
        for file in ("proptest.yml", "quality.yml"):
            self.assertIn(RECORDED[file]["runs"][0]["html_url"], body)
        self.assertNotIn("fuzz.yml", body)
        self.assertRegex(body, sw.MARKER)
        # Later ticks with the same runs: nothing written, whatever the time.
        later = NOW + timedelta(hours=6)
        sw.report(api, self.results(RECORDED, later), later)
        self.assertEqual((len(api.created), api.comments, api.bodies), (1, [], []))

    def test_changed_findings_comment_once(self):
        api = FakeApi(RECORDED)
        sw.report(api, self.results(RECORDED), NOW)
        data = copy.deepcopy(RECORDED)
        data["quality.yml"]["runs"][0]["conclusion"] = "success"
        data["proptest.yml"]["runs"].insert(0, dict(data["proptest.yml"]["runs"][0], id=2, html_url="https://github.com/o/r/actions/runs/2"))
        sw.report(api, self.results(data), NOW)
        sw.report(api, self.results(data), NOW)
        self.assertEqual(len(api.created), 1)
        self.assertEqual(len(api.comments), 1)
        self.assertIn("actions/runs/2", api.comments[0])
        self.assertNotIn("quality.yml", api.comments[0])
        self.assertEqual(sw.MARKER.search(api.issue["body"]).group(1), sw.state_of(self.results(data)))

    def test_green_again_comments_once_and_leaves_the_issue_open(self):
        api = FakeApi(RECORDED)
        sw.report(api, self.results(RECORDED), NOW)
        for _ in range(2):
            sw.report(api, self.results(green()), NOW)
        self.assertEqual(len(api.comments), 1)
        self.assertIn("green", api.comments[0])
        self.assertIsNotNone(api.issue)
        self.assertFalse(hasattr(api, "close"))

    def test_issue_without_a_marker_gets_the_state(self):
        api = FakeApi(RECORDED, issue={"number": 9, "title": sw.TITLE, "body": "edited by hand"})
        sw.report(api, self.results(RECORDED), NOW)
        self.assertEqual((api.created, len(api.comments), len(api.bodies)), ([], 1, 1))

    def test_only_an_issue_opened_by_the_workflow_counts(self):
        mine = {"number": 12, "title": sw.TITLE, "user": {"login": sw.BOT}}
        listing = [{"number": 3, "title": sw.TITLE, "user": {"login": "someone"}},
                   {"number": 4, "title": sw.TITLE, "user": {"login": sw.BOT}, "pull_request": {}},
                   {"number": 5, "title": "another", "user": {"login": sw.BOT}}, mine]
        api = sw.Api("o/r", "")
        api._call = lambda method, path, body=None: listing
        self.assertEqual(api.open_issue(), mine)
        listing.remove(mine)
        self.assertIsNone(api.open_issue())


if __name__ == "__main__":
    unittest.main()
