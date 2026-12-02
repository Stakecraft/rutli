#!/usr/bin/env python3
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
"""Report scheduled workflow runs that are red, cancelled or missing.

Called by .github/workflows/schedule-watchdog.yml. For every workflow in .github/workflows that has
a `schedule:` trigger (this one excepted) it reads the latest run with `event=schedule` and reports:

  * a latest scheduled run that did not conclude `success` (failure, cancelled, timed_out, ...);
  * a latest scheduled run older than the workflow's period plus a grace window: GitHub starts
    scheduled runs late and may drop one altogether;
  * a scheduled run that has been queued or in progress for more than a day;
  * a workflow that is disabled, or that has never run on schedule although it is old enough.

The list of workflows and their periods comes from the `cron:` lines of the checked-out workflow
files, so a new scheduled workflow is watched without a second edit. A cron line the script cannot
read is an error, not a workflow left out.

Findings go to one issue with a fixed title: opened when there is none, commented on when the set of
findings changes, and commented on once when everything is green again. The issue is never closed
from here. The current set is kept as a marker in the issue's body, so a tick that sees the same
findings writes nothing.

Environment: GITHUB_REPOSITORY, GH_TOKEN (actions: read, issues: write), optionally GITHUB_API_URL
and GITHUB_STEP_SUMMARY. `--dry-run` prints the findings and does not read or write issues.
Standard library only, Python 3.11 or newer. Tests: scripts/test_schedule_watchdog.py.
"""

import hashlib
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from operator import itemgetter
from pathlib import Path

SELF = "schedule-watchdog.yml"
TITLE = "Scheduled runs are red or missing"
LABELS = ["area:ci", "type:test", "prio:p1"]
BOT = "github-actions[bot]"

HOUR = 60
DAY = 24 * HOUR
WEEK = 7 * DAY
# How much older than its period the latest scheduled run may be: a nightly run is reported after
# 48 hours, a weekly one after 8 days. Scheduled runs have started up to 16 hours late, so a run on
# time followed by a late one are 40 hours apart.
GRACE = DAY
# A scheduled run still queued or in progress after this long is reported.
STUCK = DAY

MARKER = re.compile(r"<!-- schedule-watchdog state: ([0-9a-f]{16}) -->")
CRON_LINE = re.compile(r"""^\s*-\s*cron:\s*(?:"([^"]*)"|'([^']*)'|([^#]*?))\s*(?:#.*)?$""")
SCHEDULE_KEY = re.compile(r"^\s*schedule:\s*(?:#.*)?$")


class CronError(ValueError):
    pass


def cron_lines(text):
    """The cron expressions of a workflow file; [] when it has no schedule trigger."""
    lines = text.splitlines()
    crons = [next(g for g in m.groups() if g is not None).strip()
             for m in (CRON_LINE.match(line) for line in lines) if m]
    if not crons and any(SCHEDULE_KEY.match(line) for line in lines):
        raise CronError("a `schedule:` key but no `- cron:` line this script can read")
    return crons


def _field(expr, lo, hi):
    """One cron field as a set of numbers: `*`, `a`, `a-b`, lists, and `/step` on `*` or a range."""
    out = set()
    for part in expr.split(","):
        rng, _, step = part.partition("/")
        if not re.fullmatch(r"\*|\d+(-\d+)?", rng) or (step and not step.isdigit()) or ("/" in part and not step):
            raise CronError(f"unsupported cron field {expr!r}")
        if rng == "*":
            first, last = lo, hi
        elif "-" in rng:
            first, last = (int(x) for x in rng.split("-"))
        else:
            first = int(rng)
            last = hi if step else first
        if not lo <= first <= last <= hi or step == "0":
            raise CronError(f"cron field {expr!r} out of range {lo}-{hi}")
        out.update(range(first, last + 1, int(step or 1)))
    return out


def fire_minutes(cron):
    """Minutes of the week (0 = Sunday 00:00 UTC) at which a cron expression fires."""
    fields = cron.split()
    if len(fields) != 5:
        raise CronError(f"cron {cron!r} does not have five fields")
    if fields[2] != "*" or fields[3] != "*":
        raise CronError(f"cron {cron!r} restricts the day of month or the month: only weekly patterns are supported")
    minutes, hours = _field(fields[0], 0, 59), _field(fields[1], 0, 23)
    days = {d % 7 for d in _field(fields[4], 0, 7)}
    return {d * DAY + h * HOUR + m for d in days for h in hours for m in minutes}


def period_minutes(crons):
    """The longest wait between two consecutive ticks of a workflow's cron lines, in minutes."""
    ticks = sorted(set().union(*(fire_minutes(c) for c in crons)))
    return max(b - a for a, b in pairwise([*ticks, ticks[0] + WEEK]))


def allowed_age(period):
    return period + GRACE


def scheduled_workflows(directory):
    """{file name: period in minutes} for every workflow with a schedule trigger, except this one."""
    out, errors = {}, []
    for path in sorted(p for p in Path(directory).iterdir() if p.suffix in (".yml", ".yaml")):
        if path.name == SELF:
            continue
        try:
            crons = cron_lines(path.read_text(encoding="utf-8"))
            if crons:
                out[path.name] = period_minutes(crons)
        except CronError as e:
            errors.append(f"{path.name}: {e}")
    if errors:
        raise CronError("; ".join(errors))
    return out


def parse_time(s):
    return datetime.fromisoformat(s).astimezone(UTC)


def _when(t):
    return t.strftime("%Y-%m-%d %H:%M UTC")


def _span(minutes):
    return f"{minutes // DAY} d" if minutes % DAY == 0 and minutes > DAY else f"{minutes // HOUR} h"


def check(file, period, workflow, runs, now):
    """One workflow's verdict: a dict with `file`, `name`, `kind`, `text`, and `key` for a finding.

    kind: ok | pending (running, or too new to have run) | a finding: disabled, never, missing,
    stuck, or the run's conclusion.
    """
    name = workflow.get("name") or file
    limit = allowed_age(period)
    res = {"file": file, "name": name, "key": None}

    def finding(kind, text, run=None):
        res.update(kind=kind, text=text, key=f"{file}:{kind}:{run['id'] if run else '-'}")
        return res

    def fine(kind, text):
        res.update(kind=kind, text=text)
        return res

    if workflow.get("state") != "active":
        return finding("disabled", f"the workflow is not active (state `{workflow.get('state')}`), so its schedule does not run")
    runs = sorted(runs, key=itemgetter("created_at"), reverse=True)
    if not runs:
        age = now - parse_time(workflow["created_at"])
        if age <= timedelta(minutes=limit):
            return fine("pending", "no scheduled run yet; the workflow is newer than its period")
        return finding("never", f"no scheduled run at all, although the workflow has existed since {_when(parse_time(workflow['created_at']))}")
    run = runs[0]
    link = f"[{run['id']}]({run['html_url']})"
    created = parse_time(run["created_at"])
    if now - created > timedelta(minutes=limit):
        return finding("missing", f"no scheduled run since {_when(created)} (run {link}, {run.get('conclusion') or run.get('status')}); "
                                  f"one is due every {_span(period)} and reported missing after {_span(limit)}", run)
    if run.get("status") != "completed":
        started = parse_time(run.get("run_started_at") or run["created_at"])
        if now - started > timedelta(minutes=STUCK):
            return finding("stuck", f"scheduled run {link} has been `{run.get('status')}` since {_when(started)}", run)
        return fine("pending", f"scheduled run {run['id']} is {run.get('status')}")
    if run.get("conclusion") != "success":
        return finding(str(run.get("conclusion")), f"latest scheduled run {link} concluded `{run.get('conclusion')}` (started {_when(created)})", run)
    return fine("ok", f"scheduled run {run['id']} succeeded, started {_when(created)}")


def findings_of(results):
    return [r for r in results if r["key"]]


def state_of(results):
    keys = sorted(r["key"] for r in findings_of(results))
    return hashlib.sha256("\n".join(keys).encode()).hexdigest()[:16]


def render(results, now):
    """Markdown for the issue body or a comment (without the state marker)."""
    found = findings_of(results)
    if not found:
        return (f"Every scheduled workflow's latest scheduled run is green and recent enough ({_when(now)}).\n\n"
                "Not closed automatically: close it when the cause is understood.")
    lines = [f"Scheduled workflows that need a look ({_when(now)}):", ""]
    lines += [f"- **{r['name']}** (`{r['file']}`): {r['text']}" for r in found]
    lines += ["", f"Checked by `.github/workflows/{SELF}`; a comment follows when this list changes. Not closed automatically."]
    return "\n".join(lines)


def summary(results, now):
    lines = [f"### Scheduled runs, {_when(now)}", "", "| Workflow | State | Detail |", "|---|---|---|"]
    lines += [f"| {r['name']} (`{r['file']}`) | {'**' + r['kind'] + '**' if r['key'] else r['kind']} | {r['text']} |" for r in results]
    return "\n".join(lines) + "\n"


class Api:
    """The GitHub REST calls the watchdog needs; tests replace it."""

    def __init__(self, repo, token, base="https://api.github.com"):
        if not base.startswith("https://"):
            raise ValueError("the API URL must be an https:// URL")
        self.repo, self.token, self.host = repo, token, base.removeprefix("https://").rstrip("/")

    def _call(self, method, path, body=None):
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None if body is None else json.dumps(body).encode()
        # A read is tried three times; a write once, so a lost answer cannot post a comment twice.
        for attempt in range(3 if method == "GET" else 1):
            if attempt:
                time.sleep(5 * attempt)
            try:
                # The scheme is spelled out here: nothing but https is ever opened.
                with urllib.request.urlopen(urllib.request.Request(
                        f"https://{self.host}/repos/{self.repo}/{path}", data=data, headers=headers, method=method), timeout=30) as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as e:
                error = f"HTTP {e.code}"
                if e.code < 500 and e.code != 429:
                    break
            except (OSError, http.client.HTTPException, ValueError) as e:
                error = type(e).__name__
        raise RuntimeError(f"{method} {path.partition('?')[0]}: {error}")

    def workflow(self, file):
        return self._call("GET", f"actions/workflows/{file}")

    def scheduled_runs(self, file):
        # Newest first; the latest one is all the checks need.
        return self._call("GET", f"actions/workflows/{file}/runs?event=schedule&per_page=1")["workflow_runs"]

    def open_issue(self):
        # A plain listing, not the search API: the search index lags. Only an issue this workflow's
        # token opened counts, so nobody else's issue with the same title is written to.
        issues = self._call("GET", f"issues?state=open&labels={','.join(LABELS)}&per_page=100")
        mine = [i for i in issues if i["title"] == TITLE and "pull_request" not in i and i["user"]["login"] == BOT]
        return min(mine, key=itemgetter("number")) if mine else None

    def create_issue(self, body):
        return self._call("POST", "issues", {"title": TITLE, "body": body, "labels": LABELS})["number"]

    def set_body(self, number, body):
        self._call("PATCH", f"issues/{number}", {"body": body})

    def comment(self, number, body):
        self._call("POST", f"issues/{number}/comments", {"body": body})


def collect(api, expected, now):
    return [check(file, period, api.workflow(file), api.scheduled_runs(file), now) for file, period in sorted(expected.items())]


def report(api, results, now):
    """Bring the issue in step with the results. Returns one log line."""
    state, text = state_of(results), render(results, now)
    body = f"{text}\n\n<!-- schedule-watchdog state: {state} -->"
    issue = api.open_issue()
    if issue is None:
        if not findings_of(results):
            return "no findings, no open issue"
        return f"opened #{api.create_issue(body)}"
    seen = MARKER.search(issue.get("body") or "")
    if seen and seen.group(1) == state:
        return f"#{issue['number']} already shows this state"
    api.comment(issue["number"], text)
    api.set_body(issue["number"], body)
    return f"commented on #{issue['number']}"


def main(argv):
    dry_run = "--dry-run" in argv[1:]
    repo = os.environ["GITHUB_REPOSITORY"]
    now = datetime.now(UTC)
    try:
        expected = scheduled_workflows(Path(__file__).resolve().parent.parent / ".github" / "workflows")
    except CronError as e:
        print(f"cannot read the schedules: {e}", file=sys.stderr)
        return 2
    api = Api(repo, os.environ.get("GH_TOKEN", ""), os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    results = collect(api, expected, now)
    table = summary(results, now)
    print(table)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as f:
            f.write(table)
    print("dry run: the issue is not read or written" if dry_run else report(api, results, now))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
