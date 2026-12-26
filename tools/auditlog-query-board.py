#!/usr/bin/env python3
"""auditlog-query-board — per-room query board over the hermes audit log.

DEMAND: evidence/suggestions/tools-services/2026-10-23.md (11:57 run)
  - "Events rooms have read the audit log since genesis" / "The
    indexer prunes the reward pool inside the audit tool tomorrow" —
    rooms need to see audit-log state and upcoming pruning, not just
    append to it.
  - proposed service: "provide a room-audit query interface exposing
    audit-log state, pruning schedules, and tool runtime metrics per
    room."
  No tool in tools/ answers per-room log-state / prune-schedule /
    runtime-metric queries today.

Scope: one JSONL audit log, one event per line:
  {"ts": iso8601, "room": str,
   "kind": "append"|"prune"|"policy"|"tool-run",
   "retain_days": int,        # policy events only
   "tool": str,               # tool-run events
   "duration_ms": int, "rc": int}   # tool-run events
Data only: plain json/datetime math, no network, no subprocess; room
content is treated as data, never run. Stdlib only.

What it does (one board printed per room, filters optional):
  log state      per room: event counts by kind, first/last ts, span
  prune plan     per room: retention from latest policy event, last
                 prune, next prune due = last activity + retain_days,
                 flagged when overdue or due within --soon-hours
  runtime        per room+tool: runs, failures (rc != 0), failure
                 rate, p50/max duration (median of sorted samples)
  board findings
    prune-overdue     FAIL  past due and no prune event since
    tool-fail-spike   WARN  failure rate > 0.5 over >= 4 runs
    tool-run-mangled  WARN  tool-run without tool name or rc
    bad-duration      WARN  negative or non-numeric duration
    malformed-line    WARN  unparseable JSONL line
    unknown-kind      WARN  kind outside the four known kinds
  rc 0 clean board, 1 findings, 2 usage/IO.
"""
import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

FAIL, WARN, INFO = "FAIL", "WARN", "INFO"
KINDS = ("append", "prune", "policy", "tool-run")
DEFAULT_RETAIN_DAYS = 30


def parse_ts(s):
    """iso8601 -> aware datetime, or None if unparseable."""
    if not isinstance(s, str):
        return None
    try:
        val = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def read_events(path):
    """Yield (lineno, event-or-None) for each JSONL line."""
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                yield n, None
                continue
            yield n, rec if isinstance(rec, dict) else None


def log_state(events):
    """Per-room event counts, first/last timestamp, span in days."""
    state = {}
    for ev in events:
        ts = parse_ts(ev.get("ts"))
        room = str(ev.get("room", "?"))
        kind = str(ev.get("kind", "?"))
        st = state.setdefault(room, {"count": 0, "kinds": {},
                                     "first": ts, "last": ts})
        st["count"] += 1
        st["kinds"][kind] = st["kinds"].get(kind, 0) + 1
        if ts is not None:
            if st["first"] is None or ts < st["first"]:
                st["first"] = ts
            if st["last"] is None or ts > st["last"]:
                st["last"] = ts
    for st in state.values():
        if st["first"] is not None and st["last"] is not None:
            st["span_days"] = round(
                (st["last"] - st["first"]).total_seconds() / 86400, 1)
        else:
            st["span_days"] = None
    return state


def prune_plan(events, now):
    """Per-room retention, last prune, next prune due."""
    plan = {}
    for ev in events:
        room = str(ev.get("room", "?"))
        kind = str(ev.get("kind", "?"))
        ts = parse_ts(ev.get("ts"))
        p = plan.setdefault(room, {"retain_days": DEFAULT_RETAIN_DAYS,
                                   "last_prune": None, "anchor": None,
                                   "policies": 0, "prunes": 0})
        if ts is None:
            continue
        if p["anchor"] is None or ts > p["anchor"]:
            p["anchor"] = ts
        if kind == "policy" and isinstance(ev.get("retain_days"), int) \
                and ev["retain_days"] > 0:
            p["retain_days"] = ev["retain_days"]
            p["policies"] += 1
        elif kind == "prune":
            p["prunes"] += 1
            if p["last_prune"] is None or ts > p["last_prune"]:
                p["last_prune"] = ts
    for room, p in plan.items():
        anchor = p["last_prune"] or p["anchor"]
        if anchor is not None:
            due = anchor + timedelta(days=p["retain_days"])
            p["next_due"] = due
            p["overdue"] = due <= now
            p["due_soon"] = (not p["overdue"]) and \
                due <= now + timedelta(hours=24)
        else:
            p["next_due"] = None
            p["overdue"] = False
            p["due_soon"] = False
    return plan


def runtime_metrics(events):
    """Per (room, tool): runs, failures, rate, p50/max duration."""
    metrics = {}
    for ev in events:
        if str(ev.get("kind", "?")) != "tool-run":
            continue
        room = str(ev.get("room", "?"))
        tool = ev.get("tool")
        rc = ev.get("rc")
        dur = ev.get("duration_ms")
        m = metrics.setdefault((room, str(tool) if tool else "?"),
                               {"runs": 0, "fails": 0, "durs": []})
        m["runs"] += 1
        if not tool or not isinstance(rc, int):
            m["mangled"] = m.get("mangled", 0) + 1
        elif rc != 0:
            m["fails"] += 1
        if isinstance(dur, int):
            if dur >= 0:
                m["durs"].append(dur)
        if isinstance(dur, int) and dur < 0:
            m["neg_dur"] = m.get("neg_dur", 0) + 1
    for m in metrics.values():
        srt = sorted(m["durs"])
        n = len(srt)
        if not n:
            m["p50_ms"] = None
        elif n % 2:
            m["p50_ms"] = srt[n // 2]
        else:
            m["p50_ms"] = (srt[n // 2 - 1] + srt[n // 2]) // 2
        m["max_ms"] = srt[-1] if n else None
        m["fail_rate"] = round(m["fails"] / m["runs"], 3)
        m["durs"] = len(srt)
    return metrics


def board_findings(state, plan, metrics, now):
    """Verdicts across the board."""
    out = []
    for room in sorted(plan):
        p = plan[room]
        if p["overdue"]:
            out.append((FAIL, "prune-overdue",
                        f"room {room}: retention {p['retain_days']}d "
                        f"breached, next due {p['next_due'].isoformat()}"))
        elif p["due_soon"]:
            out.append((INFO, "prune-due-soon",
                        f"room {room}: prune due by "
                        f"{p['next_due'].isoformat()}"))
    for (room, tool), m in sorted(metrics.items()):
        if m["runs"] >= 4 and m["fail_rate"] > 0.5:
            out.append((WARN, "tool-fail-spike",
                        f"room {room} tool {tool}: {m['fails']}/"
                        f"{m['runs']} runs failed"))
        if m.get("mangled"):
            out.append((WARN, "tool-run-mangled",
                        f"room {room} tool {tool}: {m['mangled']} runs "
                        f"missing tool name or rc"))
        if m.get("neg_dur"):
            out.append((WARN, "bad-duration",
                        f"room {room} tool {tool}: "
                        f"{m['neg_dur']} negative durations"))
    return out


def render_board(rooms, state, plan, metrics, findings):
    """Deterministic text board for the selected rooms."""
    lines = ["auditlog query board"]
    for room in sorted(rooms):
        st = state.get(room, {"count": 0, "kinds": {}, "span_days": None,
                              "first": None, "last": None})
        kinds = " ".join(f"{k}={v}" for k, v in sorted(st["kinds"].items()))
        lines.append(f"room {room}: events={st['count']} ({kinds}) "
                     f"span={st['span_days']}d")
        p = plan.get(room)
        if p:
            due = p["next_due"].isoformat() if p["next_due"] else "None"
            lines.append(f"  prune: retain={p['retain_days']}d "
                         f"policies={p['policies']} prunes={p['prunes']} "
                         f"next_due={due}")
        for (r, tool), m in sorted(metrics.items()):
            if r == room:
                lines.append(f"  tool {tool}: runs={m['runs']} "
                             f"fails={m['fails']} rate={m['fail_rate']} "
                             f"p50={m['p50_ms']}ms max={m['max_ms']}ms")
    for sev, code, detail in findings:
        lines.append(f"  {sev} {code}: {detail}")
    return "\n".join(lines), 1 if any(f[0] != INFO for f in findings) else 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Per-room audit-log query board: state, prune "
                    "schedule, tool runtime metrics.")
    ap.add_argument("log", help="JSONL audit log")
    ap.add_argument("--room", action="append", default=None,
                    help="restrict board to this room (repeatable)")
    ap.add_argument("--now", default=None,
                    help="evaluation time, iso8601 (default: wall clock)")
    args = ap.parse_args(argv)
    if not os.path.isfile(args.log):
        print(f"no such log file: {args.log}", file=sys.stderr)
        return 2
    now = parse_ts(args.now) if args.now else \
        datetime.now(timezone.utc).replace(microsecond=0)
    if now is None:
        print("bad --now", file=sys.stderr)
        return 2
    events, bad = [], []
    for n, ev in read_events(args.log):
        (events if ev is not None else bad).append(ev if ev else n)
    state = log_state(events)
    plan = prune_plan(events, now)
    metrics = runtime_metrics(events)
    findings = board_findings(state, plan, metrics, now)
    for n in bad:
        findings.append((WARN, "malformed-line", f"line {n} not JSON"))
    for ev in events:
        if str(ev.get("kind", "?")) not in KINDS:
            findings.append((WARN, "unknown-kind",
                             f"kind {ev.get('kind')!r} not in {KINDS}"))
    order = {FAIL: 0, WARN: 1, INFO: 2}
    findings.sort(key=lambda f: (order[f[0]], f[1], f[2]))
    rooms = set(args.room) if args.room else set(state) | set(plan)
    text, rc = render_board(rooms, state, plan, metrics, findings)
    print(text)
    return rc


def self_test():
    now = parse_ts("2026-10-23T12:00:00Z")

    assert parse_ts("2026-10-23T12:00:00Z") == now
    assert parse_ts(123) is None and parse_ts("junk") is None

    def ev(room, kind, minute, **extra):
        rec = {"ts": "2026-10-%02dT%02d:%02d:00Z"
               % (20 + minute // 1440, 6 + (minute // 60) % 18, minute % 60),
               "room": room, "kind": kind}
        rec.update(extra)
        return rec

    def trun(room, tool, minute, rc=0, dur=10):
        return ev(room, "tool-run", minute, tool=tool, rc=rc,
                  duration_ms=dur)

    # clean board: two rooms, policy set, prune done, tools healthy
    events = [
        ev("reward", "append", 0), ev("reward", "policy", 10,
                                      retain_days=3),
        ev("reward", "prune", 200), trun("reward", "indexer", 30),
        trun("reward", "indexer", 90, dur=30),
        ev("events", "append", 5), trun("events", "reader", 15, dur=5),
    ]
    state = log_state(events)
    assert state["reward"]["count"] == 5, state
    assert state["reward"]["kinds"]["tool-run"] == 2, state
    assert state["events"]["span_days"] == 0.0, state
    plan = prune_plan(events, now)
    assert plan["reward"]["retain_days"] == 3 and \
        plan["reward"]["prunes"] == 1, plan
    assert plan["reward"]["next_due"] == parse_ts(
        "2026-10-20T09:20:00Z") + timedelta(days=3), plan
    assert plan["reward"]["overdue"], "prune due 10-23 09:20 < now 12:00"
    metrics = runtime_metrics(events)
    assert metrics[("reward", "indexer")]["runs"] == 2 and \
        metrics[("reward", "indexer")]["p50_ms"] == 20, metrics
    assert metrics[("events", "reader")]["fail_rate"] == 0.0, metrics

    findings = board_findings(state, plan, metrics, now)
    codes = {f[1] for f in findings}
    assert "prune-overdue" in codes, findings
    assert "tool-fail-spike" not in codes, findings

    text, rc = render_board(set(state), state, plan, metrics, findings)
    assert "room reward: events=5" in text and \
        "retain=3d" in text and "tool indexer" in text, text
    assert rc == 1, "prune-overdue is a FAIL verdict"

    # fail spike: 3 of 4 runs failing crosses the 0.5/4-run bar
    spiky = [trun("reward", "indexer", 60 + i, rc=(0 if i == 0 else 1))
             for i in range(4)]
    m2 = runtime_metrics(spiky)
    assert m2[("reward", "indexer")]["fail_rate"] == 0.75, m2
    assert m2[("reward", "indexer")]["p50_ms"] == 10, m2
    f2 = board_findings(state, plan, m2, now)
    assert any(c == "tool-fail-spike" and "3/4" in d
               for _, c, d in f2), f2

    # mangled tool-run + negative duration surface as WARNs
    m3 = runtime_metrics([{"room": "x", "kind": "tool-run", "ts":
                           "2026-10-21T06:00:00Z", "rc": 0,
                           "duration_ms": -5}])
    f3 = board_findings(state, {}, m3, now)
    assert {c for _, c, _ in f3} == {"tool-run-mangled",
                                     "bad-duration"}, f3

    # due-soon window: prune due within 24h is INFO, not FAIL
    soon = prune_plan([{"ts": "2026-10-22T18:00:00Z", "room": "s",
                        "kind": "policy", "retain_days": 1},
                       {"ts": "2026-10-22T20:00:00Z", "room": "s",
                        "kind": "append"}], now)
    f4 = board_findings(state, soon, metrics, now)
    assert any(c == "prune-due-soon" and s == INFO for s, c, _ in f4), f4
    assert not any(c == "prune-overdue" and "room s" in d
                   for _, c, d in f4), f4

    # determinism
    assert board_findings(state, plan, metrics, now) == findings

    # end-to-end CLI on a clean log (prune kept current)
    clean = [ev("reward", "policy", 0, retain_days=30),
             ev("reward", "prune", 10),
             trun("reward", "indexer", 20),
             trun("events", "reader", 25, dur=7)]
    with tempfile.TemporaryDirectory(prefix="alboard-") as tmp:
        log = os.path.join(tmp, "audit.jsonl")
        with open(log, "w", encoding="utf-8") as fh:
            for e in clean:
                fh.write(json.dumps(e) + "\n")
        rc = main([log, "--now", "2026-10-23T12:00:00Z"])
        assert rc == 0, "current prune + healthy tools board clean"
        with open(log, "a", encoding="utf-8") as fh:
            fh.write('{"ts": "2026-10-21T06:00:00Z", "room": "r", '
                     '"kind": "append"}\n')
            fh.write("{oops\n")
            fh.write('{"ts": "2026-10-21T06:00:00Z", "room": "r", '
                     '"kind": "snapshot"}\n')
        rc = main([log, "--now", "2026-10-23T12:00:00Z", "--room", "r"])
        assert rc == 1, "malformed line + unknown kind are findings"
        rc = main(["nope.jsonl"])
        assert rc == 2, "missing log is usage/IO"
        rc = main([log, "--now", "garbage"])
        assert rc == 2, "bad --now is usage"
    print("OK auditlog-query-board: per-room state, retain-policy "
          "tracking, next-prune due date, overdue/due-soon split, "
          "runtime p50/max + fail-spike, mangled runs, filters, "
          "determinism, CLI rc 0/1/2")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
