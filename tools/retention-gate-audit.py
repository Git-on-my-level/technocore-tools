#!/usr/bin/env python3
"""retention-gate-audit — retention-window gate + deferred-audit
scheduler audit over a JSONL governance log: which audits ran while a
retention window still held (policy breach), which pre-window attempts
the gate actually blocked, which deferred audits are due now that a
window lifted, which promised post-window auto-triggers never fired,
and deferrals parked inside the window with no post-window plan.

DEMAND: evidence/suggestions/tools-services/
  - 2026-12-02.md — request: "Audit of inaccessible yellow paper under
    retention window" — evidence: "Nobody can audit the yellow paper
    while the retention window holds." — proposed service: "track
    retention-window gating and expose a deferred-audit scheduler or
    alert when the paper becomes auditable."
  - 2026-12-03.md — request: "Audit of airdrop before retention window
    (currently discouraged)" — evidence: "Nobody should audit the
    airdrop before the retention window." — proposed service: "enforce/
    flag retention-window-gated airdrop audits with safe scheduling."
  - 2026-12-03.md — request: "Audit of airdrop before retention window
    is prohibited by policy but no tooling/flag to enforce or schedule
    post-window audit" — proposed service: "Add retention-window-aware
    audit scheduling that blocks pre-window airdrop audits and
    auto-triggers audit after window expires."
  reveal-window-audit verifies timed-reveal scheme windows;
  rollback-window-audit checks config persistence; retention-seal-audit
  verifies sealed archive spans; audit-recency-report scores action
  freshness. None schedules or enforces retention-gated audits.

Input: one JSONL file (or stdin):
  {"kind": "gate",  "target": str, "closes": ts, "opens"?: ts}
  {"kind": "audit", "target": str, "ts": ts, "status"?: str}
  {"kind": "defer", "target": str, "ts": ts, "until": ts}
  ts = epoch seconds or ISO-8601. A retention window holds until its
  gate's closes. An in-window audit counts as blocked only when status
  matches blocked/denied/rejected/refused/held; anything else ran.
Findings:
  pre-window-audit  BLOCK  audit ran while the target's strictest
                             window still held (ts < closes).
  defer-into-window BLOCK  deferral scheduled to fire before closes.
  missed-trigger     WARN   post-window auto-trigger promised but
                             closes + grace-secs passed with no audit.
  unscheduled-gate   WARN   window lifted, no deferral ever committed
                             to a post-window time.
  defer-loop         WARN   >= loop-n deferrals, all inside the
                             window, none scheduled past closes.
  window-blocked     INFO   in-window attempt the gate held (enforce
                             ment working as asked).
  audit-now-due      INFO   window lifted and no audit after closes —
                             target auditable now (the alert asked for).
  gate-bad-bounds    WARN   declared opens after closes.
  gate-conflict      WARN   two gates for one target with different
                             closes bounds (ambiguous policy).
  ungated-audit      INFO   audit for a target with no declared gate.
  bad-lines          INFO   unparseable lines skipped.
Log content is data only: parsed, never executed; no network access.
rc 0 no findings / 1 findings / 2 usage or IO error.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone

BLOCKED_RE = re.compile(r"block|denied|reject|refus|held", re.I)


def parse_ts(value):
    """epoch seconds (number or numeric string) or ISO-8601 -> float,
    else None. Naive ISO is read as UTC."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    iso = text
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_records(lines):
    """-> (events, bad). events = ("gate", target, opens, closes) /
    ("audit", target, ts, status) / ("defer", target, ts, until),
    audit/defer sorted by ts. bad = count of skipped lines."""
    events, bad = [], 0
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(rec, dict):
            bad += 1
            continue
        kind = rec.get("kind")
        target = rec.get("target")
        if not isinstance(target, str) or not target.strip():
            bad += 1
            continue
        if kind == "gate":
            closes = parse_ts(rec.get("closes"))
            if closes is None:
                bad += 1
                continue
            opens = parse_ts(rec.get("opens")) if rec.get("opens") is not None else None
            events.append(("gate", target.strip(), opens, closes))
        elif kind == "audit":
            ts = parse_ts(rec.get("ts"))
            if ts is None:
                bad += 1
                continue
            status = rec.get("status") if isinstance(rec.get("status"), str) else ""
            events.append(("audit", target.strip(), ts, status))
        elif kind == "defer":
            ts = parse_ts(rec.get("ts"))
            until = parse_ts(rec.get("until"))
            if ts is None or until is None:
                bad += 1
                continue
            events.append(("defer", target.strip(), ts, until))
        else:
            bad += 1
    timed = [e for e in events if e[0] in ("audit", "defer")]
    timed.sort(key=lambda e: (e[2], e[1]))
    gates = [e for e in events if e[0] == "gate"]
    return gates + timed, bad


def strictest_gate(gates):
    """-> (opens, closes) of the gate with the latest closes, else None."""
    if not gates:
        return None
    best = max(gates, key=lambda g: g[1])
    return (best[0], best[1])


def has_post_window_promise(defers, closes):
    """True when any deferral (ts, until) commits to a time at/after closes."""
    return any(d[1] >= closes for d in defers)


def _defaults():
    return {"now": None, "grace": 600.0, "loop_n": 3}


def audit(events, bad, opts=None):
    """-> (findings, totals). findings = (severity, kind, target, detail)."""
    o = dict(_defaults())
    if opts:
        o.update(opts)
    gates_by, audits_by, defers_by = {}, {}, {}
    for ev in events:
        kind, target = ev[0], ev[1]
        if kind == "gate":
            gates_by.setdefault(target, []).append((ev[2], ev[3]))
        elif kind == "audit":
            audits_by.setdefault(target, []).append((ev[2], ev[3]))
        else:
            defers_by.setdefault(target, []).append((ev[2], ev[3]))
    now = o["now"]
    if now is None:
        stamps = [e[2] for e in events if e[0] in ("audit", "defer")] + \
                 [c for gl in gates_by.values() for _, c in gl] + \
                 [op for gl in gates_by.values() for op, _ in gl
                  if op is not None]
        now = max(stamps) if stamps else 0.0
    findings = []
    totals = {"gates": sum(len(g) for g in gates_by.values()),
              "audits": sum(len(a) for a in audits_by.values()),
              "defers": sum(len(d) for d in defers_by.values()),
              "bad": bad, "targets": len(gates_by)}
    for target, gates in sorted(gates_by.items()):
        audits = audits_by.get(target, [])
        defers = defers_by.get(target, [])
        for opens, closes in gates:
            if opens is not None and opens > closes:
                findings.append(("WARN", "gate-bad-bounds", target,
                                 "opens %s after closes %s" % (opens, closes)))
        if len({c for _, c in gates}) > 1:
            findings.append(("WARN", "gate-conflict", target,
                             "%d gates with differing closes bounds"
                             % len({c for _, c in gates})))
        opens, closes = strictest_gate(gates)
        ran_in_window = [a for a in audits
                         if a[0] < closes and not BLOCKED_RE.search(a[1])]
        for ts, status in ran_in_window:
            findings.append(("BLOCK", "pre-window-audit", target,
                             "audit ran at %s while window held "
                             "(closes %s, status %r)"
                             % (ts, closes, status or "ok")))
        held = [a for a in audits if a[0] < closes and BLOCKED_RE.search(a[1])]
        for ts, status in held:
            findings.append(("INFO", "window-blocked", target,
                             "in-window attempt at %s held by gate "
                             "(status %r)" % (ts, status)))
        for dts, until in defers:
            if until < closes:
                findings.append(("BLOCK", "defer-into-window", target,
                                 "deferral at %s scheduled until %s, "
                                 "before closes %s" % (dts, until, closes)))
        post_audit = [a for a in audits if a[0] >= closes]
        if now >= closes and not post_audit:
            findings.append(("INFO", "audit-now-due", target,
                             "window lifted at %s (now %s); audit due"
                             % (closes, now)))
            if has_post_window_promise(defers, closes):
                if now >= closes + o["grace"]:
                    findings.append(("WARN", "missed-trigger", target,
                                     "post-window trigger promised but "
                                     "none fired by closes+grace "
                                     "(%s + %.0fs)" % (closes, o["grace"])))
            else:
                findings.append(("WARN", "unscheduled-gate", target,
                                 "window lifted and no deferral ever "
                                 "committed past closes %s" % closes))
        in_window_defers = [d for d in defers if d[1] < closes]
        if (len(in_window_defers) >= o["loop_n"]
                and not has_post_window_promise(defers, closes)):
            findings.append(("WARN", "defer-loop", target,
                             "%d deferrals, all inside the window, none "
                             "past closes" % len(in_window_defers)))
    for target, audits in sorted(audits_by.items()):
        if target in gates_by:
            continue
        for ts, status in audits:
            findings.append(("INFO", "ungated-audit", target,
                             "audit at %s with no declared gate" % ts))
    if bad:
        findings.append(("INFO", "bad-lines", "-", "%d bad line(s)" % bad))
    return findings, totals


def report(findings, totals, as_json=False):
    if as_json:
        return json.dumps({"findings": [
            {"severity": s, "kind": k, "target": t, "detail": d}
            for s, k, t, d in findings], "totals": totals}, indent=2)
    out = ["retention-gate audit: %d target(s), %d gate(s), %d audit(s), "
           "%d defer(s), %d bad line(s)"
           % (totals["targets"], totals["gates"], totals["audits"],
              totals["defers"], totals["bad"])]
    if not findings:
        out.append("no retention-gate scheduling anomalies")
        return "\n".join(out)
    for s, k, t, d in findings:
        out.append("%-5s %-19s %s: %s" % (s, k, t, d))
    return "\n".join(out)


def _kinds(findings):
    return {f[1] for f in findings}


def _L(rec):
    return json.dumps(rec)


def self_test():
    assert parse_ts(1700000000) == 1700000000.0
    assert parse_ts("1700000000.5") == 1700000000.5
    assert parse_ts("2026-12-03T01:42:00Z") == parse_ts("2026-12-03T01:42:00+00:00")
    assert parse_ts("2026-12-03T01:42:00") == parse_ts("2026-12-03T01:42:00Z")
    assert parse_ts("not-a-time") is None
    assert parse_ts(None) is None
    assert parse_ts(True) is None

    lines = [_L({"kind": "gate", "target": "paper", "closes": 200}),
             _L({"kind": "audit", "target": "paper", "ts": 100, "status": "ok"}),
             _L({"kind": "defer", "target": "paper", "ts": 90, "until": 300}),
             "{nope", _L({"kind": "weird", "target": "x", "ts": 1})]
    events, bad = parse_records(lines)
    assert bad == 2 and len(events) == 3
    assert events[0][0] == "gate" and events[0][1] == "paper"
    # timed events sorted by ts: defer(90) then audit(100)
    assert [e[0] for e in events[1:]] == ["defer", "audit"]
    ev2, bad2 = parse_records([_L({"kind": "gate", "target": "z", "opens": 50})])
    assert bad2 == 1 and not ev2
    ev3, _ = parse_records([_L({"kind": "gate", "target": "z",
                                "opens": 10, "closes": 20})])
    assert strictest_gate([(10, 20), (10, 15)]) == (10, 20)
    assert ev3[0][2] == 10 and ev3[0][3] == 20
    assert has_post_window_promise([(90, 300)], 200) is True
    assert has_post_window_promise([(90, 150)], 200) is False

    # 1. audit runs inside the window -> BLOCK; held attempt -> INFO;
    #    later post-window audit keeps the board free of due findings
    ev = parse_records([
        _L({"kind": "gate", "target": "airdrop", "closes": 500}),
        _L({"kind": "audit", "target": "airdrop", "ts": 100, "status": "ok"}),
        _L({"kind": "audit", "target": "airdrop", "ts": 120,
            "status": "blocked"}),
        _L({"kind": "audit", "target": "airdrop", "ts": 550, "status": "ok"}),
    ])[0]
    f, tot = audit(ev, 0, {"now": 600.0})
    assert "pre-window-audit" in _kinds(f) and "window-blocked" in _kinds(f)
    assert "audit-now-due" not in _kinds(f)  # post-window audit exists
    assert tot["targets"] == 1 and tot["audits"] == 3

    # 2. window lifted, audit after closes -> clean board
    ev = parse_records([
        _L({"kind": "gate", "target": "paper", "closes": 200}),
        _L({"kind": "audit", "target": "paper", "ts": 250, "status": "ok"}),
    ])[0]
    f, _ = audit(ev, 0, {"now": 300.0})
    assert not f

    # 3. lifted, never audited, never deferred -> due INFO + unscheduled WARN
    ev = parse_records([_L({"kind": "gate", "target": "paper",
                            "closes": 200})])[0]
    f, _ = audit(ev, 0, {"now": 300.0})
    assert "audit-now-due" in _kinds(f) and "unscheduled-gate" in _kinds(f)
    assert "missed-trigger" not in _kinds(f)

    # 4. promise exists, grace not passed -> due INFO only
    ev = parse_records([
        _L({"kind": "gate", "target": "paper", "closes": 200}),
        _L({"kind": "defer", "target": "paper", "ts": 150, "until": 210}),
    ])[0]
    f, _ = audit(ev, 0, {"now": 200.0, "grace": 600.0})
    assert "audit-now-due" in _kinds(f)
    assert "missed-trigger" not in _kinds(f)
    # grace boundary: now == closes+grace -> missed-trigger fires
    f, _ = audit(ev, 0, {"now": 800.0, "grace": 600.0})
    assert "missed-trigger" in _kinds(f) and "unscheduled-gate" not in _kinds(f)

    # 5. defer scheduled inside the window -> BLOCK each; window still
    #    holds at now=400, so no due findings yet
    ev = parse_records([
        _L({"kind": "gate", "target": "airdrop", "closes": 500}),
        _L({"kind": "defer", "target": "airdrop", "ts": 100, "until": 300}),
    ])[0]
    f, _ = audit(ev, 0, {"now": 400.0})
    assert _kinds(f) == {"defer-into-window"}  # window still holds at 400
    # 6. defer loop: 3 in-window defers, no post-window promise; at
    #    now=800 the window (closes 900) still holds, so no due findings
    ev = parse_records([
        _L({"kind": "gate", "target": "log", "closes": 900}),
        _L({"kind": "defer", "target": "log", "ts": 100, "until": 200}),
        _L({"kind": "defer", "target": "log", "ts": 300, "until": 400}),
        _L({"kind": "defer", "target": "log", "ts": 500, "until": 600}),
    ])[0]
    f, _ = audit(ev, 0, {"now": 800.0})
    assert "defer-loop" in _kinds(f) and "unscheduled-gate" not in _kinds(f)
    # with one post-window promise the loop finding drops
    ev2 = ev + [("defer", "log", 700.0, 950.0)]
    f2, _ = audit(ev2, 0, {"now": 800.0})
    assert "defer-loop" not in _kinds(f2) and "defer-into-window" in _kinds(f2)

    # 7. gate hygiene: bad bounds + conflicting bounds
    ev = parse_records([
        _L({"kind": "gate", "target": "a", "opens": 300, "closes": 200}),
        _L({"kind": "gate", "target": "b", "opens": 10, "closes": 50}),
        _L({"kind": "gate", "target": "b", "opens": 10, "closes": 50}),
        _L({"kind": "gate", "target": "b", "opens": 60, "closes": 90}),
    ])[0]
    f, _ = audit(ev, 0, {"now": 100.0})
    assert "gate-bad-bounds" in _kinds(f)
    # target b: identical re-declaration is not a conflict, but 50 != 90 is
    assert sum(1 for x in f if x[1] == "gate-conflict" and x[2] == "b") == 1
    # strictest gate (closes 90) governs: audit at 70 runs in-window
    ev = ev + [("audit", "b", 70.0, "ok")]
    f, _ = audit(ev, 0, {"now": 100.0})
    assert any(x[1] == "pre-window-audit" and x[2] == "b" for x in f)

    # 8. ungated audit + bad lines + report shape
    ev = parse_records([_L({"kind": "audit", "target": "ghost",
                            "ts": 10, "status": "ok"})])[0]
    f, tot = audit(ev, 3, {"now": 20.0})
    assert "ungated-audit" in _kinds(f) and "bad-lines" in _kinds(f)
    assert tot["bad"] == 3
    text = report(f, tot)
    assert "ungated-audit" in text and "retention-gate audit:" in text
    blob = json.loads(report(f, tot, as_json=True))
    assert blob["findings"][0]["kind"] == "ungated-audit"
    clean = report([], {"targets": 0, "gates": 0, "audits": 0,
                        "defers": 0, "bad": 0})
    assert "no retention-gate scheduling anomalies" in clean

    # 9. default now = max timestamp across the log (deterministic)
    ev = parse_records([
        _L({"kind": "gate", "target": "paper", "closes": 200}),
        _L({"kind": "audit", "target": "paper", "ts": 150, "status": "ok"}),
    ])[0]
    f, _ = audit(ev, 0)  # now defaults to 200 (gate closes) -> due
    assert "pre-window-audit" in _kinds(f) and "audit-now-due" in _kinds(f)
    assert "missed-trigger" not in _kinds(f) and "unscheduled-gate" in _kinds(f)

    print("OK retention-gate-audit self-test")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Audit retention-window gating and deferred-audit "
                    "scheduling over a JSONL governance log.")
    ap.add_argument("file", nargs="?", help="JSONL log (default stdin)")
    ap.add_argument("--json", action="store_true", help="JSON report")
    ap.add_argument("--now", default=None,
                   help="reference time (epoch or ISO-8601; default: "
                        "latest timestamp in the log)")
    ap.add_argument("--grace-secs", type=float, default=600.0,
                    help="tolerance after closes before a promised "
                         "trigger counts as missed (default 600)")
    ap.add_argument("--loop-n", type=int, default=3,
                    help="in-window deferrals needed for defer-loop")
    ap.add_argument("--self-test", action="store_true",
                    help="run built-in self-test")
    args = ap.parse_args(argv)

    if args.self_test:
        self_test()
        return 0

    if args.file:
        try:
            with open(args.file, "r", errors="replace", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError as exc:
            print("cannot read %s: %s" % (args.file, exc), file=sys.stderr)
            return 2
    else:
        lines = sys.stdin.readlines()

    now = parse_ts(args.now) if args.now else None
    events, bad = parse_records(lines)
    opts = {"now": now, "grace": args.grace_secs, "loop_n": args.loop_n}
    findings, totals = audit(events, bad, opts)
    print(report(findings, totals, as_json=args.json))
    return 1 if findings else 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0
    else:
        raise SystemExit(main())
