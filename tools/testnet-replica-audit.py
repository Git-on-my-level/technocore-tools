#!/usr/bin/env python3
"""testnet-replica-audit — did the audit log actually replicate to the
testnet replica? entry-for-entry verification over saved exports.

DEMAND: evidence/suggestions/tools-services/2026-11-24.md (17:57 run)
  - request: "Confirm if storage reservations replicated the audit log
    on a testnet yesterday" — evidence: "Did storage reservations
    replicate the audit log on a testnet yesterday?" — proposed
    service: "Testnet audit-log replication verification feed."
  Existing sync tools check bridges and ring retention windows, not
  primary-vs-testnet audit-log replication.

Scope: two JSONL exports — the primary audit log and the replica's
copy — one entry per line:
  {"seq": 1041, "ts": "2026-11-23T09:14:02Z", "event": "reserve",
   "payload": {...}, "testnet": true}
Each entry is content-hashed (sha256 over the canonical record minus
the testnet tag and timestamp — drift is judged by --max-skew-s
instead) and matched by seq. A --since/--until window answers
the "yesterday" form of the question. Data only: plain parsing and
hashing, no network, no subprocess, nothing is ever run. Stdlib only.

What it does:
  verdicts (primary vs replica, within the window)
    missing-on-replica   FAIL  seq present in primary, absent in replica
    extra-on-replica     FAIL  replica seq the primary never issued
    content-divergence   FAIL  same seq, different canonical content
    ts-skew              WARN  replica timestamp drifts > --max-skew-s
    wrong-network        WARN  replica entry not tagged --testnet-name
    replica-reorder      WARN  replica seqs not monotonically increasing
    malformed-entry      WARN  unparseable / non-dict line either side
    empty-window         WARN  window selected no primary entries
  summary   per-side counts, replicated fraction, lag = max skew seen
  rc 0 fully replicated (within tolerance), 1 findings, 2 usage/IO.
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime

FAIL, WARN = "FAIL", "WARN"


def canonical(rec):
    """Stable serialization independent of key order/whitespace."""
    return json.dumps(rec, sort_keys=True, separators=(",", ":"))


def parse_ts(s):
    """ISO-8601 (Z or offset) -> epoch seconds, or None."""
    if not isinstance(s, str):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None

def entry_hash(rec):
    """Content hash: the event as recorded — network tag and replica
    timestamp drift are judged separately (wrong-network, ts-skew)."""
    body = {k: v for k, v in rec.items() if k not in ("testnet", "ts")}
    return hashlib.sha256(canonical(body).encode()).hexdigest()

def read_jsonl(path):
    """Yield (lineno, rec-or-None) for each JSONL line."""
    with open(path, "r", errors="replace", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                rec = None
            yield n, rec if isinstance(rec, dict) else None

def load_side(path, findings, side):
    """seq -> (hash, ts, testnet_flag, lineno); malformed lines WARN."""
    out = {}
    order = []
    for n, rec in read_jsonl(path):
        if rec is None:
            findings.append((WARN, "malformed-entry", f"{side}:{n}"))
            continue
        try:
            seq = int(rec["seq"])
        except (KeyError, TypeError, ValueError):
            findings.append((WARN, "malformed-entry", f"{side}:{n}"))
            continue
        if seq in out:
            findings.append((WARN, "malformed-entry",
                             f"{side}:{n} duplicate seq {seq}"))
            continue
        out[seq] = (entry_hash(rec), parse_ts(rec.get("ts")),
                    rec.get("testnet"), n)
        order.append(seq)
    for a, b in zip(order, order[1:]):
        if b <= a:
            findings.append((WARN, "replica-reorder" if side == "replica"
                             else "malformed-entry", f"{side}:{b}"))
    return out


def in_window(ts, since, until):
    """None-tolerant window test; entries without ts stay in."""
    if ts is None:
        return True
    if since is not None and ts < since:
        return False
    if until is not None and ts >= until:
        return False
    return True


def compare(primary, replica, since, until, max_skew, testnet_name):
    """Diff the two sides within the window -> findings + summary."""
    findings = []
    pseq = {s for s, (_, ts, _, _) in primary.items()
            if in_window(ts, since, until)}
    if not pseq:
        findings.append((WARN, "empty-window", "no primary entries"))
    lag = 0.0
    for seq in sorted(pseq):
        ph, pts, _, pline = primary[seq]
        if seq not in replica:
            findings.append((FAIL, "missing-on-replica",
                             f"seq {seq} (primary line {pline})"))
            continue
        rh, rts, rnet, rline = replica[seq]
        if ph != rh:
            findings.append((FAIL, "content-divergence",
                             f"seq {seq} (replica line {rline})"))
        if pts is not None and rts is not None:
            skew = abs(rts - pts)
            lag = max(lag, skew)
            if skew > max_skew:
                findings.append((WARN, "ts-skew",
                                 f"seq {seq} drifts {skew:.0f}s"))
        if testnet_name is not None and rnet != testnet_name:
            findings.append((WARN, "wrong-network",
                             f"seq {seq} tagged {rnet!r}"))
    for seq in sorted(set(replica) - pseq):
        rts = replica[seq][1]
        if in_window(rts, since, until):
            findings.append((FAIL, "extra-on-replica",
                             f"seq {seq} (replica line {replica[seq][3]})"))
    replicated = sum(1 for s in pseq if s in replica)
    summary = {"primary": len(pseq), "replicated": replicated,
               "fraction": round(replicated / len(pseq), 6) if pseq else 1.0,
               "max_skew_s": round(lag, 3)}
    return findings, summary


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="verify audit-log replication from primary to testnet")
    ap.add_argument("primary", help="primary audit log JSONL")
    ap.add_argument("replica", help="replica audit log JSONL")
    ap.add_argument("--since", default=None, help="window start ISO-8601")
    ap.add_argument("--until", default=None, help="window end ISO-8601")
    ap.add_argument("--max-skew-s", type=float, default=300.0,
                    help="tolerable replica timestamp drift (default 300)")
    ap.add_argument("--testnet-name", default=True,
                    help="required value of the replica 'testnet' tag "
                         "(default: true; use a string to name a network)")
    args = ap.parse_args(argv)

    tn = True if args.testnet_name is True else args.testnet_name
    if isinstance(tn, str) and tn.lower() == "true":
        tn = True
    elif isinstance(tn, str) and tn.lower() == "false":
        tn = False
    since = parse_ts(args.since) if args.since else None
    until = parse_ts(args.until) if args.until else None
    if args.since and since is None:
        print("bad --since", file=sys.stderr)
        return 2
    if args.until and until is None:
        print("bad --until", file=sys.stderr)
        return 2

    findings = []
    try:
        primary = load_side(args.primary, findings, "primary")
        replica = load_side(args.replica, findings, "replica")
    except OSError as e:
        print(f"cannot read logs: {e}", file=sys.stderr)
        return 2
    cmp_findings, summary = compare(primary, replica, since, until,
                                    args.max_skew_s, tn)
    findings = findings + cmp_findings
    for sev, code, what in findings:
        print(f"{sev} {code} {what}", file=sys.stderr)
    print(json.dumps(summary, sort_keys=True))
    return 1 if findings else 0


def self_test():
    import os
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="tnrepl-")
    pri = os.path.join(tmp, "primary.jsonl")
    rep = os.path.join(tmp, "replica.jsonl")
    try:
        _run_self_test(pri, rep)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_self_test(pri, rep):

    def ev(seq, ts, event="reserve", payload=None, testnet=None):
        rec = {"seq": seq, "ts": ts, "event": event,
               "payload": payload or {"kb": seq * 10}}
        if testnet is not None:
            rec["testnet"] = testnet
        return json.dumps(rec)

    assert parse_ts("2026-11-23T09:00:00Z") == parse_ts(
        "2026-11-23T09:00:00+00:00")
    assert parse_ts("junk") is None and parse_ts(5) is None
    # content hash ignores network tag, key order and replica drift
    h1 = entry_hash({"seq": 1, "ts": "t", "testnet": True})
    h2 = entry_hash({"ts": "later", "seq": 1, "testnet": False})
    assert h1 == h2, "key order, tag and ts must not matter"
    assert entry_hash({"seq": 1, "ts": "t"}) != entry_hash(
        {"seq": 2, "ts": "t"}), "content changes must change the hash"
    assert entry_hash({"seq": 1, "event": "e", "payload": {"a": 1}}) \
        != entry_hash({"seq": 1, "event": "e", "payload": {"a": 2}}), \
        "payload changes must change the hash"

    # clean replication of five entries
    with open(pri, "w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(ev(i, f"2026-11-23T09:0{i}:00Z") + "\n")
    with open(rep, "w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=True) + "\n")
    rc = main([pri, rep])
    assert rc == 0, "full replication with 1s skew is clean"

    # drop seq 3 on the replica -> missing FAIL, fraction 4/5
    with open(rep, "w", encoding="utf-8") as fh:
        for i in (0, 1, 2, 4):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=True) + "\n")
    f, s = compare(load_side(pri, [], "primary"),
                   load_side(rep, [], "replica"),
                   None, None, 300.0, True)
    assert any(c == "missing-on-replica" and "3" in w
               for _, c, w in f), f
    assert s["primary"] == 5 and s["replicated"] == 4, s
    assert abs(s["fraction"] - 0.8) < 1e-9, s

    # divergent payload for seq 1 -> content-divergence
    with open(rep, "w", encoding="utf-8") as fh:
        fh.write(ev(0, "2026-11-23T09:00:01Z", testnet=True) + "\n")
        fh.write(ev(1, "2026-11-23T09:01:01Z", payload={"kb": 999},
                    testnet=True) + "\n")
        for i in (2, 3, 4):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=True) + "\n")
    rc = main([pri, rep])
    assert rc == 1, "divergent replica content is a finding"

    # extra seq on the replica that primary never issued
    with open(rep, "w", encoding="utf-8") as fh:
        for i in range(6):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=True) + "\n")
    f, _ = compare(load_side(pri, [], "primary"), load_side(rep, [], "replica"),
                   None, None, 300.0, True)
    assert any(c == "extra-on-replica" and "5" in w for _, c, w in f), f

    # big skew -> ts-skew WARN; max_skew raised -> clean
    with open(rep, "w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(ev(i, f"2026-11-23T1{i}:0{1}:00Z",
                        testnet=True) + "\n")
    rc = main([pri, rep])
    assert rc == 1, "hours of drift must warn at 300s tolerance"
    rc = main([pri, rep, "--max-skew-s", "40000"])
    assert rc == 0, "large tolerance absorbs the drift"

    # wrong network tag -> WARN; named testnet accepted
    with open(rep, "w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=False) + "\n")
    rc = main([pri, rep])
    assert rc == 1, "replica rows tagged not-testnet must warn"
    rc = main([pri, rep, "--testnet-name", "false"])
    assert rc == 0, "explicit false-tag policy accepts them"
    with open(rep, "w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet="barnacle-testnet") + "\n")
    rc = main([pri, rep, "--testnet-name", "barnacle-testnet"])
    assert rc == 0, "named testnet matches its tag"
    rc = main([pri, rep])
    assert rc == 1, "string tag against default-true policy warns"

    with open(rep, "w", encoding="utf-8") as fh:
        for i in range(5):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=True) + "\n")
    # window: only seqs 2..4 fall in [11-23T09:02, 09:04)
    rc = main([pri, rep, "--since", "2026-11-23T09:02:00Z",
               "--until", "2026-11-23T09:04:00Z"])
    assert rc == 0, "windowed comparison of matching rows is clean"
    # empty window -> WARN
    rc = main([pri, rep, "--since", "2027-01-01T00:00:00Z"])
    assert rc == 1, "window selecting nothing warns"
    rc = main([pri, rep, "--since", "not-a-date"])
    assert rc == 2, "bad --since is usage"

    # replica delivered out of order -> WARN
    with open(rep, "w", encoding="utf-8") as fh:
        for i in (4, 3, 2, 1, 0):
            fh.write(ev(i, f"2026-11-23T09:0{i}:01Z",
                        testnet=True) + "\n")
    side_f = []
    f, _ = compare(load_side(pri, side_f, "primary"),
                   load_side(rep, side_f, "replica"),
                   None, None, 300.0, True)
    assert any(c == "replica-reorder" for _, c, _ in side_f + f), side_f + f

    # malformed lines on both sides
    with open(pri, "w", encoding="utf-8") as fh:
        fh.write(ev(0, "2026-11-23T09:00:00Z") + "\n{oops\n")
    with open(rep, "w", encoding="utf-8") as fh:
        fh.write("{junk\n")
    rc = main([pri, rep])
    assert rc == 1, "malformed lines are findings"
    rc = main(["nope1.jsonl", "nope2.jsonl"])
    assert rc == 2, "missing files are usage/IO"
    print("OK testnet-replica-audit: seq-keyed diff with content hashes "
          "(tag/key-order insensitive), missing/extra/divergence/skew/"
          "wrong-network/reorder/malformed verdicts, since-until window "
          "incl. empty-window, replicated-fraction summary, CLI rc 0/1/2")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
