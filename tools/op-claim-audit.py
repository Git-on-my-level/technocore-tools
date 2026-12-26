#!/usr/bin/env python3
"""op-claim-audit — evidence-backed answers to "did ACTOR do ACTION on
OBJECT inside audit tool over period P" questions: every claim record in
a capture is resolved against actual op (evidence) records — same actor,
action, object, in the claimed scope, inside the claimed window, and
not asserted before any evidence existed.

DEMAND: evidence/suggestions/tools-services — recurring question family,
  25 distinct request lines 2026-10-25 .. 2026-12-06, e.g.
  - "Audit tool should verify whether key manager encrypted consensus vote
    inside audit tool over past year" (2026-12-03) and reruns
    "Audit tooling to verify key manager encrypted consensus vote inside
    audit tool" / "Query whether a key manager encrypted consensus vote
    inside audit tool over past year" (2026-12-03)
  - "Confirm whether an audit tool signed a delegation record across nodes
    since genesis" / "Audit pools spent a delegation record across regions"
    (2026-10-29) / "settled a delegation record across the audit pool"
    (2026-12-06)
  - "data shard burned inside audit tool after upgrade" (2026-11-30),
    "sharded database compressed orphan block inside audit tool" (2026-11-24),
    "staking dashboard synced challenge bond inside audit tool" (2026-12-02),
    "audit tool read encrypted backup in offers room" (2026-12-02),
    "audit tool routed a data shard inside a rollup" (2026-12-04),
    "audit pool archived a shortlist of five inside a rollup" (2026-12-02),
    "audit tool is bridging a shortlist of five on a sidechain" (2026-11-18),
    "audit tool is performing key rotation across regions" (2026-10-29),
    "audit tool should verify model hash inside tool" (2026-11-15),
    "audit tools encrypt backups on Technocore on schedule" (2026-11-08)
  Proposed service: resolve each standing question from the operation log
  with the backing record cited, and flag answers that are hearsay (no
  op record), stale (outside the asked window), cross-scope, or asserted
  before the evidence existed. auditlog-query-board exposes per-room
  log-state; agent-trail-report walks per-agent messages; runtime-trace-
  receipts signs traces; none resolves actor/action/object claims
  against op evidence.

Input: one JSONL capture (file or stdin), one record per line:
  {"type":"op","ts":t,"actor":a,"action":v,"object":o,"scope":s,
   "epoch"?:n,"op_id"?:id}                    # evidence: it happened
  {"type":"claim","ts":t,"actor":a,"action":v,"object":o,"scope"?:s,
   "window"?:"90d","negate"?:bool}             # asserted did(/not) happen
  {"type":"schedule","actor":a,"action":v,"object":o,"scope"?:s,
   "interval_secs":n}                          # cadence contract
ts = epoch seconds or ISO-8601 (naive read as UTC); window = <n><y|d|h|m|s>.
A claim with no scope accepts any scope; negate:true asserts it did NOT
happen. Reference time defaults to the capture's latest ts (or --now).
Lines are data only: json parsing, nothing runs, no network.

rc 0 no findings / 1 findings / 2 usage or IO error.
"""
import argparse
import json
import sys
from datetime import datetime, timezone

_WIN = {"y": 365 * 86400, "d": 86400, "h": 3600, "m": 60, "s": 1}


def _f(kind, severity, origin, detail):
    """Uniform finding dict."""
    return {"kind": kind, "severity": severity, "origin": origin,
            "detail": detail}


def parse_ts(v):
    """Epoch number or ISO-8601 string -> epoch float (naive = UTC), else None."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        s = str(v).strip()
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except ValueError:
        return None


def parse_window(v):
    """'90d'/'1y'/'12h' -> seconds, else None."""
    if not isinstance(v, str):
        return None
    s = v.strip().lower()
    if s[:-1].isdigit() and s[-1:] in _WIN:
        return int(s[:-1]) * _WIN[s[-1]]
    return None


def _norm(v):
    """Lowercase string key, '' when missing."""
    return str(v).strip().lower() if v is not None else ""


def parse_records(lines):
    """Lines -> (ops, claims, schedules, bad)."""
    ops, claims, schedules, bad = [], [], [], []
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
            if not isinstance(rec, dict):
                raise ValueError("not an object")
            ts = parse_ts(rec.get("ts"))
            rtype = str(rec.get("type", "")).strip().lower()
            if rtype == "op" and ts is not None:
                ops.append({"ts": ts, "actor": _norm(rec.get("actor")),
                            "action": _norm(rec.get("action")),
                            "object": _norm(rec.get("object")),
                            "scope": _norm(rec.get("scope")),
                            "epoch": rec.get("epoch"),
                            "op_id": rec.get("op_id")})
            elif rtype == "claim" and ts is not None:
                claims.append({"ts": ts, "actor": _norm(rec.get("actor")),
                               "action": _norm(rec.get("action")),
                               "object": _norm(rec.get("object")),
                               "scope": _norm(rec.get("scope")),
                               "window": parse_window(rec.get("window")),
                               "negate": bool(rec.get("negate", False)),
                               "window_raw": rec.get("window")})
            elif rtype == "schedule":
                iv = rec.get("interval_secs")
                if isinstance(iv, (int, float)) and not isinstance(iv, bool) \
                        and iv > 0:
                    schedules.append({"actor": _norm(rec.get("actor")),
                                      "action": _norm(rec.get("action")),
                                      "object": _norm(rec.get("object")),
                                      "scope": _norm(rec.get("scope")),
                                      "interval": float(iv)})
                else:
                    bad.append(s[:60])
            else:
                bad.append(s[:60])
        except ValueError:
            bad.append(s[:60])
    ops.sort(key=lambda r: r["ts"])
    claims.sort(key=lambda r: r["ts"])
    return ops, claims, schedules, bad


def _match(ops, claim):
    """Ops with same actor/action/object as the claim."""
    return [o for o in ops if o["actor"] == claim["actor"]
            and o["action"] == claim["action"]
            and o["object"] == claim["object"]]


def resolve_claim(claim, ops, ref):
    """One claim -> (verdict, evidence op or None, detail string)."""
    cands = _match(ops, claim)
    prior = [o for o in cands if o["ts"] <= claim["ts"]]
    scope = claim["scope"]
    in_scope = [o for o in prior if not scope or o["scope"] == scope]
    if claim["negate"]:
        if prior:
            o = prior[-1]
            return ("CONTRADICTED", o,
                    "negated claim but op exists at/before claim ts")
        return ("NEGATION-OK", None, "no matching op on record")
    if not prior:
        if cands:
            return ("LATE-EVIDENCE", cands[0],
                    "assertion preceded the evidence (first op after claim ts)")
        return ("UNBACKED", None, "no matching op anywhere in the capture")
    if not in_scope:
        return ("CROSS-SCOPE", prior[-1],
                "op exists only in scope(s) %s" % (
                    ",".join(sorted({o["scope"] for o in prior})) or "?"))
    best = in_scope[-1]
    if claim["window"] is not None:
        if best["ts"] < claim["ts"] - claim["window"]:
            return ("STALE", best,
                    "latest in-scope op outside the claimed window")
    return ("VERIFIED", best, "backed by op on the same actor/action/object")


def audit(ops, claims, schedules, bad, ref):
    """Core check. Returns (findings, board, totals)."""
    findings = []
    if claims and not ops:
        findings.append(_f("no-evidence", "WARN", "-",
                           "capture holds %d claims and zero op records; "
                           "every answer in it is hearsay" % len(claims)))
    board = []
    seen = {}
    for c in claims:
        verdict, ev, detail = resolve_claim(c, ops, ref)
        key = (c["actor"], c["action"], c["object"], c["scope"], c["negate"])
        seen[key] = seen.get(key, 0) + 1
        if verdict == "UNBACKED":
            findings.append(_f("unbacked-claim", "BLOCK", _origin(c),
                               "asserted without any matching op record"))
        elif verdict == "CONTRADICTED":
            findings.append(_f("contradicted-negation", "BLOCK", _origin(c),
                               "claims it did not happen, but op exists"))
        elif verdict == "STALE":
            findings.append(_f("stale-claim", "WARN", _origin(c),
                               "backing op predates the claimed window"))
        elif verdict == "CROSS-SCOPE":
            findings.append(_f("cross-scope-claim", "WARN", _origin(c),
                               "backing op lives in a different scope"))
        elif verdict == "LATE-EVIDENCE":
            findings.append(_f("claim-before-evidence", "WARN", _origin(c),
                               "assertion made before any evidence existed"))
        board.append({"claim": c, "verdict": verdict, "detail": detail,
                     "evidence": ev})
    for key, n in seen.items():
        if n > 1:
            findings.append(_f("duplicate-claim", "INFO",
                               "%s %s %s" % (key[0], key[1], key[2]),
                               "same question asserted %d times" % n))
    for sc in schedules:
        cands = [o for o in ops if o["actor"] == sc["actor"]
                 and o["action"] == sc["action"]
                 and o["object"] == sc["object"]
                 and (not sc["scope"] or o["scope"] == sc["scope"])]
        label = _sched_label(sc)
        if not cands:
            findings.append(_f("schedule-unmet", "WARN", label,
                               "cadence declared but zero matching ops"))
            continue
        gaps = [(cands[i + 1]["ts"] - cands[i]["ts"])
                for i in range(len(cands) - 1)]
        if gaps and max(gaps) > sc["interval"]:
            findings.append(_f("schedule-skip", "WARN", label,
                              "op gap %.0fs exceeds interval %.0fs"
                              % (max(gaps), sc["interval"])))
        if cands[-1]["ts"] < ref - sc["interval"]:
            findings.append(_f("schedule-stale", "WARN", label,
                              "last op %.0fs before reference time, older "
                              "than interval %.0fs"
                              % (ref - cands[-1]["ts"], sc["interval"])))
    cited = {(c["actor"], c["action"], c["object"]) for c in claims}
    unclaimed = [o for o in ops
                 if (o["actor"], o["action"], o["object"]) not in cited]
    if unclaimed:
        findings.append(_f("unclaimed-op", "INFO", "-",
                           "%d op record(s) never cited by any claim"
                           % len(unclaimed)))
    for b in bad:
        findings.append(_f("bad-lines", "INFO", "-", "unparsed: %r" % b))
    totals = {"ops": len(ops), "claims": len(claims),
              "schedules": len(schedules), "bad": len(bad),
              "findings": len(findings)}
    return findings, board, totals


def _origin(c):
    """Human label for a claim record."""
    return "%s %s %s%s" % (c["actor"], c["action"], c["object"],
                           " in " + c["scope"] if c["scope"] else "")


def _sched_label(sc):
    return "%s %s %s every %.0fs" % (sc["actor"], sc["action"],
                                     sc["object"], sc["interval"])


def report(findings, board, totals, ref, as_json=False):
    """Render question board + findings."""
    if as_json:
        return json.dumps({"reference_time": ref, "totals": totals,
                           "board": [{"question": _origin(b["claim"]),
                                      "window": b["claim"]["window_raw"],
                                      "negate": b["claim"]["negate"],
                                      "verdict": b["verdict"],
                                      "detail": b["detail"],
                                      "evidence_ts": (b["evidence"] or {})
                                      .get("ts"),
                                      "evidence_epoch": (b["evidence"] or {})
                                      .get("epoch"),
                                      "evidence_op_id": (b["evidence"] or {})
                                      .get("op_id")}
                                     for b in board],
                           "findings": findings}, indent=1)
    lines = ["op-claim-audit  reference-time=%.0f" % ref]
    lines.append("question board (%d claims):" % len(board))
    for b in board:
        c = b["claim"]
        q = "Q: did %s %s %s" % (c["actor"], c["action"], c["object"])
        if c["scope"]:
            q += " in %s" % c["scope"]
        if c["negate"]:
            q = "Q: did %s NOT %s %s" % (c["actor"], c["action"], c["object"])
        if c["window_raw"]:
            q += " within %s" % c["window_raw"]
        ev = b["evidence"]
        lines.append("  %-10s %s?" % (b["verdict"], q))
        if ev:
            lines.append("             evidence: op ts=%.0f epoch=%s id=%s"
                         % (ev["ts"], ev["epoch"], ev["op_id"]))
        lines.append("             %s" % b["detail"])
    if findings:
        lines.append("findings:")
        for f in findings:
            lines.append("  %-9s %-22s %s" % (f["severity"], f["kind"],
                                              f["origin"]))
            lines.append("            %s" % f["detail"])
    else:
        lines.append("no claim anomalies")
    lines.append("totals: %s" % json.dumps(totals))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Resolve actor/action/object operation claims against "
                    "op-record evidence (JSONL capture).")
    ap.add_argument("capture", nargs="?", help="JSONL capture file "
                    "(default: stdin)")
    ap.add_argument("--json", action="store_true", help="JSON report")
    ap.add_argument("--now", default=None,
                    help="reference time (epoch/ISO) instead of capture max")
    args = ap.parse_args(argv)
    if args.capture:
        try:
            fh = open(args.capture, encoding="utf-8")
        except OSError as e:
            print("op-claim-audit: cannot read %s: %s"
                  % (args.capture, e.strerror), file=sys.stderr)
            return 2
    else:
        fh = sys.stdin
    try:
        ops, claims, schedules, bad = parse_records(fh)
    finally:
        if fh is not sys.stdin:
            fh.close()
    ref = parse_ts(args.now) if args.now else None
    if ref is None:
        ref = max([r["ts"] for r in ops] + [c["ts"] for c in claims]
                  + [0.0])
    findings, board, totals = audit(ops, claims, schedules, bad, ref)
    out = report(findings, board, totals, ref, as_json=args.json)
    print(out)
    return 1 if findings else 0


def _kinds(ops, claims, schedules, bad, ref=None):
    """Self-test helper: audit() -> sorted finding kinds."""
    if ref is None:
        ref = max([r["ts"] for r in ops] + [c["ts"] for c in claims] + [0.0])
    findings, _, _ = audit(ops, claims, schedules, bad, ref)
    return sorted(f["kind"] for f in findings)


def self_test():
    """Real-behavior asserts over parse/resolve/audit/report."""
    assert parse_ts(1700000000) == 1700000000.0
    assert parse_ts("2026-12-03T11:00:00") is not None
    assert parse_ts("2026-12-03T11:00:00Z") == parse_ts(
        "2026-12-03T11:00:00+00:00")
    assert parse_ts("not-a-time") is None
    assert parse_window("90d") == 90 * 86400
    assert parse_window("1y") == 365 * 86400
    assert parse_window("12h") == 43200
    assert parse_window("30m") == 1800
    assert parse_window("bogus") is None
    lines = [
        '{"type":"op","ts":100,"actor":"key-manager","action":"encrypt",'
        '"object":"consensus-vote","scope":"audit-tool","epoch":7,'
        '"op_id":"op-1"}',
        '{"type":"op","ts":300,"actor":"key-manager","action":"encrypt",'
        '"object":"consensus-vote","scope":"audit-tool","epoch":8,'
        '"op_id":"op-2"}',
        '{"type":"op","ts":150,"actor":"audit-tool","action":"sign",'
        '"object":"delegation-record","scope":"genesis-nodes","epoch":1}',
        '{"type":"op","ts":120,"actor":"audit-tool","action":"read",'
        '"object":"encrypted-backup","scope":"offers-room","op_id":"op-3"}',
        '{"type":"claim","ts":400,"actor":"key-manager","action":"encrypt",'
        '"object":"consensus-vote","scope":"audit-tool","window":"1y"}',
        '{"type":"claim","ts":350,"actor":"sharded-db","action":"burn",'
        '"object":"data-shard","scope":"audit-tool"}',
        '{"type":"claim","ts":360,"actor":"audit-tool","action":"sign",'
        '"object":"delegation-record"}',
        '{"type":"claim","ts":370,"actor":"audit-tool","action":"read",'
        '"object":"encrypted-backup","scope":"offers-room","negate":true}',
        '{"type":"claim","ts":380,"actor":"audit-tool","action":"read",'
        '"object":"encrypted-backup","scope":"offers-room"}',
        '{"type":"claim","ts":380,"actor":"audit-tool","action":"read",'
        '"object":"encrypted-backup","scope":"offers-room"}',
        'not json',
    ]
    ops, claims, scheds, bad = parse_records(lines)
    assert len(ops) == 4 and len(claims) == 6 and len(scheds) == 0
    assert len(bad) == 1
    assert [o["ts"] for o in ops] == [100, 120, 150, 300]  # sorted by ts
    # claims sorted by ts: burn, sign, negate-read, read, read, encrypt
    v, _, _ = resolve_claim(claims[0], ops, 400)
    assert v == "UNBACKED"
    v, ev, _ = resolve_claim(claims[1], ops, 400)
    assert v == "VERIFIED" and ev["scope"] == "genesis-nodes"
    v, ev, _ = resolve_claim(claims[2], ops, 400)
    assert v == "CONTRADICTED" and ev["op_id"] == "op-3"
    assert resolve_claim(claims[3], ops, 400)[0] == "VERIFIED"
    assert resolve_claim(claims[4], ops, 400)[0] == "VERIFIED"
    v, ev, d = resolve_claim(claims[5], ops, 400)
    assert v == "VERIFIED" and ev["op_id"] == "op-2" and "backed" in d
    kinds = _kinds(ops, claims, scheds, bad, ref=400)
    assert kinds == ["bad-lines", "contradicted-negation",
                      "duplicate-claim", "unbacked-claim"]
    # stale window: evidence exists but outside the claimed period
    lines2 = ['{"type":"claim","ts":4000,'
              '"actor":"key-manager","action":"encrypt",'
              '"object":"consensus-vote","scope":"audit-tool",'
              '"window":"1h"}']
    _, claims2, _, _ = parse_records(lines2)
    v, ev, _ = resolve_claim(claims2[0], ops, 4000)
    assert v == "STALE" and ev["ts"] == 300
    assert "stale-claim" in _kinds(ops, claims2, [], [], ref=4000)
    # cross-scope: op only in another scope
    lines3 = ['{"type":"op","ts":100,"actor":"staking-dash",'
              '"action":"sync","object":"challenge-bond","scope":"gpu"}',
              '{"type":"claim","ts":200,"actor":"staking-dash",'
              '"action":"sync","object":"challenge-bond",'
              '"scope":"audit-tool"}']
    ops3, claims3, _, _ = parse_records(lines3)
    assert resolve_claim(claims3[0], ops3, 200)[0] == "CROSS-SCOPE"
    assert "cross-scope-claim" in _kinds(ops3, claims3, [], [], ref=200)
    # claim asserted before the evidence existed
    lines4 = ['{"type":"op","ts":500,"actor":"audit-pool","action":'
              '"archive","object":"shortlist-five","scope":"rollup"}',
              '{"type":"claim","ts":100,"actor":"audit-pool","action":'
              '"archive","object":"shortlist-five","scope":"rollup"}']
    ops4, claims4, _, _ = parse_records(lines4)
    assert resolve_claim(claims4[0], ops4, 100)[0] == "LATE-EVIDENCE"
    assert "claim-before-evidence" in _kinds(ops4, claims4, [], [], ref=500)
    # hearsay capture: claims, zero ops
    lines5 = ['{"type":"claim","ts":10,"actor":"a","action":"b",'
              '"object":"c"}']
    _, claims5, _, _ = parse_records(lines5)
    assert "no-evidence" in _kinds([], claims5, [], [], ref=10)
    assert "unbacked-claim" in _kinds([], claims5, [], [], ref=10)
    # schedules: skip + stale + unmet + unclaimed ops
    sched_lines = ['{"type":"schedule","actor":"audit-tools","action":'
                   '"encrypt","object":"backups","scope":"technocore",'
                   '"interval_secs":100}',
                   '{"type":"schedule","actor":"hw","action":"send",'
                   '"object":"tge-float","interval_secs":50}']
    _, _, scheds6, _ = parse_records(sched_lines)
    ops6 = [{"ts": 100, "actor": "audit-tools", "action": "encrypt",
             "object": "backups", "scope": "technocore", "epoch": None,
             "op_id": None}]
    kinds6 = _kinds(ops6, [], scheds6, [], ref=400)
    assert "schedule-stale" in kinds6 and "schedule-unmet" in kinds6
    ops6b = ops6 + [dict(ops6[0], ts=400)]
    assert "schedule-skip" in _kinds(ops6b, [], scheds6, [], ref=400)
    assert "unclaimed-op" in _kinds(ops6, [], [], [], ref=400)
    # report rendering, text and json
    findings, board, totals = audit(ops, claims, [], bad, 400)
    text = report(findings, board, totals, 400)
    assert "question board" in text and "VERIFIED" in text
    assert "unbacked-claim" in text and "totals:" in text
    j = json.loads(report(findings, board, totals, 400, as_json=True))
    assert len(j["board"]) == 6 and j["totals"]["findings"] == 4
    assert j["board"][0]["verdict"] == "UNBACKED"
    assert j["board"][5]["verdict"] == "VERIFIED"
    assert j["board"][5]["evidence_op_id"] == "op-2"
    clean = ['{"type":"op","ts":10,"actor":"a","action":"b",'
             '"object":"c","scope":"s"}',
             '{"type":"claim","ts":20,"actor":"a","action":"b",'
             '"object":"c","scope":"s"}']
    opsC, claimsC, _, _ = parse_records(clean)
    fC, bC, tC = audit(opsC, claimsC, [], [], 20)
    assert not fC and bC[0]["verdict"] == "VERIFIED"
    assert "no claim anomalies" in report(fC, bC, tC, 20)
    # CLI smoke: file input, rc 1 with findings, rc 0 clean, rc 2 missing
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", encoding="utf-8",
                                     delete=False) as tf:
        tf.write("\n".join(lines))
        path = tf.name
    try:
        rc = main([path])
        assert rc == 1
        rc = main(["--json", path])
        assert rc == 1
        with open(path, "w", encoding="utf-8") as tf:
            tf.write("\n".join(clean))
        assert main([path]) == 0
        assert main(["/nonexistent/op-claim.jsonl"]) == 2
    finally:
        os.unlink(path)
    print("OK op-claim-audit self-test")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
