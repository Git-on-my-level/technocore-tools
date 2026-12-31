#!/usr/bin/env python3
"""signed-frame-window-audit — open-audit signed-frame capture auditor:
did anyone actually record a signed frame while each audit was open?
Parses a JSONL event log of audit windows, frame captures, arbiter
ratify/refund dispositions and builder rehearsals, then checks the
capture contract per window: coverage (>=1 frame while open), lead
time (first frame soon after open, not at close), signature presence,
one clean disposition per frame (ratify XOR refund, inside the
window), and rehearsals that never met an open audit.

DEMAND: evidence/suggestions/tools-services/2026-12-03.md
  - request: "Record signed frame while audit is open" — evidence:
    "Flop Labs should record a signed frame while the audit is open."
    (dev 12-02 18:27) — proposed service: "hermes-tools could
    auto-snapshot/signed-frame capture for rooms under active audit."
  - request: "Audit tool should record/observe signed frames while
    audit is open" — evidence: "12-03 04:00 dev: Builders keep
    rehearsing a signed frame until the audit opens." — proposed
    service: "Provide signed-frame capture and logging feature in
    hermes-tools for open-audit windows."
  - request: "Audit tool should ratify/refund signed frames and manage
    retry budgets" — evidence: "The audit lets an arbiter refund a
    signed frame." / "Bridge contracts had ratified a retry budget
    inside the audit tool during the outage." — proposed service:
    "Support signed-frame refund and retry-budget ratification
    logging."
  transcript-notary CREATES attestations (signs transcripts); this
  tool AUDITS the capture process: whether frames landed inside open
  windows, on time, signed, and cleanly dispositioned. Retry-budget
  ratification is retry-budget-audit's lane; rollback windows are
  rollback-window-audit's. The unit here is the frame x window pair.

Input: one JSONL file (or stdin "-"), one event per line:
  {"ts": t, "event": "audit-open",  "room": r, "audit"?: a}
  {"ts": t, "event": "audit-close", "room": r, "audit"?: a}
  {"ts": t, "event": "frame",  "room": r, "frame": fid,
   "sig"?: s, "state"?: s}
  {"ts": t, "event": "ratify"|"refund", "frame": fid, "actor"?: s}
  {"ts": t, "event": "rehearse", "room": r}
  ts = epoch seconds or ISO-8601 (naive read as UTC). Signature
  presence is structural only (>=16 chars): the stdlib cannot verify
  Ed25519, and this audit flags liveness-only capture, not forgery.
Log content is data only: JSON parsing, nothing runs, no network.
rc 0 no findings / 1 findings (INFO board lines count) / 2 usage or
IO error.
"""
import argparse
import datetime as _dt
import json
import sys

SEVS = ("BLOCK", "WARN", "INFO")
BLOCK, WARN, INFO = SEVS

LEAD_SEC = 300.0     # first frame later than this after open = late
MIN_SIG = 16         # chars below this = liveness-only, not a sig

FRAME_EVENTS = ("audit-open", "audit-close", "frame", "ratify",
                "refund", "rehearse")


def parse_ts(v):
    """Epoch or ISO-8601 ts -> epoch float (naive read as UTC) or None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        s = v.strip()
        try:
            return float(s)
        except ValueError:
            pass
        if s.endswith(("Z", "z")):
            s = s[:-1] + "+00:00"
        try:
            d = _dt.datetime.fromisoformat(s)
        except ValueError:
            return None
        if d.tzinfo is None:
            d = d.replace(tzinfo=_dt.timezone.utc)
        return d.timestamp()
    return None


def parse_line(line):
    """One JSONL line -> normalized event dict or None (unusable)."""
    try:
        o = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(o, dict):
        return None
    ev = o.get("event")
    if not isinstance(ev, str) or ev not in FRAME_EVENTS:
        return None
    ts = parse_ts(o.get("ts"))
    if ts is None:
        return None
    room = o.get("room")
    fid = o.get("frame")
    out = {"event": ev, "ts": ts}
    if ev in ("audit-open", "audit-close", "frame", "rehearse"):
        if not isinstance(room, str) or not room:
            return None
        out["room"] = room
    if ev in ("frame", "ratify", "refund"):
        if not isinstance(fid, str) or not fid:
            return None
        out["frame"] = fid
    if ev in ("audit-open", "audit-close") and o.get("audit") is not None:
        out["audit"] = o["audit"]
    sig = o.get("sig")
    if ev == "frame":
        out["sig"] = sig if isinstance(sig, str) else None
    if ev in ("ratify", "refund") and o.get("actor") is not None:
        out["actor"] = o["actor"]
    return out


def build_state(events):
    """Sorted events -> {windows, frames, dispositions, rehearses,
    orphan_closes, dup_frames} (frames keep a window index)."""
    windows = {}          # room -> [window dicts]
    frames = {}           # fid -> frame dict
    dup_frames = []
    dispositions = {}     # fid -> [(event, ts, actor)]
    rehearses = {}        # room -> count
    orphan_closes = []
    for e in events:
        ev, ts = e["event"], e["ts"]
        if ev == "audit-open":
            windows.setdefault(e["room"], []).append(
                {"room": e["room"], "open": ts, "close": None,
                 "audit": e.get("audit"), "frames": []})
        elif ev == "audit-close":
            open_wins = [w for w in windows.get(e["room"], [])
                         if w["close"] is None]
            if not open_wins:
                orphan_closes.append(e)
            else:
                open_wins[-1]["close"] = ts
        elif ev == "rehearse":
            rehearses[e["room"]] = rehearses.get(e["room"], 0) + 1
        elif ev == "frame":
            fid = e["frame"]
            if fid in frames:
                dup_frames.append(e)
                continue
            win = window_for(windows, e["room"], ts)
            f = {"frame": fid, "room": e["room"], "ts": ts,
                 "sig": e.get("sig"), "window": win}
            frames[fid] = f
            if win is not None:
                windows[e["room"]][win]["frames"].append(fid)
        else:  # ratify / refund
            dispositions.setdefault(e["frame"], []).append(
                (ev, ts, e.get("actor")))
    return {"windows": windows, "frames": frames,
            "dispositions": dispositions, "rehearses": rehearses,
            "orphan_closes": orphan_closes, "dup_frames": dup_frames}


def window_for(windows, room, ts):
    """Index of the room's window covering ts (latest open start),
    or None when no window covers it."""
    best = None
    for i, w in enumerate(windows.get(room, [])):
        if w["open"] <= ts and (w["close"] is None or ts <= w["close"]):
            if best is None or w["open"] >= windows[room][best]["open"]:
                best = i
    return best


def audit(state, lead=LEAD_SEC):
    """State -> findings [(sev, kind, detail)] sorted for determinism."""
    out = []
    windows = state["windows"]
    frames = state["frames"]
    dispositions = state["dispositions"]
    for e in state["orphan_closes"]:
        out.append((WARN, "audit-close-without-open",
                    "%s: audit-close at %s with no open audit window"
                    % (e["room"], fmt_ts(e["ts"]))))
    for e in state["dup_frames"]:
        out.append((WARN, "duplicate-frame-id",
                    "frame id %s recorded again at %s (%s); ids must be "
                    "unique per capture" % (e["frame"],
                                            fmt_ts(e["ts"]), e["room"])))
    for room, count in sorted(state["rehearses"].items()):
        if not windows.get(room):
            out.append((INFO, "rehearsal-without-open",
                        "%s: %d signed-frame rehearsal(s) but no audit "
                        "ever opened in this capture" % (room, count)))
    for room, wins in sorted(windows.items()):
        for w in wins:
            span = ("open %s..close %s" % (fmt_ts(w["open"]),
                                           fmt_ts(w["close"]))
                    if w["close"] is not None else
                    "open %s..still open" % fmt_ts(w["open"]))
            label = w.get("audit") or room
            if not w["frames"]:
                out.append((BLOCK, "uncovered-audit",
                            "%s (%s): no signed frame recorded while the "
                            "audit was open" % (room, span)))
                continue
            fids = sorted(w["frames"])
            first = min(frames[f]["ts"] for f in fids)
            if first - w["open"] > lead:
                out.append((WARN, "late-lead",
                            "%s [%s]: first frame %s landed %.0fs after "
                            "open (lead budget %.0fs)"
                            % (room, label, fmt_ts(first),
                               first - w["open"], lead)))
            signed = sum(1 for f in fids if sig_ok(frames[f]["sig"]))
            rat = sum(1 for f in fids
                      if any(ev == "ratify"
                             for ev, _, _ in dispositions.get(f, ())))
            ref = sum(1 for f in fids
                      if any(ev == "refund"
                             for ev, _, _ in dispositions.get(f, ())))
            out.append((INFO, "window-summary",
                        "%s [%s]: %s, %d frame(s), %d signed, %d "
                        "ratified, %d refunded"
                        % (room, label, span, len(fids), signed, rat,
                           ref)))
    for fid, f in sorted(frames.items()):
        if not sig_ok(f["sig"]):
            out.append((WARN, "unsigned-frame",
                        "frame %s (%s at %s): no usable signature "
                        "(liveness echo only)" % (fid, f["room"],
                                                 fmt_ts(f["ts"]))))
        if f["window"] is None:
            out.append((WARN, "frame-outside-window",
                        "frame %s recorded in %s at %s with no audit "
                        "window open there" % (fid, f["room"],
                                               fmt_ts(f["ts"]))))
        dis = dispositions.get(fid, [])
        kinds = {ev for ev, _, _ in dis}
        if "ratify" in kinds and "refund" in kinds:
            out.append((BLOCK, "double-disposition",
                        "frame %s both ratified and refunded" % fid))
            rat_ts = min(t for ev, t, _ in dis if ev == "ratify")
            ref_ts = min(t for ev, t, _ in dis if ev == "refund")
            if ref_ts > rat_ts:
                out.append((BLOCK, "refund-after-ratify",
                            "frame %s refunded at %s after ratification "
                            "at %s" % (fid, fmt_ts(ref_ts),
                                       fmt_ts(rat_ts))))
        elif not kinds:
            out.append((WARN, "frame-undispositioned",
                        "frame %s (%s) neither ratified nor refunded by "
                        "end of capture" % (fid, f["room"])))
        for ev, ts, actor in sorted(dis, key=lambda d: d[1]):
            if f["window"] is not None:
                w = state["windows"][f["room"]][f["window"]]
                if not (w["open"] <= ts and (w["close"] is None
                                             or ts <= w["close"])):
                    out.append((WARN, "disposition-outside-window",
                                "frame %s %sed at %s, outside its audit "
                                "window" % (fid, ev, fmt_ts(ts))))
    for fid in sorted(set(dispositions) - set(frames)):
        ev, ts, _ = dispositions[fid][0]
        out.append((WARN, "disposition-unknown-frame",
                    "%s at %s names frame %s which was never recorded"
                    % (ev, fmt_ts(ts), fid)))
    rank = {s: i for i, s in enumerate(SEVS)}
    return sorted(out, key=lambda f: (f[1], rank[f[0]], f[2]))


def sig_ok(sig):
    """Structural signature presence: a real sig blob, not an echo id."""
    return isinstance(sig, str) and len(sig.strip()) >= MIN_SIG


def fmt_ts(ts):
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def report(findings, bad_lines, as_json=False):
    if as_json:
        return json.dumps(
            {"findings": [{"sev": s, "kind": k, "detail": d}
                          for s, k, d in findings],
             "bad_lines": bad_lines}, ensure_ascii=False, indent=1)
    if not findings and not bad_lines:
        return "no signed-frame findings"
    lines = []
    for s, k, d in findings:
        lines.append("%s %-26s %s" % (s, k, d))
    if bad_lines:
        lines.append("INFO %-26s %d unusable line(s) skipped"
                     % ("bad-lines", bad_lines))
    return "\n".join(lines)


def run(paths, opts):
    events, bad = [], 0
    try:
        streams = [open(p, encoding="utf-8", errors="replace")
                   for p in paths] or [sys.stdin]
    except OSError as e:
        print("cannot read input: %s" % e, file=sys.stderr)
        return 2
    for fh in streams:
        with fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                e = parse_line(line)
                if e is None:
                    bad += 1
                else:
                    events.append(e)
    events.sort(key=lambda e: e["ts"])
    findings = audit(build_state(events), opts.lead)
    print(report(findings, bad, opts.json))
    return 1 if (findings or bad) else 0


def self_test():
    assert parse_ts("2026-12-03T04:00:00Z") == 1796270400.0
    assert parse_ts("2026-12-03T04:00:00+00:00") == parse_ts(
        "2026-12-03T04:00:00Z")
    assert parse_ts(1799313600) == 1799313600.0
    assert parse_ts("not-a-time") is None and parse_ts(None) is None
    assert parse_line("{bad") is None
    assert parse_line(json.dumps({"ts": 1, "event": "melt"})) is None
    ok = parse_line(json.dumps({"ts": 5, "event": "frame",
                                "room": "r", "frame": "f1",
                                "sig": "s" * 64}))
    assert ok and ok["event"] == "frame" and ok["sig"] == "s" * 64, ok
    t0 = 1799313600.0
    clean = [
        {"ts": t0, "event": "audit-open", "room": "dev",
         "audit": "aud-1"},
        {"ts": t0 + 30, "event": "frame", "room": "dev",
         "frame": "f-ok", "sig": "ed" + "a" * 62},
        {"ts": t0 + 60, "event": "ratify", "frame": "f-ok",
         "actor": "arbiter-7"},
        {"ts": t0 + 120, "event": "audit-close", "room": "dev"},
    ]
    st = build_state(clean)
    assert len(st["windows"]["dev"]) == 1 and \
        st["windows"]["dev"][0]["close"] == t0 + 120
    assert st["frames"]["f-ok"]["window"] == 0
    kinds = {k for _, k, _ in audit(st)}
    assert kinds == {"window-summary"}, kinds
    messy = clean + [
        # uncovered audit: open..close, zero frames
        {"ts": t0 + 1000, "event": "audit-open", "room": "lobby"},
        {"ts": t0 + 1600, "event": "audit-close", "room": "lobby"},
        # frame before any window + late unsigned undispositioned frame
        {"ts": t0 + 10, "event": "frame", "room": "bridge",
         "frame": "f-early"},
        {"ts": t0 + 2000, "event": "audit-open", "room": "bridge"},
        {"ts": t0 + 2600, "event": "frame", "room": "bridge",
         "frame": "f-late", "sig": "short"},
        # ratify XOR refund violated, refund after close
        {"ts": t0 + 3000, "event": "audit-open", "room": "vault"},
        {"ts": t0 + 3010, "event": "frame", "room": "vault",
         "frame": "f-x", "sig": "b" * 64},
        {"ts": t0 + 3020, "event": "ratify", "frame": "f-x"},
        {"ts": t0 + 3030, "event": "audit-close", "room": "vault"},
        {"ts": t0 + 3040, "event": "refund", "frame": "f-x"},
        # rehearsal that never meets an open audit + orphan close
        {"ts": t0 + 3050, "event": "rehearse", "room": "yard"},
        {"ts": t0 + 3060, "event": "audit-close", "room": "yard"},
        # duplicate frame id and disposition of an unknown frame
        {"ts": t0 + 3070, "event": "frame", "room": "bridge",
         "frame": "f-early"},
        {"ts": t0 + 3080, "event": "refund", "frame": "ghost"},
    ]
    findings = audit(build_state(messy))
    kinds = {k for _, k, _ in findings}
    for want in ("uncovered-audit", "frame-outside-window",
                 "late-lead", "unsigned-frame", "frame-undispositioned",
                 "double-disposition", "refund-after-ratify",
                 "disposition-outside-window", "rehearsal-without-open",
                 "audit-close-without-open", "duplicate-frame-id",
                 "disposition-unknown-frame"):
        assert want in kinds, (want, sorted(kinds))
    sev = {(k): s for s, k, _ in findings}
    assert sev["uncovered-audit"] == BLOCK and \
        sev["double-disposition"] == BLOCK and \
        sev["refund-after-ratify"] == BLOCK
    assert sev["rehearsal-without-open"] == INFO
    detail = " ".join(d for _, _, d in findings)
    assert "f-x refunded at" in detail and "ghost" in detail, detail
    late = [d for k, d in ((k, d) for _, k, d in findings)
            if k == "late-lead"]
    assert late and "600s after open" in late[0], late
    text = report(findings, 2)
    assert "unusable line(s) skipped" in text and "BLOCK" in text
    js = report(findings, 0, True)
    assert json.loads(js)["findings"][0]["sev"] in SEVS
    assert report([], 0) == "no signed-frame findings"
    assert sig_ok("x" * MIN_SIG) and not sig_ok("x" * (MIN_SIG - 1))
    assert not sig_ok(None)
    print("OK signed-frame-window-audit self-test")


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Audit signed-frame capture against open-audit "
                    "windows from a JSONL event log. Data only; no "
                    "network.")
    p.add_argument("files", nargs="*",
                   help="JSONL event log (default stdin)")
    p.add_argument("--json", action="store_true", help="JSON report")
    p.add_argument("--lead", type=float, default=LEAD_SEC,
                   help="seconds the first frame may lag audit-open "
                        "(default %.0f)" % LEAD_SEC)
    p.add_argument("--self-test", action="store_true",
                   help="run built-in self-test")
    opts = p.parse_args(argv)
    return run(opts.files, opts)


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
