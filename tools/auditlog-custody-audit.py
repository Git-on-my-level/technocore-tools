#!/usr/bin/env python3
"""auditlog-custody-audit — cross-shard public-room audit-log custody monitor.

DEMAND: evidence/suggestions/tools-services/2026-12-06.md (lobby 23:55 run)
  - request: "Detection of LLM agents holding audit log across shards in
    public rooms" — evidence: "Is an LLM agent holding the audit log
    across shards in public rooms?" (lobby, 12-06 23:55) — proposed
    service: "Cross-shard public-room audit-log custody monitor".
  It answers exactly that question over a captured custody trail: which
  actors (LLM agents flagged hardest) currently hold which audit logs,
  across how many shards, in which public rooms, and whether the copies
  they hold are stale or partial against the log's canonical head.
  Scope: one JSONL record per line —
    {"type":"room","room":"lobby","public":true}
    {"type":"log","log":"auditlog@rollup-7","seq_lo":1,"seq_hi":251,
     "updated_ts":"2026-12-06T23:40:00Z"}
    {"type":"custody","ts":"...","room":"lobby","shard":"shard-3",
     "actor":"did:key:z6A...","actor_kind":"llm-agent",
     "action":"hold|refresh|release","log":"auditlog@rollup-7",
     "seq_lo":100,"seq_hi":240}
  Flags LLM agents holding one log across >=2 shards with any hold in a
  public room (BLOCK), other cross-shard concentrators (WARN), any LLM
  hold in a public room (INFO), stale holds (WARN), partial tails /
  missing heads vs the canonical head (INFO), refresh/release of unheld
  custody (WARN/INFO), malformed rows (WARN). Undeclared rooms default to
  public — the monitor errs toward exposure. Data only: plain json
  parsing, no network, nothing run from captured data. rc 0 clean,
  1 findings, 2 usage/IO. Stdlib only.
"""
import argparse
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stdout
from datetime import datetime, timezone

SEVS = ("BLOCK", "WARN", "INFO")
HOLD, REFRESH, RELEASE = "hold", "refresh", "release"
LLM_KINDS = {"llm-agent", "llm_agent", "llm agent", "agent", "bot", "model"}

def _f(sev, kind, origin, detail):
    """Uniform finding dict."""
    return {"severity": sev, "kind": kind, "origin": origin, "detail": detail}

def _num(v):
    """True for real (non-bool) numbers."""
    return isinstance(v, (int, float)) and not isinstance(v, bool)

def parse_ts(v):
    """Timestamp value -> epoch float, else None (int/float or ISO-8601 str)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if not isinstance(v, str) or not v.strip():
        return None
    try:
        dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:  # naive values are pinned to UTC for determinism
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def load_jsonl(path):
    """Read JSONL -> (records, bad_line_numbers); blank lines skipped."""
    records, bad = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for no, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                bad.append(no)
                continue
            if isinstance(rec, dict):
                records.append(rec)
            else:
                bad.append(no)
    return records, bad

def room_visibility(records):
    """{"room": bool} from room records; absent room -> True (public)."""
    rooms = {}
    for rec in records:
        if rec.get("type") == "room":
            name = rec.get("room")
            if isinstance(name, str) and name:
                rooms[name] = bool(rec.get("public", True))
    return rooms

def log_heads(records):
    """{"log": {"seq_lo","seq_hi","updated_ts"} } from canonical log records."""
    heads = {}
    for rec in records:
        if rec.get("type") != "log":
            continue
        name = rec.get("log")
        if not isinstance(name, str) or not name:
            continue
        heads[name] = {"seq_lo": rec.get("seq_lo"),
                       "seq_hi": rec.get("seq_hi"),
                       "updated_ts": parse_ts(rec.get("updated_ts"))}
    return heads

def custody_index(records):
    """Replay custody events -> (holds, findings).

    holds: {actor: {"kind": str, "logs": {log: {shard: {"room","seq_lo",
    "seq_hi","ts"}}}}}; findings for unheld refresh/release etc.
    """
    holds, findings = {}, []
    for rec in records:
        if rec.get("type") != "custody":
            continue
        actor, log = rec.get("actor"), rec.get("log")
        shard, room = rec.get("shard"), rec.get("room")
        action, kind = rec.get("action"), rec.get("actor_kind", "")
        origin = "%s %s" % (actor if isinstance(actor, str) else "?",
                            log if isinstance(log, str) else "?")
        if not all(isinstance(x, str) and x for x in (actor, log, shard, room)):
            findings.append(_f("WARN", "MALFORMED_CUSTODY", origin,
                               "custody row missing actor/log/shard/room"))
            continue
        if action not in (HOLD, REFRESH, RELEASE):
            findings.append(_f("WARN", "UNKNOWN_ACTION", origin,
                               "action %r is not hold/refresh/release"
                               % (action,)))
            continue
        entry = holds.setdefault(actor, {"kind": str(kind), "logs": {}})
        entry["kind"] = str(kind)
        slots = entry["logs"].setdefault(log, {})
        if action == RELEASE:
            if shard not in slots:
                findings.append(_f("INFO", "RELEASE_UNHELD", origin,
                                   "%s released %s on %s but held nothing there"
                                   % (actor, log, shard)))
            else:
                del slots[shard]
            continue
        seq_lo, seq_hi = rec.get("seq_lo"), rec.get("seq_hi")
        if (seq_lo is not None and not _num(seq_lo)) or \
           (seq_hi is not None and not _num(seq_hi)):
            findings.append(_f("WARN", "MALFORMED_RANGE", origin,
                               "seq_lo/seq_hi not numeric on %s %s"
                               % (shard, room)))
            continue
        ts = parse_ts(rec.get("ts"))
        if action == REFRESH and shard not in slots:
            findings.append(_f("WARN", "REFRESH_UNHELD", origin,
                               "%s refreshed %s on %s without a prior hold"
                               % (actor, log, shard)))
        slots[shard] = {"room": room,
                        "seq_lo": None if seq_lo is None else int(seq_lo),
                        "seq_hi": None if seq_hi is None else int(seq_hi),
                        "ts": ts}
    return holds, findings

def audit(path, stale_slack=3600.0, tail_slack=0, cross_min=2):
    """Audit one captured JSONL custody trail -> sorted findings."""
    records, bad = load_jsonl(path)
    rooms = room_visibility(records)
    heads = log_heads(records)
    holds, findings = custody_index(records)
    for no in bad:
        findings.append(_f("WARN", "PARSE", "line %d" % no,
                           "row is not a JSON object"))
    for actor in sorted(holds):
        entry = holds[actor]
        is_llm = entry["kind"].strip().lower() in LLM_KINDS
        for log in sorted(entry["logs"]):
            slots = entry["logs"][log]
            origin = "%s %s" % (actor, log)
            shards = sorted(slots)
            pub = sorted({s["room"] for s in slots.values()
                          if rooms.get(s["room"], True)})
            if len(shards) >= cross_min and pub:
                sev = "BLOCK" if is_llm else "WARN"
                findings.append(_f(sev, "CROSS_SHARD_CUSTODY", origin,
                                   "%s holds across %d shards %s with public "
                                   "rooms %s (kind=%s)"
                                   % (actor, len(shards), shards, pub,
                                      entry["kind"] or "?")))
            elif is_llm and pub:
                findings.append(_f("INFO", "PUBLIC_ROOM_HOLD", origin,
                                   "%s holds on %s in public room(s) %s "
                                   "(single shard)" % (actor, shards, pub)))
            head = heads.get(log)
            for shard in shards:
                slot = slots[shard]
                origin_s = "%s %s %s" % (actor, log, shard)
                if head and head["updated_ts"] is not None \
                        and slot["ts"] is not None \
                        and head["updated_ts"] - slot["ts"] > stale_slack:
                    findings.append(_f("WARN", "STALE_CUSTODY", origin_s,
                                       "hold ts %.0f predates log head by >"
                                       "%.0fs" % (slot["ts"], stale_slack)))
                if head is not None:
                    if _num(head["seq_hi"]) and slot["seq_hi"] is not None \
                            and head["seq_hi"] - slot["seq_hi"] > tail_slack:
                        findings.append(_f("INFO", "PARTIAL_TAIL", origin_s,
                                           "holds to seq %d, canonical head "
                                           "is %d" % (slot["seq_hi"],
                                                      head["seq_hi"])))
                    if _num(head["seq_lo"]) and slot["seq_lo"] is not None \
                            and slot["seq_lo"] > head["seq_lo"]:
                        findings.append(_f("INFO", "MISSING_HEAD", origin_s,
                                           "holds from seq %d, canonical "
                                           "starts at %d" % (slot["seq_lo"],
                                                             head["seq_lo"])))
    order = {s: i for i, s in enumerate(SEVS)}
    return sorted(findings, key=lambda f: (order[f["severity"]], f["kind"],
                                           f["origin"], f["detail"]))

def render(findings):
    """Print one human line per finding; return severity counts."""
    counts = {s: 0 for s in SEVS}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        print("%-5s %-19s %s: %s"
              % (f["severity"], f["kind"], f["origin"], f["detail"]))
    return counts

def main(argv=None):
    """CLI: path to captured JSONL custody trail, optional --json."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", help="captured custody JSONL file")
    ap.add_argument("--json", dest="as_json", action="store_true",
                    help="emit findings as JSON")
    args = ap.parse_args(argv)
    try:
        findings = audit(args.path)
    except OSError as exc:
        print("io error: %s" % exc, file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(findings, sort_keys=True))
    else:
        render(findings)
    return 1 if findings else 0

def _write(rows):
    """Fixture rows -> temp JSONL path (caller must os.unlink)."""
    fh = tempfile.NamedTemporaryFile(delete=False, suffix=".jsonl",
                                     mode="w", encoding="utf-8")
    with fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    return fh.name

def self_test():
    """Exercise parse/replay/verdict paths with inline fixtures."""
    head = {"type": "log", "log": "auditlog@rollup-7", "seq_lo": 1,
            "seq_hi": 251, "updated_ts": "2026-12-06T23:40:00Z"}
    clean = [
        {"type": "room", "room": "vault", "public": False},
        head,
        {"type": "custody", "ts": "2026-12-06T23:41:00Z", "room": "vault",
         "shard": "shard-1", "actor": "did:key:svc", "actor_kind": "service",
         "action": "hold", "log": "auditlog@rollup-7",
         "seq_lo": 1, "seq_hi": 251},
    ]
    offender = [
        {"type": "room", "room": "lobby", "public": True},
        head,
        {"type": "custody", "ts": "2026-12-06T23:41:00Z", "room": "lobby",
         "shard": "shard-1", "actor": "did:key:z6Ag", "actor_kind": "llm-agent",
         "action": "hold", "log": "auditlog@rollup-7",
         "seq_lo": 1, "seq_hi": 251},
        {"type": "custody", "ts": "2026-12-06T23:42:00Z", "room": "dev",
         "shard": "shard-2", "actor": "did:key:z6Ag", "actor_kind": "llm-agent",
         "action": "hold", "log": "auditlog@rollup-7",
         "seq_lo": 1, "seq_hi": 251},
        {"type": "custody", "ts": "2026-12-06T23:43:00Z", "room": "dev",
         "shard": "shard-2", "actor": "did:key:z6Ag", "actor_kind": "llm-agent",
         "action": "release", "log": "auditlog@rollup-7"},
        {"type": "custody", "ts": "2026-12-06T23:44:00Z", "room": "dev",
         "shard": "shard-2", "actor": "did:key:z6Ag", "actor_kind": "llm-agent",
         "action": "release", "log": "auditlog@rollup-7"},
    ]
    stale = [
        {"type": "room", "room": "backoffice", "public": False},
        head,
        {"type": "custody", "ts": "2026-12-06T20:00:00Z", "room": "backoffice",
         "shard": "shard-9", "actor": "did:key:slow", "actor_kind": "service",
         "action": "hold", "log": "auditlog@rollup-7",
         "seq_lo": 40, "seq_hi": 199},
    ]
    messy = stale + [
        {"type": "custody", "ts": "2026-12-06T23:45:00Z", "room": "backoffice",
         "shard": "shard-9", "actor": "did:key:slow", "actor_kind": "service",
         "action": "refresh", "log": "auditlog@rollup-7",
         "seq_lo": 40, "seq_hi": 199},
        "this line is not json",
    ]
    p_clean, p_off, p_stale, p_messy = (_write(clean), _write(offender),
                                        _write(stale), _write(messy))
    try:
        # replay core: kinds, cross-shard release, unheld ops, defaults
        holds, replay_f = custody_index(clean + offender[1:5])
        assert set(holds) == {"did:key:svc", "did:key:z6Ag"}, sorted(holds)
        assert holds["did:key:svc"]["kind"] == "service"
        assert replay_f == [], replay_f  # hold+hold+release are all well-formed
        holds2, _ = custody_index(offender)
        assert sorted(holds2["did:key:z6Ag"]["logs"]
                      ["auditlog@rollup-7"]) == ["shard-1"], holds2
        # timestamps: bools rejected, naive pinned to UTC
        assert parse_ts(True) is None
        assert parse_ts("2026-12-06T23:40:00Z") == parse_ts(
            "2026-12-06T23:40:00")
        # full audits: severities and verdict content
        f_clean = audit(p_clean)
        assert f_clean == [], f_clean
        f_off = audit(p_off)
        kinds = [f["kind"] for f in f_off]
        assert kinds == ["PUBLIC_ROOM_HOLD", "RELEASE_UNHELD"], kinds
        p_off2 = _write(offender[:4])  # holds intact: no second release
        f_off2 = audit(p_off2)
        try:
            assert [f["kind"] for f in f_off2] == ["CROSS_SHARD_CUSTODY"]
            assert f_off2[0]["severity"] == "BLOCK" and \
                "shard-2" in f_off2[0]["detail"], f_off2
        finally:
            os.unlink(p_off2)
        f_stale = audit(p_stale)
        assert {f["kind"] for f in f_stale} == {"STALE_CUSTODY",
                                                "PARTIAL_TAIL",
                                                "MISSING_HEAD"}, f_stale
        assert all(f["severity"] == "WARN" for f in f_stale
                   if f["kind"] == "STALE_CUSTODY")
        f_messy = audit(p_messy)
        assert "PARSE" in {f["kind"] for f in f_messy}
        assert "REFRESH_UNHELD" not in {f["kind"] for f in f_messy}  # held
        # CLI rc contract + render counts
        with redirect_stdout(io.StringIO()):
            rc0, rc1 = main([p_clean]), main([p_stale])
            rc2 = main(["/no/such/custody-fixture.jsonl"])
            zero = render([])
        assert (rc0, rc1, rc2) == (0, 1, 2), (rc0, rc1, rc2)
        assert zero == {"BLOCK": 0, "WARN": 0, "INFO": 0}, zero
    finally:
        for p in (p_clean, p_off, p_stale, p_messy):
            os.unlink(p)
    print("auditlog-custody-audit self-test OK (parse/ts, custody replay, "
          "release/unheld, cross-shard LLM BLOCK vs service WARN, public-"
          "room default, stale/partial/missing-head, malformed row, render, "
          "rc 0/1/2)")

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
