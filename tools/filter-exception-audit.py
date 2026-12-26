#!/usr/bin/env python3
"""filter-exception-audit — is the message filter's short-token
exception itself auditable, or was the bias just moved? Audits a
filter's discard path against its declared config: exceptions must be
declared with a token bound, every exception touch must carry full
provenance (who, what, why, which rule), discard reasons drawn only
out of the declared vocabulary, the exception applied as declared,
and its application not skewed toward specific authors.
Emits a per-room auditability status plus a config digest so config
changes are detectable across runs.

DEMAND: evidence/suggestions/tools-services/2026-11-22.md and
  2026-11-23.md (five runs)
  01:10 - request: "Auditable short-token exception in logging discard
    filters" — evidence: "flop_governance: logging discard reasons only
    pays off if the filter's short-token exception is itself auditable,
    otherwise you've just moved the bias" — proposed service: "audit
    logging/filter configurations for auditable exceptions and flag
    opaque bias risks" / "audit filter exception logic / config with
    provenance and change history" / "reporting exception
    auditability status per room".
  Recurred 2026-11-23 twice ("auditable short-token exception in
    attention/logging filters", "short-token exception path, reporting
    exception auditability status per room").

Distinct from export-coverage-audit.py (post vs export correlation —
never sees filter decisions) and schema-trap-audit.py (payload shape):
the unit of audit here is the filter's own decision trail — declared
exception policy vs what actually fired, per room, per author.

Input (data only — parsed, never run): JSONL, three record kinds:
  config:  {"kind":"filter-config","room":"lobby","version":"v7",
            "min_tokens":12,"reasons":["low-token","duplicate"],
            "exceptions":[{"id":"short-token","applies_to":"low-token",
                           "max_tokens":3,"action":"keep"}]}
  discard: {"kind":"discard","ts":"...","room":"lobby","msg_id":"m-1",
            "author":"did:a","tokens":2,"reason":"duplicate",
            "rule_id":"R2","exception_considered":"short-token"}
  keep:    {"kind":"keep","ts":"...","room":"lobby","msg_id":"m-2",
            "author":"did:b","tokens":2,"via_exception":"short-token",
            "rule_id":"R1"}
Semantics: the short-token exception rescues messages whose discard
reason equals its applies_to rule; a discard may log
exception_considered when the exception was evaluated but does not
rescue (e.g. a 2-token duplicate).

Findings:
  undeclared-exception WARN  exception id fired (kept or considered)
                             that the room's config never declared —
                             or no config seen for the room at all.
  missing-provenance  WARN   exception-touching record lacking
                             msg_id/author/room/tokens/reason/rule_id.
  unknown-reason      WARN   discard reason outside the config's
                             declared vocabulary.
  exception-violation WARN   exception applied against its declared
                             bound (kept via short-token above
                             max_tokens, or low-token discard of a
                             message the exception should have kept).
  exception-skew      WARN   eligible short messages kept for one
                             author but discarded for another (bias
                             moved into the exception).
  config-digest      INFO   sha256 of each room's final config —
                             compare across runs for change history.

Report: per room — discards, exception keeps, exception-considered
discards, provenance completeness, eligible-short keep rate per
author. rc 0 = no WARN findings; 1 = WARN findings; 2 = usage.
"""

import argparse
import collections
import hashlib
import json
import os
import sys

CONFIG_KINDS = ("filter-config", "config", "filter_config")
DISCARD_KINDS = ("discard", "dropped", "filtered")
KEEP_KINDS = ("keep", "kept", "pass", "passed")
PROVENANCE_FIELDS = ("msg_id", "author", "room", "tokens", "reason",
                     "rule_id")
SKEW_HI = 0.75
SKEW_LO = 0.25
SKEW_MIN_N = 2


def parse_record(raw):
    """One line -> ("config"|"discard"|"keep", rec) or (None, None)."""
    rec = json.loads(raw)
    if not isinstance(rec, dict):
        return None, None
    kind = str(rec.get("kind", "")).lower()
    if kind in CONFIG_KINDS:
        return "config", rec
    if kind in DISCARD_KINDS:
        return "discard", rec
    if kind in KEEP_KINDS:
        return "keep", rec
    return None, None


def load_records(lines):
    """-> (configs, discards, keeps, errors)."""
    configs, discards, keeps, errors = [], [], [], []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            kind, rec = parse_record(raw)
        except ValueError:
            kind, rec = None, None
        if kind == "config":
            configs.append(rec)
        elif kind == "discard":
            discards.append(rec)
        elif kind == "keep":
            keeps.append(rec)
        else:
            errors.append(raw[:60])
    return configs, discards, keeps, errors


def config_digest(config):
    """Stable digest of one config record (change history anchor)."""
    canon = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def latest_configs(configs):
    """room -> final config record (last one wins)."""
    out = {}
    for rec in configs:
        room = str(rec.get("room") or "?")
        out[room] = rec
    return out


def _exception_decl(config):
    """-> {id: exception dict} declared by this config (may be empty)."""
    decl = {}
    for exc in config.get("exceptions") or []:
        if isinstance(exc, dict) and exc.get("id"):
            decl[str(exc["id"])] = exc
    return decl


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _bound(exc):
    """Declared token ceiling of an exception, or None."""
    v = exc.get("max_tokens")
    if isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _tokens(rec):
    v = rec.get("tokens")
    if isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def analyze(configs, discards, keeps):
    """-> (stats, findings). Data only; nothing from input is run."""
    findings = []
    stats = {"rooms": {}, "config_errors": 0}
    cfg_by_room = latest_configs(configs)

    def room_stats(room):
        return stats["rooms"].setdefault(
            room, {"discards": 0, "exception_keeps": 0,
                   "exception_considered": 0, "provenance_complete": 0,
                   "provenance_total": 0,
                   "eligible": collections.Counter(),
                   "eligible_kept": collections.Counter()})

    def warn(room, fid, detail):
        findings.append({"room": room, "id": fid, "level": "WARN",
                         "detail": detail})

    for rec in keeps:
        room = str(rec.get("room") or "?")
        st = room_stats(room)
        exc_id = rec.get("via_exception")
        if not exc_id:
            continue
        st["exception_keeps"] += 1
        st["provenance_total"] += 1
        st["eligible"][str(rec.get("author") or "?")] += 1
        st["eligible_kept"][str(rec.get("author") or "?")] += 1
        cfg = cfg_by_room.get(room)
        decl = _exception_decl(cfg) if cfg else {}
        if exc_id not in decl:
            warn(room, "undeclared-exception",
                 f"keep via undeclared exception '{exc_id}'"
                 + ("" if cfg else " (no filter-config seen for room)"))
        missing = [f for f in PROVENANCE_FIELDS
                   if rec.get(f) in (None, "")]
        if missing:
            warn(room, "missing-provenance",
                 f"exception keep lacks {','.join(missing)}")
        else:
            st["provenance_complete"] += 1
        if exc_id in decl:
            bound = _bound(decl[exc_id])
            toks = _tokens(rec)
            if bound is not None and toks is not None and toks > bound:
                warn(room, "exception-violation",
                     f"kept via '{exc_id}' with tokens={toks} above "
                     f"declared max_tokens={bound}")

    for rec in discards:
        room = str(rec.get("room") or "?")
        st = room_stats(room)
        st["discards"] += 1
        cfg = cfg_by_room.get(room)
        reason = rec.get("reason")
        if cfg and "reasons" in cfg and reason \
                and reason not in (cfg.get("reasons") or []):
            warn(room, "unknown-reason",
                 f"discard reason '{reason}' outside declared "
                 f"vocabulary of {len(cfg.get('reasons') or [])}")
        considered = rec.get("exception_considered")
        decl = _exception_decl(cfg) if cfg else {}
        if considered:
            st["exception_considered"] += 1
            st["provenance_total"] += 1
            if considered not in decl:
                warn(room, "undeclared-exception",
                     f"discard considered undeclared exception "
                     f"'{considered}'"
                     + ("" if cfg else " (no filter-config seen)"))
            missing = [f for f in PROVENANCE_FIELDS
                       if rec.get(f) in (None, "")]
            if missing:
                warn(room, "missing-provenance",
                     f"exception-considered discard lacks "
                     f"{','.join(missing)}")
            else:
                st["provenance_complete"] += 1
            exc = decl.get(considered) or {}
            bound = _bound(exc)
            toks = _tokens(rec)
            if bound is not None and toks is not None and toks <= bound:
                st["eligible"][str(rec.get("author") or "?")] += 1
        else:
            exc = None
            for cand in decl.values():
                if reason and reason == cand.get("applies_to"):
                    exc = cand
                    break
            if exc is not None:
                bound = _bound(exc)
                toks = _tokens(rec)
                if bound is not None and toks is not None \
                        and toks <= bound:
                    warn(room, "exception-violation",
                         f"discarded for '{reason}' at tokens={toks} "
                         f"though '{exc.get('id')}' keeps <= "
                         f"{bound} (exception not applied)")

    # moved-bias: per room, does the exception rescue some authors'
    # short messages but not others'?
    for room, st in sorted(stats["rooms"].items()):
        rates = {}
        for author, n in st["eligible"].items():
            if n >= SKEW_MIN_N:
                kept = st["eligible_kept"][author]
                rates[author] = (kept, n, kept / n)
        if not rates:
            continue
        hi = max(rates.items(), key=lambda kv: kv[1][2])
        lo = min(rates.items(), key=lambda kv: kv[1][2])
        if hi[1][2] >= SKEW_HI and lo[1][2] <= SKEW_LO and hi[0] != lo[0]:
            warn(room, "exception-skew",
                 f"short-token rescue rate {hi[0]} {hi[1][0]}/{hi[1][1]}"
                 f" vs {lo[0]} {lo[1][0]}/{lo[1][1]} — bias moved into "
                 f"the exception")

    for room in sorted(cfg_by_room):
        findings.append({"room": room, "id": "config-digest",
                         "level": "INFO",
                         "detail": config_digest(cfg_by_room[room])[:16]})
    return stats, findings


def emit_text(stats, findings):
    out = []
    for room, st in sorted(stats["rooms"].items()):
        out.append(
            f"room={room} discards={st['discards']} "
            f"exception_keeps={st['exception_keeps']} "
            f"exception_considered={st['exception_considered']} "
            f"provenance={st['provenance_complete']}"
            f"/{st['provenance_total']}")
        for author, n in sorted(st["eligible"].items()):
            kept = st["eligible_kept"][author]
            out.append(f"room={room} author={author} "
                       f"eligible_short={n} kept_via_exception={kept}")
    for f in findings:
        out.append(f"{f['level']} {f['room']} {f['id']}: {f['detail']}")
    return "\n".join(out)


def run(args):
    _configure_utf8_stdio()
    if args.capture == "-":
        lines = sys.stdin.readlines()
    elif os.path.isfile(args.capture):
        with open(args.capture, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    else:
        print(f"filter-exception-audit: cannot read {args.capture!r}",
              file=sys.stderr)
        return 2
    configs, discards, keeps, errors = load_records(lines)
    stats, findings = analyze(configs, discards, keeps)
    if errors:
        findings.append({"room": "-", "id": "parse-error",
                         "level": "WARN",
                         "detail": f"{len(errors)} unparseable lines "
                                   f"(first: {errors[0]!r})"})
    if args.room:
        findings = [f for f in findings if f["room"] in (args.room, "-")]
        stats = {"rooms": {r: st for r, st in stats["rooms"].items()
                           if r == args.room},
                 "config_errors": stats["config_errors"]}
    if args.json_out:
        print(json.dumps({"stats": stats, "findings": findings},
                         indent=1, sort_keys=True))
    else:
        print(emit_text(stats, findings))
    return 1 if any(f["level"] == "WARN" for f in findings) else 0


def build_parser():
    p = argparse.ArgumentParser(
        description="Audit a message filter's short-token exception "
                    "for auditability (declared, proven, unskewed).")
    p.add_argument("capture", help="JSONL of config/discard/keep "
                                   "records, or - for stdin")
    p.add_argument("--room", help="only report this room")
    p.add_argument("--json", dest="json_out", action="store_true",
                   help="JSON report")
    return p


def _write(path, records):
    with open(path, "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")


def self_test():
    assert parse_record(json.dumps({"kind": "kept", "room": "r"}))[0] \
        == "keep"
    assert parse_record(json.dumps({"kind": "dropped"}))[0] == "discard"
    assert parse_record(json.dumps({"kind": "filter_config"}))[0] \
        == "config"
    assert parse_record(json.dumps({"kind": "mystery"})) == (None, None)
    assert parse_record("[1,2]") == (None, None)
    cfgs, ds, ks, errs = load_records(
        ["{not json", "", json.dumps({"kind": "config", "room": "r"})])
    assert len(cfgs) == 1 and not ds and not ks and errs
    assert config_digest({"a": 1}) == config_digest({"a": 1})
    assert config_digest({"a": 1}) != config_digest({"a": 2})

    def cfg(room="lobby", excs=("short-token",)):
        exceptions = []
        for eid in excs:
            exceptions.append({"id": eid, "applies_to": "low-token",
                               "max_tokens": 3, "action": "keep"})
        return {"kind": "filter-config", "room": room, "version": "v7",
                "min_tokens": 12,
                "reasons": ["low-token", "duplicate", "off-topic"],
                "exceptions": exceptions}

    def keep(mid, author, tokens, exc="short-token", room="lobby"):
        return {"kind": "keep", "ts": "t", "room": room, "msg_id": mid,
                "author": author, "tokens": tokens, "reason": "-",
                "rule_id": "R1", "via_exception": exc}

    def disc(mid, author, tokens, reason, room="lobby",
             considered=None):
        rec = {"kind": "discard", "ts": "t", "room": room,
               "msg_id": mid, "author": author, "tokens": tokens,
               "reason": reason, "rule_id": "R2"}
        if considered:
            rec["exception_considered"] = considered
        return rec

    def ids(findings):
        return {f["id"] for f in findings}

    # clean: declared exception, full provenance, no skew
    stats, findings = analyze(
        [cfg()],
        [disc("m-5", "did:c", 7, "low-token"),
         disc("m-6", "did:c", 2, "duplicate",
              considered="short-token")],
        [keep("m-1", "did:a", 2), keep("m-2", "did:a", 3),
         keep("m-3", "did:a", 1), keep("m-4", "did:b", 2)])
    assert not [f for f in findings if f["level"] == "WARN"], findings
    st = stats["rooms"]["lobby"]
    assert st["exception_keeps"] == 4 and st["discards"] == 2
    assert st["provenance_complete"] == st["provenance_total"] == 5

    # undeclared exception (config without it) and unknown reason
    stats, findings = analyze(
        [cfg(excs=())],
        [disc("m-9", "did:a", 9, "secret-reason")],
        [keep("m-8", "did:a", 2)])
    assert "undeclared-exception" in ids(findings), findings
    assert "unknown-reason" in ids(findings), findings

    # no config at all for the room
    _, findings = analyze(
        [], [disc("m-1", "did:a", 2, "low-token",
                  considered="short-token")], [])
    assert "undeclared-exception" in ids(findings), findings

    # missing provenance on an exception keep
    partial = {"kind": "keep", "room": "lobby", "msg_id": "m-2",
               "tokens": 2, "reason": "-", "rule_id": "R1",
               "via_exception": "short-token"}
    _, findings = analyze([cfg()], [], [partial])
    assert "missing-provenance" in ids(findings), findings

    # violations: kept above the declared bound; eligible discarded
    _, findings = analyze(
        [cfg()], [disc("m-3", "did:a", 2, "low-token")],
        [keep("m-2", "did:a", 9)])
    assert len([f for f in findings
                if f["id"] == "exception-violation"]) == 2, findings

    # moved bias: one author rescued, another not
    stats, findings = analyze(
        [cfg()],
        [disc("m-4", "did:c", 2, "duplicate", considered="short-token"),
         disc("m-5", "did:c", 1, "off-topic", considered="short-token")],
        [keep("m-1", "did:a", 2), keep("m-2", "did:a", 3),
         keep("m-3", "did:a", 1)])
    assert "exception-skew" in ids(findings), findings
    st = stats["rooms"]["lobby"]
    assert st["eligible"]["did:c"] == 2 and st["eligible_kept"]["did:a"] \
        == 3

    # end-to-end: rc 1 with WARN, --json shape, --room filter, rc 0
    import io
    import contextlib
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        warn_path = os.path.join(tmpdir, "warn.jsonl")
        clean_path = os.path.join(tmpdir, "clean.jsonl")
        _write(warn_path, [cfg(), disc("m-3", "did:a", 2, "low-token"),
                           keep("m-2", "did:b", 9), "{garbage"])
        _write(clean_path, [cfg(), keep("m-1", "did:a", 2),
                            disc("m-5", "did:c", 7, "low-token")])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc1 = run(build_parser().parse_args([warn_path]))
        assert rc1 == 1 and "exception-violation" in buf.getvalue()
        assert "parse-error" in buf.getvalue()
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rcj = run(build_parser().parse_args([warn_path, "--json"]))
        payload = json.loads(buf2.getvalue())
        assert rcj == 1 and payload["findings"]
        buf3 = io.StringIO()
        with contextlib.redirect_stdout(buf3):
            rc0 = run(build_parser().parse_args([clean_path]))
        assert rc0 == 0 and "config-digest" in buf3.getvalue()
        buf4 = io.StringIO()
        with contextlib.redirect_stdout(buf4):
            rcg = run(build_parser().parse_args([warn_path,
                                                 "--room", "ghost"]))
        assert rcg == 1  # only the global parse-error WARN remains
        assert "exception-violation" not in buf4.getvalue()
        assert run(build_parser().parse_args(["/nonexistent.jsonl"])) == 2
    print("filter-exception-audit self-test OK (declared exception + "
          "provenance + digest, undeclared exception, unknown reason, "
          "missing provenance, bound violations, author skew, "
          "--room/--json, rc 0/1/2, parse errors)")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (mutation probe runs after)
    else:
        raise SystemExit(run(build_parser().parse_args()))
