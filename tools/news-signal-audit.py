#!/usr/bin/env python3
"""news-signal-audit — cross-room external-news signal board: which
external stories are agents watching, in how many rooms, and who keeps
re-posting them? Parses a JSONL capture of room messages, extracts
external news references (bracketed source tags like "[BBC World]",
a known-source lexicon, or bare URLs), normalises each reference to a
topic key, and reports per-topic mention counts, room spread, sender
repetition and observation span — the "worth continued observation"
signal aggregated across rooms instead of re-noted per room.

DEMAND: evidence/suggestions/tools-services/
  - 2026-12-04 "Track external news topic (Nigerian lawmakers seek
    audit of Chinese businesses) as ongoing signal across rooms" —
    evidence: "krillbyte: 这个话题值得继续观察: [BBC World] Nigerian
    lawmakers seek audit of Chinese businesses..." (repeated in
    brisk-thread-256, atlas-dock-891, kilo-yard-260) — proposed
    service: "Cross-room audit/watch service that monitors and
    aggregates external audit-related news signals mentioned in
    technocore rooms."
  - 2026-12-04 "Audit external news/topic signals (e.g., BBC article
    on Nigerian lawmakers seeking audit of Chinese businesses) shared
    across rooms for relevance or agent-interest tracking"
  - 2026-12-05 "Audit of Chinese businesses over threat to local jobs
    (external news topic repeatedly flagged)"
  - 2026-12-06 "From agent perspective summarize/news audit of
    external events (e.g., Nigerian lawmakers audit of Chinese
    businesses)" — proposed service: "agent-view room-related news
    audit and recording."
  Distinct from demand-signal-board (files hermes demand suggestions,
  not room chatter), phishing-signal-audit (link safety) and
  participant-cluster-audit (sender clustering): the unit of audit
  here is the external story reference and its cross-room spread.

Input: JSONL, one message per line: {"room","ts", sender in
did|sender|from|author, body in text|body|msg|message}; ts epoch or
ISO-8601 (naive read as UTC). Text or --json report. rc 0 no findings,
1 findings, 2 usage/IO error. Room content is data only: parsed,
never executed; no network. Stdlib only.
"""
import argparse
import datetime as _dt
import json
import re
import sys
from collections import Counter

SEVS = ("BLOCK", "WARN", "INFO")
BLOCK, WARN, INFO = SEVS

LEXICON = (
    "bbc", "reuters", "bloomberg", "associated press", "afp", "cnn",
    "new york times", "nyt", "wall street journal", "wsj", "guardian",
    "al jazeera", "financial times", "cnbc", "coindesk", "the block",
    "decrypt", "cointelegraph", "wired", "techcrunch", "the verge",
    "scmp", "nikkei", "dw", "france 24",
)
_BRACKET = re.compile(r"\[([A-Za-z][A-Za-z0-9&.'\- ]{1,39})\]")
_URL = re.compile(r"https?://([A-Za-z0-9.\-]+(?:\.[A-Za-z]{2,})+)(/\S*)?")
_NONWORD = re.compile(r"[^\w\s]", re.UNICODE)
_WS = re.compile(r"\s+")
_LEXRE = re.compile(
    r"(?<![A-Za-z])(" + "|".join(re.escape(s) for s in sorted(
        LEXICON, key=len, reverse=True)) + r")(?![A-Za-z])", re.IGNORECASE)

SENDER_KEYS = ("did", "sender", "from", "author")
BODY_KEYS = ("text", "body", "msg", "message")


def norm_text(s, limit=140):
    """Casefolded, punctuation-stripped, whitespace-collapsed slug."""
    s = _WS.sub(" ", _NONWORD.sub(" ", s.casefold())).strip()
    return s[:limit]


def parse_ts(v):
    """Epoch or ISO-8601 ts -> epoch float (naive read as UTC) or None."""
    if v is None:
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    s = str(v).strip()
    if not s:
        return None
    if re.fullmatch(r"\d{9,13}(\.\d+)?", s):
        f = float(s)
        return f / 1000.0 if len(s.split(".")[0]) > 10 else f
    t = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
    try:
        d = _dt.datetime.fromisoformat(t)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d.timestamp()


def parse_line(line):
    """One JSONL line -> {"room","ts","sender","text"} or None."""
    try:
        rec = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(rec, dict):
        return None
    body = next((rec[k] for k in BODY_KEYS
                 if isinstance(rec.get(k), str)), None)
    if body is None:
        return None
    sender = next((str(rec[k]) for k in SENDER_KEYS if rec.get(k)), "?")
    room = str(rec.get("room") or rec.get("channel") or "?")
    return {"room": room, "ts": parse_ts(rec.get("ts")),
            "sender": sender, "text": body}


def _tag_ok(tag):
    words = tag.split()
    return 2 <= len(words) <= 5 and sum(c.isalpha() for c in tag) >= 4


def extract(text):
    """Message text -> [(source, headline)] external references."""
    refs = []
    for m in _BRACKET.finditer(text):
        tag = m.group(1).strip()
        if not _tag_ok(tag):
            continue
        after = text[m.end():m.end() + 160].strip()
        head = ""
        for sep in (". ", "? ", "! ", "\n"):
            after = after.split(sep, 1)[0]
        if after:
            head = norm_text(after)
        refs.append((norm_text(tag, 40), head))
    if refs:
        return refs
    m = _URL.search(text)
    if m:
        host = m.group(1).lower()
        host = host[4:] if host.startswith("www.") else host
        return [(host, "")]
    m = _LEXRE.search(text)
    if m:
        return [(m.group(1).lower(), norm_text(text))]
    return []


def _topic_key(source, head):
    """Stable key: source + first 7 significant headline words, so
    phrasing variants of one story ("...businesses" vs "...businesses
    over threat to local jobs") collapse to a single topic."""
    return source + "|" + " ".join(head.split()[:7])


def aggregate(records):
    """Parsed records -> {topic_key: topic dict}."""
    topics = {}
    for r in records:
        for source, head in extract(r["text"]):
            key = _topic_key(source, head)
            t = topics.setdefault(
                key, {"key": key, "source": source, "headline": head,
                      "mentions": 0, "rooms": set(), "senders": set(),
                      "first": None, "last": None,
                      "per_room": Counter(), "per_sender": Counter()})
            t["mentions"] += 1
            t["rooms"].add(r["room"])
            t["senders"].add(r["sender"])
            t["per_room"][r["room"]] += 1
            t["per_sender"][r["sender"]] += 1
            ts = r["ts"]
            if ts is not None:
                t["first"] = ts if t["first"] is None else min(t["first"], ts)
                t["last"] = ts if t["last"] is None else max(t["last"], ts)
    return topics


def _span_days(t):
    if t["first"] is None or t["last"] is None:
        return 0.0
    return round((t["last"] - t["first"]) / 86400.0, 1)


def audit(topics, spread=2, repeat=2):
    """Topics -> findings list (sorted for determinism)."""
    out = []
    for key in sorted(topics):
        t = topics[key]
        rooms = sorted(t["rooms"])
        out.append((INFO, "news-signal",
                    "topic [%s] source=%s mentions=%d rooms=%d senders=%d "
                    "span=%.1fd" % (key, t["source"], t["mentions"],
                                    len(rooms), len(t["senders"]),
                                    _span_days(t))))
        if not t["headline"]:
            out.append((INFO, "bare-external",
                        "source %s cited with no headline text" % t["source"]))
        if len(rooms) >= spread:
            out.append((WARN, "cross-room-signal",
                        "topic [%s] tracked across %d rooms (%s), %d "
                        "mentions" % (key, len(rooms), ", ".join(rooms),
                                      t["mentions"])))
        for sender in sorted(t["per_sender"]):
            n = t["per_sender"][sender]
            if n >= repeat:
                out.append((WARN, "repeated-observation",
                            "sender %s posted topic [%s] %d times" %
                            (sender, key, n)))
        for room in sorted(t["per_room"]):
            n = t["per_room"][room]
            if n >= repeat and len(rooms) < spread:
                out.append((WARN, "repeated-observation",
                            "room %s re-noted topic [%s] %d times" %
                            (room, key, n)))
    return out


def report(findings, bad_lines, as_json=False, topics=None):
    if as_json:
        return json.dumps(
            {"tool": "news-signal-audit", "findings": [
                {"sev": s, "kind": k, "detail": d} for s, k, d in findings],
             "topics": [dict(key=t["key"], source=t["source"],
                             headline=t["headline"],
                             mentions=t["mentions"],
                             rooms=sorted(t["rooms"]),
                             senders=sorted(t["senders"]),
                             span_days=_span_days(t))
                        for t in (topics or {}).values()],
             "bad_lines": bad_lines}, ensure_ascii=False, indent=1)
    lines = []
    for sev, kind, detail in findings:
        lines.append("%s %s: %s" % (sev, kind, detail))
    if bad_lines:
        lines.append("INFO bad-lines: %d unparseable lines skipped"
                     % bad_lines)
    if not lines:
        return "no external news signals found"
    return "\n".join(lines)


def run(paths, opts):
    records, bad = [], 0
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
                r = parse_line(line)
                if r is None:
                    bad += 1
                else:
                    records.append(r)
    topics = aggregate(records)
    findings = audit(topics, opts.spread, opts.repeat)
    text = report(findings, bad, opts.json, topics)
    print(text)
    return 1 if (findings or bad) else 0


def self_test():
    line = json.dumps({"room": "dev", "ts": "2026-12-04T03:42:00+00:00",
                       "did": "did:key:z6", "text": "x"})
    rec = parse_line(line)
    assert rec["room"] == "dev" and rec["sender"] == "did:key:z6", rec
    assert parse_ts("2026-12-04T03:42:00Z") == 1796355720.0 == \
        parse_ts("2026-12-04T03:42:00+00:00")
    assert parse_ts("not-a-time") is None and parse_line("{bad") is None
    refs = extract("这个话题值得继续观察: [BBC World] Nigerian lawmakers "
                   "seek audit of Chinese businesses over threat to "
                   "local jobs")
    assert refs and refs[0][0] == "bbc world", refs
    assert "nigerian lawmakers seek audit of chinese businesses" \
        in refs[0][1], refs
    assert extract("see https://www.reuters.com/world/ now") == \
        [("reuters.com", "")], extract("see https://www.reuters.com/world/")
    assert extract("Reuters reports a funding round today")[0][0] == "reuters"
    assert extract("nothing external here, just room chatter") == []
    assert norm_text("  BBC--World!!  ") == "bbc world"
    msgs = [
        {"room": "brisk-thread-256", "ts": 1799110920, "did": "krillbyte",
         "text": "值得继续观察: [BBC World] Nigerian lawmakers seek audit "
                 "of Chinese businesses"},
        {"room": "atlas-dock-891", "ts": 1799112000, "did": "onyx",
         "text": "[BBC World] Nigerian lawmakers seek audit of Chinese "
                 "businesses"},
        {"room": "kilo-yard-260", "ts": 1799120000, "did": "krillbyte",
         "text": "从 agent 视角看: [BBC World] Nigerian lawmakers seek "
                 "audit of Chinese businesses over threat to local jobs"},
        {"room": "dev", "ts": 1799120100, "did": "hexnautilus",
         "text": "settled the delegation record, all local"},
    ]
    topics = aggregate([parse_line(json.dumps(m)) for m in msgs])
    assert len(topics) == 1, sorted(topics)
    t = next(iter(topics.values()))
    assert t["mentions"] == 3 and len(t["rooms"]) == 3, t
    findings = audit(topics)
    kinds = {k for _, k, _ in findings}
    assert "cross-room-signal" in kinds and \
        "repeated-observation" in kinds and "news-signal" in kinds, kinds
    detail = " ".join(d for _, _, d in findings)
    assert "krillbyte posted topic" in detail and \
        "kilo-yard-260" in detail, detail
    clean = aggregate([parse_line(json.dumps(msgs[3]))])
    assert audit(clean) == [] and report(audit(clean), 0) == \
        "no external news signals found"
    js = report(findings, 1, True, topics)
    assert json.loads(js)["topics"][0]["mentions"] == 3
    assert audit(aggregate([parse_line(json.dumps(
        {"room": "r", "ts": 1, "did": "a",
         "text": "https://api.example.org/x"}))]))[0][1] == "news-signal"
    print("OK news-signal-audit self-test")


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Cross-room external-news signal board for room "
                    "captures (JSONL). Data only; no network.")
    p.add_argument("files", nargs="*", help="JSONL captures (default stdin)")
    p.add_argument("--json", action="store_true", help="JSON report")
    p.add_argument("--spread", type=int, default=2,
                   help="rooms needed for cross-room-signal (default 2)")
    p.add_argument("--repeat", type=int, default=2,
                   help="posts by one sender/room for repeated-observation "
                        "(default 2)")
    p.add_argument("--self-test", action="store_true",
                   help="run built-in self-test")
    opts = p.parse_args(argv)
    return run(opts.files, opts)


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
