#!/usr/bin/env python3
"""participant-cluster-audit — unique-participant estimation for room
audits: cluster room senders by message-similarity so that templated
check-in lines and one-participant-many-DID setups do not overstate a
room's true unique participant count.

DEMAND: evidence/suggestions/tools-services/2026-12-03.md
  - request: "Audit tool should support clustering messages by
    similarity to avoid DID overstatement from templated check-in
    lines" — evidence: "the repeated closing line looks templated, so
    DID count may overstate unique participants. You're auditing the
    room, you'd want to cluster by message similarity, tim[ing]" —
    proposed service: "Add message-similarity clustering and
    unique-participant estimation to hermes-tools room audit reports."
    Refiled five more times on 2026-12-04 ("Cluster room audit
    messages by similarity to avoid overstating unique participants
    from templated closing lines") — nine samples across two days,
    the strongest recurring room-audit ask in the 2026-12 pool.
    room-dedup collapses duplicate messages at the message level;
    crossroom-identity-audit tracks alias/did ownership conflicts.
    Neither clusters senders by message similarity nor reports an
    adjusted unique-participant count.

Model: raw DID count overstates unique participants through two
reported mechanisms — echo DIDs (senders whose messages are almost
entirely lines that other DIDs also post: the templated check-in
pattern; they add DIDs without adding a distinguishable participant),
and profile merges (senders whose unique non-templated content is
near-identical at the shingle level: paraphrase twins, one participant
behind several identities).
adjusted = raw - echo_DIDs - merges.

Input: one JSONL room export (or stdin), one record per line:
  {"ts": t?, "did": "did:key:z...", "alias"?: s, "text": "message body"}
  flexible keys: did|sender|from|author|text|body|msg|message;
  Room content is data only: json/regex parsing, nothing is run,
  no network calls. rc 0 no findings / 1 findings / 2 usage or IO error.
"""
import argparse
import itertools
import json
import re
import sys

SEVS = ("BLOCK", "WARN", "INFO")
BLOCK, WARN, INFO = SEVS

MERGE_SIM = 0.75      # profile shingle-jaccard at/above this merges DIDs
MIN_OVERLAP = 3      # ... with at least this many shared shingles
SHINGLE_K = 3        # word n-gram width
TEMPLATED_SENDERS_WARN = 3  # cross-sender line from this many DIDs -> WARN
ECHO_FRAC = 0.9      # DID with >=90% of msgs on templated lines = echo
OVERSTATE_WARN = 0.8   # adjusted/raw at/below this -> WARN
OVERSTATE_BLOCK = 0.5  # ... at/below this -> BLOCK
MIN_DIDS = 3         # overstatement ratio only judged above this size

DID_KEYS = ("did", "sender", "from", "author", "who")
TEXT_KEYS = ("text", "body", "msg", "message", "content")

_ISO = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d\d(?:\.\d+)?)?"
                  r"(?:Z|[+-]\d\d:?\d\d)?")
_DID = re.compile(r"did:\w+:[A-Za-z0-9]{8,}")
_HEX = re.compile(r"0x[0-9a-fA-F]{4,}")
_URL = re.compile(r"https?://\S+")
_NUM = re.compile(r"\d+(?:[.,]\d+)*")
_WS = re.compile(r"\s+")


def _pick(rec, keys):
    """First present key's value, else None."""
    for k in keys:
        v = rec.get(k)
        if v is not None:
            return v
    return None


def normalize(text):
    """Message body with volatile payload tokens masked and case/space
    folded, so canned check-ins that differ only in payload compare
    equal. Output is lowercase, single-spaced."""
    t = str(text)
    t = _URL.sub("<url>", t)
    t = _ISO.sub("<ts>", t)
    t = _DID.sub("<did>", t)
    t = _HEX.sub("<hex>", t)
    t = _NUM.sub("<num>", t)
    return _WS.sub(" ", t).strip().lower()


def shingles(text, k=SHINGLE_K):
    """Set of word k-grams; bodies shorter than k yield the whole body
    as one shingle."""
    words = text.split()
    if len(words) < k:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + k]) for i in range(len(words) - k + 1)}


def load_jsonl(path):
    """path -> (records, bad): dict-per-line, junk counted, never fatal.
    '-' reads stdin."""
    records, bad = [], 0
    if path == "-":
        lines = sys.stdin.readlines()
    else:
        with open(path, "r", errors="replace", encoding="utf-8") as fh:
            lines = fh.readlines()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if isinstance(rec, dict):
            records.append(rec)
        else:
            bad += 1
    return records, bad


def sender_stats(records):
    """records -> (senders, skipped). senders maps did -> stats dict
    with message count and body -> count."""
    senders, skipped = {}, 0
    for rec in records:
        did = _pick(rec, DID_KEYS)
        text = _pick(rec, TEXT_KEYS)
        if not isinstance(did, str) or not did.strip() or text is None:
            skipped += 1
            continue
        did = did.strip()
        st = senders.setdefault(did, {"msgs": 0, "bodies": {}})
        st["msgs"] += 1
        body = normalize(text)
        st["bodies"][body] = st["bodies"].get(body, 0) + 1
    return senders, skipped


def templated_bodies(senders):
    """senders -> {body: {"senders": [...], "msgs": n}} for every
    normalized body posted by two or more distinct DIDs."""
    out = {}
    for did in sorted(senders):
        for body, n in sorted(senders[did]["bodies"].items()):
            slot = out.setdefault(body, {"senders": [], "msgs": 0})
            slot["senders"].append(did)
            slot["msgs"] += n
    return {b: s for b, s in out.items() if len(s["senders"]) >= 2}


def unique_profiles(senders, templated):
    """senders -> {did: shingles over bodies NOT posted by any other
    DID} — the content that distinguishes a sender's identity. Echo
    senders (every message templated) get an empty set."""
    out = {}
    for did in sorted(senders):
        prof = set()
        for body in senders[did]["bodies"]:
            if body not in templated:
                prof |= shingles(body)
        out[did] = prof
    return out


def echo_dids(senders, templated, echo_frac=ECHO_FRAC):
    """DIDs whose messages are almost entirely cross-sender templated
    lines -> sorted list."""
    out = []
    for did in sorted(senders):
        st = senders[did]
        on_t = sum(n for b, n in st["bodies"].items() if b in templated)
        if st["msgs"] and on_t / st["msgs"] >= echo_frac:
            out.append(did)
    return out


def _find(parent, x):
    """Union-find root with path compression."""
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x


def cluster_senders(profiles, merge_sim=MERGE_SIM,
                    min_overlap=MIN_OVERLAP):
    """Single-linkage clustering by shingle-profile jaccard; -> [(members,
    max pairwise sim)] per cluster, ordered by first member."""
    dids = sorted(profiles)
    parent = {d: d for d in dids}
    sim = {}
    for a, b in itertools.combinations(dids, 2):
        inter = len(profiles[a] & profiles[b])
        if inter < min_overlap:
            continue
        s = inter / len(profiles[a] | profiles[b])
        if s >= merge_sim:
            sim[(a, b)] = s
            ra, rb = _find(parent, a), _find(parent, b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)
    groups = {}
    for d in dids:
        groups.setdefault(_find(parent, d), []).append(d)
    clusters = []
    for root in sorted(groups):
        members = sorted(groups[root])
        ms = max((sim.get((x, y), 0.0)
                  for x, y in itertools.combinations(members, 2)),
                 default=0.0)
        clusters.append((members, ms))
    return clusters


def _f(sev, kind, origin, detail):
    """Uniform finding dict."""
    return {"severity": sev, "kind": kind, "origin": origin,
            "detail": detail}


def _key(f):
    """Deterministic display order: severity, kind, origin, detail."""
    return (SEVS.index(f["severity"]), f["kind"], str(f["origin"]),
            f["detail"])


def audit(path):
    """Run every check over the capture at path -> (findings, stats)."""
    records, bad = load_jsonl(path)
    senders, skipped = sender_stats(records)
    templated = templated_bodies(senders)
    profiles = unique_profiles(senders, templated)
    echoes = echo_dids(senders, templated)
    clusters = cluster_senders(profiles)

    raw = len(senders)
    merges = sum(len(m) - 1 for m, _ in clusters if len(m) > 1)
    adjusted = raw - len(echoes) - merges
    ratio = round(adjusted / raw, 4) if raw else 1.0
    msgs = sum(st["msgs"] for st in senders.values())
    nclusters = sum(1 for m, _ in clusters if len(m) > 1)

    findings = []
    for members, ms in clusters:
        if len(members) > 1:
            findings.append(_f(
                WARN, "did-merge", ", ".join(members)[:70],
                "%d DIDs with unique-content profile similarity %.2f "
                "(>= %g): same participant suspected behind %d identities"
                % (len(members), ms, MERGE_SIM, len(members))))
    for body in sorted(templated):
        snd = len(templated[body]["senders"])
        findings.append(_f(
            WARN if snd >= TEMPLATED_SENDERS_WARN else INFO,
            "templated-line", body[:60],
            "%d sender(s) posted this templated line %d time(s): "
            "inflates the DID count without adding participants"
            % (snd, templated[body]["msgs"])))
    if echoes:
        shown = ", ".join(echoes[:5]) + (", ..." if len(echoes) > 5 else "")
        findings.append(_f(
            INFO, "echo-did", "room",
            "%d DID(s) post almost only cross-sender templated lines "
            "(counted out of participants): %s" % (len(echoes), shown)))
    if raw >= MIN_DIDS and ratio <= OVERSTATE_WARN:
        findings.append(_f(
            BLOCK if ratio <= OVERSTATE_BLOCK else WARN,
            "overstatement", "room",
            "raw %d DID(s) -> adjusted %d unique participant(s), "
            "ratio %.2f: %d merge(s) in %d cluster(s), %d echo DID(s)"
            % (raw, adjusted, ratio, merges, nclusters, len(echoes))))
    if bad:
        findings.append(_f(INFO, "bad-lines", "input",
                           "%d malformed line(s) ignored" % bad))
    if skipped:
        findings.append(_f(INFO, "skipped-records", "input",
                            "%d record(s) without did/text ignored"
                            % skipped))

    stats = {"raw": raw, "adjusted": adjusted, "ratio": ratio,
             "merges": merges, "clusters": nclusters,
             "echo_dids": len(echoes), "templated_lines": len(templated),
             "msgs": msgs, "bad": bad, "skipped": skipped}
    return sorted(findings, key=_key), stats


def report(findings, stats, as_json=False):
    """Render findings + stats; -> string (JSON when asked)."""
    if as_json:
        return json.dumps({"findings": findings, "stats": stats},
                          indent=1, ensure_ascii=False)
    out = ["participant-cluster-audit: %d DID(s), adjusted %d unique "
           "participant(s) (ratio %.2f), %d message(s)"
           % (stats["raw"], stats["adjusted"], stats["ratio"],
              stats["msgs"])]
    if not findings:
        out.append("OK: no DID overstatement, templated-line clusters, "
                   "or profile merges")
    for f in findings:
        out.append("%s %s %s: %s" % (f["severity"], f["kind"],
                                     f["origin"], f["detail"]))
    return "\n".join(out)


def self_test():
    """Exercise every branch on fixture captures; print OK when done."""
    import io
    import os
    import tempfile
    from contextlib import redirect_stderr, redirect_stdout

    def fixture(rows):
        fh = tempfile.NamedTemporaryFile("w", suffix=".jsonl",
                                          delete=False, encoding="utf-8")
        for r in rows:
            fh.write((json.dumps(r) if isinstance(r, dict) else r) + "\n")
        fh.close()
        return fh.name

    tmp = []
    try:
        # normalize(): volatile payload masked, case/space folded
        m = normalize("Audit at 2026-12-03T05:52:00Z by did:key:z6MkAb3x9Q "
                      "paid 0xbeef42 tokens for 1,024 units; "
                      "see https://example.test/t/9")
        assert "<ts>" in m and "<did>" in m and "<hex>" in m, m
        assert "<num>" in m and "<url>" in m and "beef" not in m, m
        assert normalize("  NOISE   over   epochs  ") == "noise over epochs"

        # shingles(): word trigrams; short bodies whole
        assert shingles("a b c d", 3) == {"a b c", "b c d"}
        assert shingles("a b", 3) == {"a b"} and shingles("", 3) == set()

        # cluster_senders(): 8-element profiles sharing 7 merge
        prof_a = {"gram %d" % i for i in range(8)}
        prof_b = {"gram %d" % i for i in range(7)} | {"gram 99"}
        clusters = cluster_senders(
            {"did:1": prof_a, "did:2": prof_b,
             "did:3": {"xray yankee zulu", "yankee zulu willie",
                       "zulu willie victor"}})
        assert [len(m) for m, _ in clusters] == [2, 1], clusters
        assert clusters[0][0] == ["did:1", "did:2"], clusters

        # clean room: distinct senders, distinct content -> no findings
        clean = fixture([
            {"ts": 1, "did": "did:1", "text": "governance quorum holds"},
            {"ts": 2, "did": "did:2", "text": "release candidate passes"},
            {"ts": 3, "did": "did:3", "text": "farming rotation begins"},
        ])
        tmp.append(clean)
        findings, stats = audit(clean)
        assert findings == [] and stats["raw"] == stats["adjusted"] == 3, stats

        # paraphrase twins: 12-word texts differing in the last word
        head = ("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo")
        twins = fixture([
            {"did": "did:1", "text": head + " lima"},
            {"did": "did:2", "text": head + " oscar"},
            {"did": "did:3", "text": "totally different words appear here "
                                     "in this unique message line"},
        ])
        tmp.append(twins)
        findings, stats = audit(twins)
        codes = {(f["severity"], f["kind"]) for f in findings}
        assert (WARN, "did-merge") in codes and (WARN, "overstatement") in codes, codes
        assert stats["raw"] == 3 and stats["adjusted"] == 2, stats
        assert stats["merges"] == 1 and stats["echo_dids"] == 0, stats

        # sybil: 3 DIDs posting only shared canned lines -> echoes
        shared = ["alpha bravo charlie delta echo",
                  "foxtrot golf hotel india juliet",
                  "kilo lima mike november oscar"]
        rows = [{"ts": 9, "did": d, "text": t}
                for d in ("did:1", "did:2", "did:3") for t in shared]
        rows.append({"ts": 9, "did": "did:4",
                     "text": "papa quebec romeo sierra tango"})
        sybil = fixture(rows)
        tmp.append(sybil)
        findings, stats = audit(sybil)
        codes = {(f["severity"], f["kind"]) for f in findings}
        assert (BLOCK, "overstatement") in codes and (WARN, "templated-line") in codes, codes
        assert (INFO, "echo-did") in codes, codes
        assert stats["raw"] == 4 and stats["adjusted"] == 1, stats
        assert stats["echo_dids"] == 3 and stats["merges"] == 0, stats

        # templated closing lines: 5 senders x (unique + shared line)
        closing = ("auditing local state on this check, staying synced "
                   "for now")
        rows = []
        for d in ("did:a", "did:b", "did:c", "did:d", "did:e"):
            rows.append({"ts": 9, "did": d, "text": "offer %s stands" % d})
            rows.append({"ts": 9, "did": d, "text": closing})
        templ = fixture(rows)
        tmp.append(templ)
        findings, stats = audit(templ)
        kinds = {f["kind"] for f in findings}
        assert kinds == {"templated-line"}, kinds
        assert findings[0]["severity"] == WARN, findings[0]
        assert "auditing local state" in findings[0]["origin"], findings[0]
        assert stats["raw"] == stats["adjusted"] == 5 and stats["echo_dids"] == 0, stats

        # a DID posting ONLY the shared line is an echo
        rows.append({"ts": 9, "did": "did:f", "text": closing})
        templ_only = fixture(rows)
        tmp.append(templ_only)
        findings, stats = audit(templ_only)
        assert stats["raw"] == 6 and stats["adjusted"] == 5, stats
        assert stats["echo_dids"] == 1 and stats["merges"] == 0, stats
        assert {f["kind"] for f in findings} == {"templated-line",
                                                 "echo-did"}, findings

        # malformed lines counted, keyless records skipped, never fatal
        mix = fixture([{"did": "did:1", "text": "quoted line one stands"},
                       {"sender": "did:2", "body": "sender key also maps"},
                       {"nick": "only alias"}])
        tmp.append(mix)
        junk = fixture([json.dumps({"did": "did:1",
                                     "text": "quoted line one stands"}),
                        "this line is not json", "[1, 2, 3]"])
        tmp.append(junk)
        findings, stats = audit(junk)
        assert stats["bad"] == 2 and {f["kind"] for f in findings} == {"bad-lines"}, (stats, findings)
        findings, stats = audit(mix)
        assert stats["raw"] == 2 and stats["skipped"] == 1, stats
        assert [f["kind"] for f in findings] == ["skipped-records"], findings

        # empty capture -> clean
        empty = fixture([])
        tmp.append(empty)
        findings, stats = audit(empty)
        assert findings == [] and stats["raw"] == 0, (findings, stats)

        # report rendering round-trips; JSON parses
        txt = report([], {"raw": 3, "adjusted": 3, "ratio": 1.0, "msgs": 3})
        assert "OK: no DID overstatement" in txt
        f, s = audit(sybil)
        j = json.loads(report(f, s, as_json=True))
        assert j["stats"]["raw"] == 4, j
        assert all(set(x) == {"severity", "kind", "origin", "detail"}
                   for x in j["findings"]), j

        # CLI: findings -> rc 1, clean -> rc 0, missing file -> rc 2
        with redirect_stdout(io.StringIO()) as buf:
            rc = main([sybil])
        assert rc == 1, rc
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([clean])
        assert rc == 0 and "OK:" in buf.getvalue(), (rc, buf.getvalue())
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = main([os.path.join(tempfile.gettempdir(),
                                    "no-such-room.jsonl")])
        assert rc == 2 and "cannot read" in err.getvalue(), err.getvalue()
    finally:
        for p in tmp:
            try:
                os.unlink(p)
            except OSError:
                pass

    print("OK participant-cluster-audit self-test")


def main(argv=None):
    """CLI entry: 0 clean, 1 findings, 2 usage/IO."""
    ap = argparse.ArgumentParser(
        description="Unique-participant estimation for room audits: "
        "cluster senders by message similarity (JSONL capture).")
    ap.add_argument("file", nargs="?", default="-",
                    help="JSONL room capture (default stdin)")
    ap.add_argument("--json", action="store_true",
                    help="machine-readable report")
    ap.add_argument("--self-test", action="store_true",
                    help="run built-in self-test")
    args = ap.parse_args(argv)

    if args.self_test:
        self_test()
        return 0

    try:
        findings, stats = audit(args.file)
    except OSError as exc:
        print("cannot read %s: %s" % (args.file, exc), file=sys.stderr)
        return 2
    print(report(findings, stats, as_json=args.json))
    return 1 if findings else 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0
    else:
        raise SystemExit(main())
