#!/usr/bin/env python3
"""base64url-canonical-audit — offline audit of base64url tokens captured in
transit, detecting non-canonical encodings before they become malleability.

DEMAND: evidence/suggestions/tools-services/2026-09-08.md (09:35 run)
  - request: "Continuous background data-integrity verification for
    base64url-without-padding without locking" — evidence: "Auditing
    data integrity across base64url without padding without locking
    production tables" (10:52, 11:21) — proposed service:
    "Encoding-normalisation audit for base64url payloads in transit."
    This tool is the offline auditor half: it never touches the wire or
    the production tables; operators feed it captured token events and
    get the finding rows. Siblings concat-sig-malleability-audit
    (signature framing), constant-time-compare-audit (comparison
    timing) and snippet-audit (content lint) do not check encoding
    canonicality.

Why canonicality matters: a decoder that accepts both padded and
unpadded forms — or ignores the unused trailing bits of the final
symbol — lets two different token strings stand for the same payload.
Anything that signs, caches, or dedupes the raw string then splits into
two identities for one value. The audit pins one canonical form
(RFC 4648 §5, unpadded) and flags every deviation.

Input: one JSONL file, one token event per line:
  {"id": str, "src": str, "value": str}
  id   — record label used in findings
  src  — producer that emitted the token (drift attribution)
  value— the base64url token exactly as captured on the wire

Findings (rule hits, deterministic):
  alphabet-violation  BLOCK  a char outside the URL-safe alphabet
                             [A-Za-z0-9_-] appears in the token
  bad-length          BLOCK  token length % 4 == 1: no base64 symbol
                             string of that length can decode
  padded              WARN   token carries '=' padding; the canonical
                             in-transit form is unpadded
  non-canonical       BLOCK  canonical re-encode of the decoded bytes
                             differs from the captured token (covers
                             nonzero trailing bits and any other
                             decode/re-encode ambiguity)
  drift               WARN   the same payload bytes appear under two
                             different token strings in the corpus
                             (producers disagree on canonical form)
  malformed-record    WARN   line is not a JSON object with string
                             id/src/value fields

Exit: 0 clean, 1 findings present, 2 usage/IO error.
"""

import base64
import binascii
import json
import os
import re
import sys

ALPHABET_RE = re.compile(r"^[A-Za-z0-9_-]*$")
RULE_LEVEL = {
    "alphabet-violation": "BLOCK",
    "bad-length": "BLOCK",
    "non-canonical": "BLOCK",
    "padded": "WARN",
    "drift": "WARN",
    "malformed-record": "WARN",
}


def canonical_token(raw):
    """Canonical unpadded base64url token for payload bytes *raw*."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_token(token):
    """Decode a captured token to payload bytes, or None if impossible.

    Tolerates padding and dirty trailing bits (that is the point: the
    wire form is untrusted, the audit must still read it) but rejects
    lengths that cannot decode at all.
    """
    if len(token) % 4 == 1:
        return None
    padded = token + "=" * (-len(token) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        return None

def well_formed(rec):
    """True if rec is an event object with string id/src/value."""
    return (isinstance(rec, dict)
            and isinstance(rec.get("id"), str)
            and isinstance(rec.get("src"), str)
            and isinstance(rec.get("value"), str))


def read_records(path):
    """Yield (lineno, record-or-None) for each line; None marks malformed."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                out.append((lineno, None))
                continue
            out.append((lineno, rec if well_formed(rec) else None))
    return out


def audit(records):
    """Return (findings, by_id) where findings is a sorted list of
    (lineno, id, rule, detail) tuples and by_id maps id -> rule list."""
    findings, by_id = [], {}
    payloads = {}  # payload bytes -> {token: (first_id, first_src)}

    def hit(lineno, rid, rule, detail):
        findings.append((lineno, rid, rule, detail))
        by_id.setdefault(rid, []).append(rule)

    for lineno, rec in records:
        if not well_formed(rec):
            hit(lineno, f"line{lineno}", "malformed-record",
                "not a JSON object with string id/src/value")
            continue
        rid, tok = rec["id"], rec["value"]
        body, npad = tok, 0
        while body.endswith("="):
            body, npad = body[:-1], npad + 1
        if "=" in body:
            hit(lineno, rid, "alphabet-violation",
                "'=' appears before the token end")
            continue
        if not ALPHABET_RE.match(body):
            hit(lineno, rid, "alphabet-violation",
                "chars outside [A-Za-z0-9_-] (URL-safe alphabet)")
            continue
        if npad:
            hit(lineno, rid, "padded",
                f"carries {npad} '=' padding char(s)")
        if len(tok) % 4 == 1:
            hit(lineno, rid, "bad-length",
                f"length {len(tok)} % 4 == 1 cannot decode")
            continue
        raw = decode_token(body)
        if raw is None:
            hit(lineno, rid, "alphabet-violation",
                "undecodable even after padding repair")
            continue
        canon = canonical_token(raw)
        if canon != tok:
            hit(lineno, rid, "non-canonical",
                f"canonical form is {canon!r}, captured {tok!r}")
        seen = payloads.setdefault(raw, {})
        if seen and tok not in seen:
            other_tok, other = next(iter(seen.items()))
            hit(lineno, rid, "drift",
                f"payload also captured as {other_tok!r} by "
                f"{other[0]} ({other[1]})")
        seen.setdefault(tok, (rid, rec["src"]))

    findings.sort(key=lambda f: (f[0], f[1], f[2]))
    return findings, by_id


def main(argv):
    if len(argv) != 1:
        print("usage: base64url-canonical-audit.py EVENTS.jsonl",
              file=sys.stderr)
        return 2
    path = argv[0]
    if not os.path.isfile(path):
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2
    records = read_records(path)
    findings, by_id = audit(records)
    for lineno, rid, rule, detail in findings:
        print(f"{rid}\t{RULE_LEVEL[rule]}\t{rule}\tline {lineno}: {detail}")
    blocks = sum(1 for f in findings if RULE_LEVEL[f[2]] == "BLOCK")
    print(f"scanned {len(records)} records: "
          f"{len(findings)} findings ({blocks} BLOCK)")
    return 1 if findings else 0


def self_test():
    import contextlib
    import io

    # canonical_token / decode_token round-trip on fixed payloads
    for raw in (b"", b"\x00", b"flop", bytes(range(256)), b"\xff" * 7):
        tok = canonical_token(raw)
        assert "=" not in tok and ALPHABET_RE.match(tok), tok
        assert decode_token(tok) == raw, (tok, raw)

    # classic non-canonical tail: 'AB' decodes but re-encodes as 'AA'
    assert decode_token("AB") == b"\x00"
    assert canonical_token(decode_token("AB")) == "AA"

    # impossible length is rejected outright
    assert decode_token("A") is None

    clean = [{"id": "ok1", "src": "feeder", "value": "ZmxvcA"},   # b"flop"
             {"id": "ok2", "src": "feeder", "value": "AA"}]       # b"\x00"
    dirty = [{"id": "pad1", "src": "feeder", "value": "ZmxvcA=="},
             {"id": "tail1", "src": "feeder", "value": "AB"},
             {"id": "len1", "src": "feeder", "value": "Zmxvc"},
             {"id": "alpha1", "src": "feeder", "value": "ZmxvcA+"},
             {"id": "drift1", "src": "other", "value": "ZmxvcA"}]

    f_clean, by_clean = audit([(1, clean[0]), (2, clean[1])])
    assert f_clean == [] and by_clean == {}, f_clean

    recs = [(i + 1, r) for i, r in enumerate(dirty)]
    f_dirty, by_dirty = audit(recs)
    rules = {rid: set(rs) for rid, rs in by_dirty.items()}
    assert "pad1" in rules and "padded" in rules["pad1"], rules
    assert "tail1" in rules and "non-canonical" in rules["tail1"], rules
    assert "len1" in rules and "bad-length" in rules["len1"], rules
    assert "alpha1" in rules and "alphabet-violation" in rules["alpha1"]
    assert "drift1" in rules and "drift" in rules["drift1"], rules
    # drift: pad1 captured b"flop" as "ZmxvcA==", drift1 re-sent it as
    # the canonical "ZmxvcA" — two wire forms, one payload
    assert rules["drift1"] == {"drift"}, rules["drift1"]

    # malformed lines surface as WARN rows, never crash the audit
    mixed = audit([(1, dirty[0]), (2, None), (3, {"id": 7})])
    assert any(r == "malformed-record" for _, _, r, _ in mixed[0]), mixed

    # determinism: identical input, identical findings twice
    assert audit(recs)[0] == audit(recs)[0]

    # end-to-end exit codes via main()
    import tempfile
    with tempfile.TemporaryDirectory(prefix="b64url-audit-") as td:
        tmp = os.path.join(td, "selftest.jsonl")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("\n".join(json.dumps(r) for r in clean) + "\n")
        quiet = io.StringIO()
        with contextlib.redirect_stdout(quiet):
            assert main([tmp]) == 0
            with open(tmp, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(dirty[0]) + "\nnot json\n")
            assert main([tmp]) == 1
            assert main([tmp + ".missing"]) == 2
            assert main([]) == 2
    print("base64url-canonical-audit self-test OK")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        sys.exit(main(sys.argv[1:]))
