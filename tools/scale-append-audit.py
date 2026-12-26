#!/usr/bin/env python3
"""scale-append-audit — independent verifier for runtime SCALE enum
append audits, e.g. the Runtime 1014040 ProxyType::ValidatorActivation
job. Input: metadata JSON {"type", "runtime", "variants": [name |
{name, index}], "claims": {name: index}, "byte_samples": [{variant,
hex}]}. Checks discriminant binding, index contiguity/range, the SCALE
single-byte ceiling, byte-sample agreement, and — vs a --baseline
metadata from the prior runtime — append-only ordering (new variants
must land at the END; inserting shifts later discriminants).
Metadata is data only: parsed and checked, never run.

DEMAND: evidence/suggestions/tools-services/2026-12-05.md
  - request: "Audit FLOP Runtime 1014040 ProxyType::ValidatorActivation
    SCALE Index 6 Encoding (verify append behavior)" — evidence:
    "kibble.recovered: JOB v1 | k4d3e10fd68 | research | Audit FLOP
    Runtime 1014040 ProxyType::ValidatorActivation SCALE Index 6
    Encoding | Verify how Runtime 1014040 appends..." — proposed
    service: "hermes-tools could serve as independent verifier for
    runtime/scale encoding audit jobs and publish verdicts".
  This tool is that verifier, offline: feed it the runtime metadata
  (and the prior runtime as --baseline) and it publishes a verdict on
  index binding and append discipline. Stdlib only; deterministic.
Distinct from runtime-trace-receipts (trace/log audit), zk-circuit-audit
(proofs), schema-trap-audit (JSON schema shape).

Model: a SCALE enum variant's discriminant is its position; indices
0-255 encode as one byte, 256+ in a two-byte little-endian form.
rc 0 = clean, 1 = findings, 2 = unreadable input/bad usage.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile

BLOCK, WARN = "BLOCK", "WARN"
SINGLE_BYTE_MAX = 255  # last discriminant that encodes in one byte


def scale_encode_index(d):
    """SCALE-encode an enum discriminant: one byte for 0-255, then a
    two-byte little-endian form (parity enum-discriminant practice)."""
    if not isinstance(d, int) or isinstance(d, bool) or d < 0:
        raise ValueError("discriminant must be a non-negative int")
    if d <= SINGLE_BYTE_MAX:
        return bytes([d])
    if d <= 0xFFFF:
        return bytes([d & 0xFF, d >> 8])
    raise ValueError("discriminant too large for this audit")


def scale_decode_index(bs):
    """Decode a discriminant byte sample (little-endian, 1-2 bytes).

    Strict: raises ValueError on empty input, over-long samples or a
    non-bytes argument.
    """
    if not isinstance(bs, (bytes, bytearray)):
        raise ValueError("sample must be bytes")
    if not bs:
        raise ValueError("empty byte string")
    if len(bs) > 2:
        raise ValueError("discriminant sample longer than two bytes")
    return int.from_bytes(bs, "little"), len(bs)


def _var_entries(raw):
    """['A', ...] or [{'name','index'}, ...] -> [(name, index|None)]."""
    out = []
    for i, v in enumerate(raw):
        if isinstance(v, str):
            out.append((v, None))
        elif isinstance(v, dict) and str(v.get("name") or "").strip():
            idx = v.get("index")
            out.append((str(v["name"]).strip(),
                        idx if isinstance(idx, int)
                        and not isinstance(idx, bool) else None))
        else:
            out.append(("__invalid__%d" % i, None))
    return out


def load_metadata(text):
    """Parse one metadata doc; raises ValueError on bad shape."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError("not valid JSON: %s" % e)
    if not isinstance(doc, dict):
        raise ValueError("metadata must be a JSON object")
    raw = doc.get("variants")
    if not isinstance(raw, list) or not raw:
        raise ValueError("'variants' must be a non-empty list")
    return doc, _var_entries(raw)


def audit_enum(doc, entries):
    """One metadata doc -> (findings, board). findings: dicts."""
    finds = []
    names = [n for n, _ in entries]
    seen = {}
    for i, n in enumerate(names):
        if n.startswith("__invalid__"):
            finds.append({"code": "variant-malformed", "sev": BLOCK,
                          "detail": "position %d is not a name/object" % i})
        if n in seen:
            finds.append({"code": "duplicate-variant", "sev": BLOCK,
                          "detail": "variant %r reused at positions %d, %d"
                                    % (n, seen[n], i)})
        else:
            seen[n] = i
    pos = {}
    for i, (n, _x) in enumerate(entries):
        pos.setdefault(n, i)
    for n, x in [(n, x) for n, x in entries if x is not None]:
        if x != pos[n]:
            finds.append({"code": "index-mismatch", "sev": BLOCK,
                          "detail": "variant %r declares index %d but sits "
                                    "at position %d" % (n, x, pos[n])})
        if x < 0 or x >= len(names):
            finds.append({"code": "index-out-of-range", "sev": BLOCK,
                          "detail": "variant %r declares index %d outside "
                                    "0..%d" % (n, x, len(names) - 1)})
    idxs = sorted(x for _n, x in entries if x is not None)
    if idxs and idxs != list(range(len(idxs))):
        finds.append({"code": "index-noncontiguous", "sev": BLOCK,
                      "detail": "declared indices are not 0..n-1 "
                                "contiguous: %s" % idxs})
    claims = doc.get("claims") or {}
    if not isinstance(claims, dict):
        claims = {}
        finds.append({"code": "claims-malformed", "sev": WARN,
                      "detail": "'claims' is not an object; skipped"})
    bound = {}
    for name, want in sorted(claims.items()):
        if name not in pos:
            finds.append({"code": "claim-unknown-variant", "sev": BLOCK,
                          "detail": "claim names %r, absent from variants"
                                    % name})
            continue
        if not isinstance(want, int) or isinstance(want, bool):
            finds.append({"code": "claim-malformed", "sev": WARN,
                          "detail": "claim for %r is not an integer" % name})
            continue
        got = pos[name]
        bound[name] = got
        if want != got:
            finds.append({"code": "claim-index-mismatch", "sev": BLOCK,
                          "detail": "%r is claimed at index %d but sits at "
                                    "%d" % (name, want, got)})
        if want > SINGLE_BYTE_MAX:
            finds.append({"code": "claim-two-byte", "sev": WARN,
                          "detail": "%r at index %d encodes in the "
                                    "two-byte form" % (name, want)})
    raw_samples = doc.get("byte_samples")
    if raw_samples is not None and not isinstance(raw_samples, list):
        finds.append({"code": "sample-malformed", "sev": WARN,
                      "detail": "'byte_samples' is not a list; skipped"})
        raw_samples = []
    for s in raw_samples or []:
        if not isinstance(s, dict):
            continue
        name, hx = s.get("variant"), str(s.get("hex") or "").strip()
        if name not in pos:
            finds.append({"code": "sample-unknown-variant", "sev": BLOCK,
                          "detail": "byte sample names %r, absent from "
                                    "variants" % name})
            continue
        want = scale_encode_index(pos[name]).hex()
        if not re.fullmatch(r"[0-9a-fA-F]*", hx):
            finds.append({"code": "sample-malformed", "sev": WARN,
                          "detail": "byte sample for %r is not hex" % name})
        elif hx.lower() != want:
            finds.append({"code": "sample-byte-mismatch", "sev": BLOCK,
                          "detail": "%r at index %d encodes as %s, sample "
                                    "says %s" % (name, pos[name], want,
                                                 hx.lower() or "(empty)")})
    if len(names) - 1 > SINGLE_BYTE_MAX:
        finds.append({"code": "two-byte-range", "sev": WARN,
                      "detail": "enum has %d variants: indices %d+ encode "
                                "in two bytes" % (
                                    len(names), SINGLE_BYTE_MAX + 1)})
    board = {"type": doc.get("type"), "runtime": doc.get("runtime"),
             "variants": len(names),
             "byte_widths": {n: len(scale_encode_index(i))
                             for n, i in sorted(pos.items())},
             "claims_bound": bound}
    return finds, board


def check_append(base_entries, entries):
    """Baseline vs current: append-only ordering check."""
    base = [n for n, _ in base_entries]
    cur = [n for n, _ in entries]
    finds = []
    for i, n in enumerate(base):
        if i < len(cur) and cur[i] != n:
            if n in cur:
                finds.append({"code": "variant-inserted", "sev": BLOCK,
                              "detail": "position %d was %r, now %r: a "
                                        "mid-list insertion shifts later "
                                        "discriminants" % (i, n, cur[i])})
            else:
                finds.append({"code": "variant-renamed", "sev": BLOCK,
                              "detail": "position %d was %r, now %r" % (
                                  i, n, cur[i])})
    for n in base:
        if n not in cur:
            finds.append({"code": "variant-removed", "sev": BLOCK,
                          "detail": "variant %r from baseline is gone" % n})
    appended = [n for n in cur if n not in base]
    return finds, appended


def report(finds, board, appended):
    lines = ["scale append audit: %s (runtime %s, %d variants)" % (
        board.get("type") or "(unnamed)", board.get("runtime") or "?",
        board["variants"])]
    for n, i in sorted(board.get("claims_bound", {}).items()):
        lines.append("  %s -> index %d (%d byte(s): %s)" % (
            n, i, len(scale_encode_index(i)), scale_encode_index(i).hex()))
    if appended:
        lines.append("  appended at end: %s" % ", ".join(appended))
    for f in sorted(finds, key=lambda x: (x["sev"] != BLOCK, x["code"])):
        lines.append("[%s] %s: %s" % (f["sev"], f["code"], f["detail"]))
    return "\n".join(lines)


def _write(dirname, doc):
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", dir=dirname, encoding="utf-8", delete=False
    ) as fh:
        json.dump(doc, fh)
        return fh.name


def self_test():
    # SCALE discriminant encoding: the boundary the job asks about
    assert scale_encode_index(6) == b"\x06"
    assert scale_decode_index(b"\x06") == (6, 1)
    assert scale_encode_index(0) == b"\x00"
    assert scale_encode_index(255) == b"\xff"
    assert scale_decode_index(b"\xff") == (255, 1)
    assert scale_encode_index(256) == b"\x00\x01"
    assert scale_decode_index(b"\x00\x01") == (256, 2)
    assert scale_encode_index(0x0201) == b"\x01\x02"
    assert scale_decode_index(b"\x01\x02") == (0x0201, 2)
    assert scale_encode_index(0xFFFF) == b"\xff\xff"
    for bad in (b"", b"\x01\x02\x03", "6", None):  # strict decode
        try:
            scale_decode_index(bad)
            raise AssertionError("bad sample must raise: %r" % bad)
        except ValueError:
            pass
    for bad in (-1, True, "6", 0x10000):
        try:
            scale_encode_index(bad)
            raise AssertionError("bad discriminant must raise: %r" % bad)
        except ValueError:
            pass
    for d in (0, 1, 6, 63, 64, 255, 256, 1000, 0xFFFF):
        enc = scale_encode_index(d)
        assert scale_decode_index(enc) == (d, len(enc))

    # the Runtime 1014040 shape: 7 variants, ValidatorActivation at 6
    meta = {"type": "ProxyType", "runtime": 1014040,
            "variants": ["Any", "NonTransfer", "Governance", "Staking",
                         "IdentityJudgement", "CancelProxy",
                         "ValidatorActivation"],
            "claims": {"ValidatorActivation": 6},
            "byte_samples": [{"variant": "ValidatorActivation",
                              "hex": "06"}]}
    doc, entries = load_metadata(json.dumps(meta))
    f, b = audit_enum(doc, entries)
    assert not f, f
    assert b["variants"] == 7 and b["claims_bound"] == \
        {"ValidatorActivation": 6}, b
    assert b["byte_widths"]["ValidatorActivation"] == 1
    assert report(f, b, []).startswith("scale append audit")

    # wrong claim / wrong byte sample / unknown variant
    bad = json.loads(json.dumps(meta))
    bad["claims"] = {"ValidatorActivation": 5}
    f, _ = audit_enum(*load_metadata(json.dumps(bad)))
    assert {x["code"] for x in f} == {"claim-index-mismatch"}, f
    bad = json.loads(json.dumps(meta))
    bad["byte_samples"] = [{"variant": "ValidatorActivation", "hex": "07"}]
    f, _ = audit_enum(*load_metadata(json.dumps(bad)))
    assert {x["code"] for x in f} == {"sample-byte-mismatch"}, f
    bad = json.loads(json.dumps(meta))
    bad["claims"] = {"Sudo": 0}
    f, _ = audit_enum(*load_metadata(json.dumps(bad)))
    assert {x["code"] for x in f} == {"claim-unknown-variant"}, f

    # duplicate names and explicit-index corruption
    bad = json.loads(json.dumps(meta))
    bad["variants"][6] = "Staking"
    f, _ = audit_enum(*load_metadata(json.dumps(bad)))
    assert {x["code"] for x in f} == {"duplicate-variant",
                                      "claim-unknown-variant",
                                      "sample-unknown-variant"}, f
    bad = json.loads(json.dumps(meta))
    bad["variants"] = [{"name": n, "index": i} for i, n in
                       enumerate(meta["variants"])]
    bad["variants"][2]["index"] = 3   # in range, still shifted
    f, _ = audit_enum(*load_metadata(json.dumps(bad)))
    assert {x["code"] for x in f} == {"index-mismatch",
                                      "index-noncontiguous"}, f
    bad["variants"][2]["index"] = 9   # and out of range
    f, _ = audit_enum(*load_metadata(json.dumps(bad)))
    assert {x["code"] for x in f} == {"index-mismatch",
                                      "index-out-of-range",
                                      "index-noncontiguous"}, f

    # >256 variants: high indices warn and encode in two bytes
    many = {"type": "Big", "variants": ["v%d" % i for i in range(300)],
            "claims": {"v299": 299}, "byte_samples": []}
    f, b = audit_enum(*load_metadata(json.dumps(many)))
    assert {x["code"] for x in f} == {"claim-two-byte", "two-byte-range"}, f
    assert b["byte_widths"]["v299"] == 2
    assert scale_encode_index(299) == b"\x2b\x01"

    # append discipline vs baseline
    base = ["Any", "NonTransfer", "Governance", "Staking"]
    af, names = check_append([(n, None) for n in base],
                             [(n, None) for n in base + ["PureProxy"]])
    assert not af and names == ["PureProxy"], (af, names)
    af, ap = check_append([(n, None) for n in base],
                          [(n, None) for n in
                           ["Any", "NonTransfer", "Sudo", "Governance",
                            "Staking", "Extra"]])
    assert {x["code"] for x in af} == {"variant-inserted"}, af
    assert ap == ["Sudo", "Extra"], ap
    af, _ = check_append([(n, None) for n in base],
                         [(n, None) for n in ["Any", "NonTransfer",
                                              "Governance"]])
    assert {x["code"] for x in af} == {"variant-removed"}, af
    af, _ = check_append([(n, None) for n in base],
                         [(n, None) for n in ["Any", "NonTransfer",
                                              "Renamed", "Staking"]])
    assert {x["code"] for x in af} == {"variant-renamed",
                                       "variant-removed"}, af

    # determinism
    d1 = audit_enum(*load_metadata(json.dumps(meta)))
    d2 = audit_enum(*load_metadata(json.dumps(meta)))
    assert d1 == d2

    # CLI end-to-end: rc 0 clean, 1 findings, 2 unreadable, --json,
    # --baseline append verdict
    with tempfile.TemporaryDirectory() as d:
        p_good = _write(d, meta)
        prev = json.loads(json.dumps(meta))
        prev["variants"] = meta["variants"][:6]
        del prev["claims"], prev["byte_samples"]
        p_prev = _write(d, prev)
        bad = json.loads(json.dumps(meta))
        bad["variants"][2] = {"name": "Governance", "index": 4}
        p_bad = _write(d, bad)
        base_cmd = [sys.executable, __file__]
        r = subprocess.run(base_cmd + [p_good, "--baseline", p_prev],
                           capture_output=True, text=True,
                           encoding="utf-8", timeout=60)
        assert r.returncode == 0 and "ValidatorActivation -> index 6" \
            in r.stdout and "appended at end: ValidatorActivation" \
            in r.stdout, r
        r = subprocess.run(base_cmd + [p_bad], capture_output=True,
                           text=True, encoding="utf-8", timeout=60)
        assert r.returncode == 1 and "index-mismatch" in r.stdout, r
        r = subprocess.run(base_cmd + ["--json", p_good, "--baseline",
                                       p_prev],
                           capture_output=True, text=True,
                           encoding="utf-8", timeout=60)
        jdoc = json.loads(r.stdout)
        assert r.returncode == 0 and jdoc["appended"] == \
            ["ValidatorActivation"] and not jdoc["findings"], jdoc
        r = subprocess.run(base_cmd + [d + "/missing.json"],
                           capture_output=True, text=True,
                           encoding="utf-8", timeout=60)
        assert r.returncode == 2, r
        with open(d + "/broken.json", "w", encoding="utf-8") as fh:
            fh.write("{oops")
        r = subprocess.run(base_cmd + [d + "/broken.json"],
                           capture_output=True, text=True,
                           encoding="utf-8", timeout=60)
        assert r.returncode == 2, r
    print("self-test covers: discriminant encode/decode 0/6/255/256/"
          "0xFFFF boundaries, strict decode errors, "
          "Runtime-1014040 shape (ValidatorActivation=6 -> 0x06), claim/"
          "sample/duplicate/index corruption, two-byte ceiling, append "
          "vs insert/remove/rename, determinism, CLI rc 0/1/2 + --json "
          "+ --baseline")
    print("scale-append-audit self-test OK")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("metadata", help="runtime metadata JSON to audit")
    ap.add_argument("--baseline",
                    help="previous runtime metadata; checks append-only "
                         "ordering of variants")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv)
    try:
        with open(args.metadata, encoding="utf-8") as fh:
            doc, entries = load_metadata(fh.read())
        base_entries = None
        if args.baseline:
            with open(args.baseline, encoding="utf-8") as fh:
                _bdoc, base_entries = load_metadata(fh.read())
    except (OSError, ValueError) as e:
        print("unreadable input: %s" % e, file=sys.stderr)
        return 2
    finds, board = audit_enum(doc, entries)
    appended = []
    if base_entries is not None:
        af, appended = check_append(base_entries, entries)
        finds += af
    if args.json:
        print(json.dumps({"findings": finds, "board": board,
                          "appended": appended}, indent=1, sort_keys=True))
        return 1 if finds else 0
    print(report(finds, board, appended))
    return 1 if finds else 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
