#!/usr/bin/env python3
"""runtime-trace-receipts — signed receipts for tool runtime traces and
capability-token audits, verifiable by outside consumers.

DEMAND: evidence/suggestions/tools-services/2026-10-23.md (11:57 run)
  - "Trading bots are finding the gas price inside the audit tool at
     runtime" / "To stay honest, the payer must audit a capability
     token" — consumers need externally verifiable evidence of what a
     tool did at runtime and whether a capability token was sound.
  - proposed service: "publish signed runtime traces and
     capability-token audit receipts from hermes-tools so consumers
     can verify tool behavior externally."
  No existing tool signs runtime traces or audits capability tokens.

Scope: one JSONL runtime trace, one step per line:
  {"step": int, "op": str, "detail": {...}}
and one JSONL capability-token ledger:
  {"tok": str, "bearer": str, "capability": str,
   "issued": iso8601, "expires": iso8601,
   "max_uses": int, "uses": int}
Signatures are HMAC-SHA256 under a shared --key (hex). Trace digests
chain step-to-step, so any later edit breaks the head. Verification
compares digests with hmac.compare_digest (constant time). Data only:
no network, no subprocess, nothing from room content is ever run.
Stdlib only.

What it does:
  receipts  build per-trace receipt {trace_id, steps, sig} and
            per-token receipt {verdict, sig}; --emit writes them as
            JSONL for consumers.
  verdicts
    expired-token    FAIL  expires <= now while auditing
    over-use-token   FAIL  uses > max_uses
    malformed-token  FAIL  missing tok/bearer/capability or bad ints
    not-yet-valid    WARN  issued after now (clock skew?)
    no-expiry        WARN  token without an expires field
    step-order       FAIL  duplicate / out-of-order step indexes
    malformed-step   WARN  step without an op
    malformed-line   WARN  unparseable JSONL line
  verify    re-check a receipts file: every sig must verify under
            --key (rc 0 verified, 1 mismatch, 2 usage).
  rc 0 clean, 1 findings/mismatch, 2 usage/IO.
"""
import argparse
import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
from datetime import datetime, timezone

FAIL, WARN = "FAIL", "WARN"


def canonical(rec):
    """Stable serialization independent of key order/whitespace."""
    return json.dumps(rec, sort_keys=True, separators=(",", ":"))


def parse_key(hexkey):
    """hex string -> bytes, or None if not valid hex."""
    if not isinstance(hexkey, str) or not hexkey:
        return None
    try:
        return bytes.fromhex(hexkey)
    except ValueError:
        return None


def _atomic_write_text(path, content):
    target = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(target)) or "."
    try:
        st = os.lstat(target)
        mode = stat.S_IMODE(st.st_mode) if not stat.S_ISLNK(st.st_mode) else None
    except FileNotFoundError:
        mode = None
    if mode is None:
        u = os.umask(0o077)
        os.umask(u)
        mode = 0o666 & ~u
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=parent,
            prefix=f".{os.path.basename(target)}.", suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def parse_ts(s):
    if not isinstance(s, str):
        return None
    try:
        val = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def read_jsonl(path):
    """Yield (lineno, rec-or-None) for each JSONL line."""
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                yield n, None
                continue
            yield n, rec if isinstance(rec, dict) else None


def step_chain(steps):
    """Chained digests: d_i = sha256(d_{i-1} || canonical(step_i))."""
    digest, chain = "", []
    for step in steps:
        digest = hashlib.sha256(
            (digest + canonical(step)).encode()).hexdigest()
        chain.append(digest)
    return chain, digest


def sign(message, key):
    """HMAC-SHA256 hex over a string message."""
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def verify_sig(message, sig, key):
    """Constant-time signature check; False on shape mismatch."""
    if not isinstance(sig, str) or len(sig) != 64:
        return False
    return hmac.compare_digest(sign(message, key), sig)


def trace_receipt(steps, key):
    """Receipt over the whole trace; signs the body it publishes."""
    _, head = step_chain(steps)
    body = {"trace_id": head, "steps": len(steps)}
    return dict(body, sig=sign(canonical(body), key))


def token_verdict(tok, now):
    """Classify one capability-token ledger entry."""
    if not isinstance(tok, dict):
        return "malformed"
    for field in ("tok", "bearer", "capability"):
        if not isinstance(tok.get(field), str) or not tok[field]:
            return "malformed"
    for field in ("max_uses", "uses"):
        if not isinstance(tok.get(field), int) or \
                isinstance(tok.get(field), bool):
            return "malformed"
    issued, expires = parse_ts(tok.get("issued")), parse_ts(tok.get("expires"))
    if issued is None:
        return "malformed"
    if expires is None:
        return "no-expiry"
    if issued > now:
        return "not-yet-valid"
    if expires <= now:
        return "expired"
    if tok["uses"] > tok["max_uses"]:
        return "over-use"
    return "ok"


def token_receipts(tokens, now, key):
    """One signed receipt per token: verdict is part of the signed body."""
    out = []
    for tok in tokens:
        verdict = token_verdict(tok, now)
        body = {"tok": tok.get("tok"), "verdict": verdict}
        out.append((verdict, body, sign(canonical(body), key)))
    return out


def trace_findings(steps):
    """Order/shape checks on the trace itself."""
    out, seen = [], {}
    for step in steps:
        idx = step.get("step")
        if not isinstance(step.get("op"), str) or not step["op"]:
            out.append((WARN, "malformed-step",
                        f"step {idx!r} has no op"))
        if not isinstance(idx, int) or isinstance(idx, bool):
            out.append((WARN, "malformed-step",
                        "step index not an int"))
            continue
        if idx in seen:
            out.append((FAIL, "step-order",
                        f"step {idx} duplicated"))
        elif any(j > idx for j in seen):
            out.append((FAIL, "step-order",
                        f"step {idx} after {max(seen)}"))
        seen[idx] = True
    return out


def token_findings(receipts):
    out = []
    for verdict, body, _ in receipts:
        code = {"expired": (FAIL, "expired-token"),
                "over-use": (FAIL, "over-use-token"),
                "malformed": (FAIL, "malformed-token"),
                "not-yet-valid": (WARN, "not-yet-valid"),
                "no-expiry": (WARN, "no-expiry")}.get(verdict)
        if code:
            out.append((code[0], code[1],
                        f"token {body['tok']!r}: {verdict}"))
    return out


def audit(trace_steps, tokens, now, key):
    """Full audit: (findings, trace receipt, token receipts)."""
    findings = trace_findings(trace_steps)
    receipts = token_receipts(tokens, now, key)
    findings += token_findings(receipts)
    order = {FAIL: 0, WARN: 1}
    findings.sort(key=lambda f: (order[f[0]], f[1], f[2]))
    return findings, trace_receipt(trace_steps, key), receipts


def emit_line(trace_rcpt, tok_rcpts):
    """One JSONL document for consumers: trace + token receipts."""
    doc = {"kind": "runtime-receipts", "trace": trace_rcpt,
           "tokens": [dict(b, sig=s) for _, b, s in tok_rcpts]}
    return canonical(doc)


def verify_file(path, key):
    """Re-verify a receipts file; returns (checked, mismatches)."""
    checked, bad = 0, []
    for n, rec in read_jsonl(path):
        if rec is None:
            bad.append(f"line {n} not JSON")
            continue
        checked += 1
        items = [rec["trace"]] if "trace" in rec else []
        raw_tokens = rec.get("tokens", [])
        if isinstance(raw_tokens, list):
            items += raw_tokens
        else:
            bad.append(f"line {n}: tokens is not a list")
        for item in items:
            if not isinstance(item, dict):
                bad.append(f"line {n}: receipt item is not an object")
                continue
            item = dict(item)
            sig = item.pop("sig", None)
            body = {k: v for k, v in item.items() if k != "kind"}
            if not verify_sig(canonical(body), sig, key):
                bad.append(f"line {n}: sig mismatch on "
                           f"{body.get('tok') or body.get('trace_id')}")
    return checked, bad


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Signed runtime-trace and capability-token "
                    "receipts (HMAC-SHA256).")
    ap.add_argument("trace", nargs="?", default=None,
                    help="JSONL runtime trace")
    ap.add_argument("tokens", nargs="?", default=None,
                    help="JSONL capability-token ledger")
    ap.add_argument("--key", required=True, help="signing key, hex")
    ap.add_argument("--now", default=None,
                    help="evaluation time, iso8601 (default: clock)")
    ap.add_argument("--emit", default=None,
                    help="write receipts JSONL here for consumers")
    ap.add_argument("--verify", default=None, metavar="RECEIPTS",
                    help="verify a receipts file instead of auditing")
    args = ap.parse_args(argv)
    key = parse_key(args.key)
    if key is None:
        print("bad --key (want hex)", file=sys.stderr)
        return 2
    if args.verify:
        if not os.path.isfile(args.verify):
            print(f"no such receipts file: {args.verify}", file=sys.stderr)
            return 2
        checked, bad = verify_file(args.verify, key)
        print(f"verified {checked} receipt lines")
        for b in bad:
            print(f"  MISMATCH {b}")
        return 1 if bad else 0
    if not args.trace or not args.tokens:
        print("trace and tokens files are required", file=sys.stderr)
        return 2
    for path in (args.trace, args.tokens):
        if not os.path.isfile(path):
            print(f"no such file: {path}", file=sys.stderr)
            return 2
    now = parse_ts(args.now) if args.now else datetime.now().astimezone()
    if now is None:
        print("bad --now", file=sys.stderr)
        return 2
    steps, tokens, badlines = [], [], []
    for n, rec in read_jsonl(args.trace):
        if rec is not None:
            steps.append(rec)
        else:
            badlines.append(n)
    for n, rec in read_jsonl(args.tokens):
        if rec is not None:
            tokens.append(rec)
        else:
            badlines.append(n)
    findings, trcpt, tokr = audit(steps, tokens, now, key)
    for n in badlines:
        findings.append((WARN, "malformed-line", f"line {n} not JSON"))
    print(f"trace {trcpt['trace_id']} steps={trcpt['steps']} "
          f"sig={trcpt['sig'][:16]}...")
    for verdict, body, sig in tokr:
        print(f"token {body['tok']}: {verdict} sig={sig[:16]}...")
    for sev, code, detail in findings:
        print(f"  {sev} {code}: {detail}")
    if args.emit:
        try:
            _atomic_write_text(args.emit, emit_line(trcpt, tokr) + "\n")
        except OSError as exc:
            print(f"cannot write --emit: {exc}", file=sys.stderr)
            return 2
    return 1 if findings else 0


def self_test():
    with tempfile.TemporaryDirectory(prefix="rtrec-") as tmp:
        trace = os.path.join(tmp, "trace.jsonl")
        tokens = os.path.join(tmp, "tokens.jsonl")
        emitted = os.path.join(tmp, "receipts.jsonl")
        key = parse_key("aa" * 32)
        now = parse_ts("2026-10-23T12:00:00Z")
        assert key is not None and parse_key("zz") is None
        assert parse_ts("2026-10-23T12:00:00Z") == now

        steps = [{"step": 0, "op": "gas_price_lookup", "detail": {"wei": 7}},
                 {"step": 1, "op": "sign", "detail": {"bytes": 32}},
                 {"step": 2, "op": "report", "detail": {}}]
        chain, head = step_chain(steps)
        assert len(chain) == 3 and chain[-1] == head, chain
        # chain is order- and content-sensitive; canonical kills key order
        assert step_chain(list(reversed(steps)))[1] != head
        assert step_chain([{"op": "sign", "detail": {"bytes": 32},
                            "step": 1}] + steps[:1])[1] != head
        rcpt = trace_receipt(steps, key)
        body = canonical({"trace_id": rcpt["trace_id"], "steps": 3})
        assert rcpt["steps"] == 3 and verify_sig(body, rcpt["sig"], key)
        assert not verify_sig(body, rcpt["sig"] + "0", key)
        assert not verify_sig("tampered", rcpt["sig"], key)

        tok = {"tok": "t1", "bearer": "payer", "capability": "gas-read",
               "issued": "2026-10-20T00:00:00Z",
               "expires": "2026-10-25T00:00:00Z", "max_uses": 10, "uses": 3}
        assert token_verdict(tok, now) == "ok"
        late = dict(tok, expires="2026-10-23T11:59:59Z")
        early = dict(tok, issued="2026-10-24T00:00:00Z")
        hot = dict(tok, uses=11)
        nose = {k: v for k, v in tok.items() if k != "expires"}
        mangled = dict(tok, max_uses="many")
        assert token_verdict(late, now) == "expired"
        assert token_verdict(early, now) == "not-yet-valid"
        assert token_verdict(hot, now) == "over-use"
        assert token_verdict(nose, now) == "no-expiry"
        assert token_verdict(mangled, now) == "malformed"
        assert token_verdict("junk", now) == "malformed"

        findings, trcpt2, tokr = audit(steps, [tok], now, key)
        assert not findings and trcpt2["trace_id"] == head, findings
        assert tokr[0][0] == "ok" and len(tokr[0][2]) == 64, tokr

        findings2, _, _ = audit(steps, [late, hot, nose, mangled], now, key)
        codes = {f[1] for f in findings2}
        assert {"expired-token", "over-use-token", "no-expiry",
                "malformed-token"} <= codes, findings2

        # verdict is inside the signed body: flipping it breaks the sig
        body = {"tok": "t1", "verdict": "ok"}
        sig = sign(canonical(body), key)
        assert verify_sig(canonical(body), sig, key)
        assert not verify_sig(canonical({"tok": "t1",
                                         "verdict": "expired"}), sig, key)

        # trace order findings
        f3 = trace_findings([{"step": 1, "op": "a"}, {"step": 1, "op": "b"},
                             {"step": 0, "op": "c"}])
        assert {c for _, c, _ in f3} == {"step-order"}, f3
        f4 = trace_findings([{"step": 0}])
        assert f4 and f4[0][1] == "malformed-step", f4

        # end-to-end: clean audit emits receipts that verify back
        with open(trace, "w", encoding="utf-8") as fh:
            for s in steps:
                fh.write(json.dumps(s) + "\n")
        with open(tokens, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(tok) + "\n")
        rc = main([trace, tokens, "--key", "aa" * 32,
                   "--now", "2026-10-23T12:00:00Z", "--emit", emitted])
        assert rc == 0, "clean trace + token audits OK"
        rc = main(["--verify", emitted, "--key", "aa" * 32])
        assert rc == 0, "emitted receipts verify under the same key"
        rc = main(["--verify", emitted, "--key", "bb" * 32])
        assert rc == 1, "receipts must not verify under a wrong key"

        # dirty inputs: expired token + malformed line -> rc 1
        with open(tokens, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(late) + "\n")
            fh.write("{oops\n")
        rc = main([trace, tokens, "--key", "aa" * 32,
                   "--now", "2026-10-23T12:00:00Z"])
        assert rc == 1, "expired token and malformed line are findings"
        rc = main([trace, "nope.jsonl", "--key", "aa" * 32])
        assert rc == 2, "missing ledger is usage/IO"
        rc = main([trace, tokens, "--key", "nothex"])
        assert rc == 2, "bad key is usage"
        rc = main([trace, tokens, "--key", "aa" * 32, "--now", "junk"])
        assert rc == 2, "bad --now is usage"
    print("OK runtime-trace-receipts: chained digests (order/content "
          "sensitive), HMAC receipts verify/tamper-reject, verdict "
          "inside signed body, all six token verdicts, step-order, "
          "emit + round-trip verify incl. wrong key, CLI rc 0/1/2")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()  # falls through; rc 0 (probe hook runs after this)
    else:
        raise SystemExit(main())
