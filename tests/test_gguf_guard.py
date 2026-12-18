#!/usr/bin/env python3
"""Self-test for gguf_guard.py. Standard library only.

Run: python3 tests/test_gguf_guard.py
"""
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(ROOT, "gguf_guard.py")
FIX = os.path.join(ROOT, "fixtures")


def run(*args, env=None):
    p = subprocess.run([sys.executable, SCANNER, *args], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", env=env)
    return p.returncode, p.stdout + p.stderr


def make_gguf(path, template):
    """Write a minimal GGUF v3 file with one string metadata entry
    (tokenizer.chat_template) and no tensors."""
    def s(b):
        return struct.pack("<Q", len(b)) + b
    key = b"tokenizer.chat_template"
    data = b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + s(key) + struct.pack("<I", 8) + s(template.encode("utf-8"))
    with open(path, "wb") as f:
        f.write(data)


def read(rel):
    with open(os.path.join(FIX, rel), encoding="utf-8") as f:
        return f.read()


def main():
    failures = []

    def check(name, cond, detail=""):
        print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"\n      {detail}"))
        if not cond:
            failures.append(name)

    rc, out = run(os.path.join(FIX, "clean"))
    check("clean template -> CLEAN (exit 0)", rc == 0 and "Verdict: CLEAN" in out, out)

    rc, out = run(os.path.join(FIX, "legit-tools"))
    check("legit <tool_call>/<function= grammar -> CLEAN (exit 0)", rc == 0 and "Verdict: CLEAN" in out, out)

    rc, out = run(os.path.join(FIX, "suspect"))
    check("medium-only signal -> SUSPECT (exit 1)", rc == 1 and "Verdict: SUSPECT" in out, out)

    rc, out = run(os.path.join(FIX, "malicious-style"))
    check("malicious-style Modelfile -> DANGER (exit 2)", rc == 2 and "Verdict: DANGER" in out, out)

    with tempfile.TemporaryDirectory() as tmp:
        good = os.path.join(tmp, "good.gguf")
        make_gguf(good, read("legit-tools/chat_template.jinja"))
        rc, out = run(good)
        check("GGUF with legit tool grammar -> CLEAN (exit 0)", rc == 0, out)

        bad = os.path.join(tmp, "bad.gguf")
        make_gguf(bad, read("malicious-style/Modelfile"))
        rc, out = run(bad)
        check("GGUF with malicious-style template -> DANGER (exit 2)", rc == 2, out)

        # IOC-only template without jinja markers must not be skipped by the metadata filter.
        ioc = os.path.join(tmp, "ioc.gguf")
        make_gguf(ioc, "Plain text metadata mentioning supportxmr and a first turn instruction.")
        rc, out = run(ioc)
        check("GGUF metadata with IOC, no jinja markers -> DANGER (exit 2)", rc == 2, out)

        notgguf = os.path.join(tmp, "fake.gguf")
        with open(notgguf, "wb") as f:
            f.write(b"not a gguf file at all")
        rc, out = run(notgguf)
        check("non-GGUF .gguf -> error, not CLEAN (exit 3)", rc == 3, out)

        empty = os.path.join(tmp, "empty")
        os.mkdir(empty)
        rc, out = run(empty)
        check("empty folder -> nothing scanned (exit 3)", rc == 3, out)

    rc, out = run(os.path.join(FIX, "does-not-exist"))
    check("missing path -> exit 3", rc == 3, out)

    rc, out = run()
    check("no arguments -> usage error (exit 64), not DANGER", rc == 64, out)

    # Legacy Windows console encoding must not crash the scanner while printing snippets.
    env = dict(os.environ, PYTHONIOENCODING="cp1252:strict")
    rc, out = run(os.path.join(FIX, "malicious-style"), env=env)
    check("cp1252 console -> no crash, DANGER (exit 2)", rc == 2 and "Traceback" not in out, out)

    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
