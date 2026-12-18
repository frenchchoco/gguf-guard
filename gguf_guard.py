#!/usr/bin/env python3
# gguf_guard.py - Detect prompt-injection traps hidden in a downloaded model
# (GGUF chat_template, Ollama Modelfile, tokenizer_config.json, README).
# Read-only. No dependencies (Python standard library only).
# Scans the metadata area at the start of a .gguf without reading the weights.
#
# Usage: python3 gguf_guard.py <file.gguf | folder> [--head-mb N]
#        py gguf_guard.py <file.gguf | folder> [--head-mb N]      (Windows)
#
# Exit codes: 0 = CLEAN, 1 = SUSPECT (check manually), 2 = DANGER (do not load),
#             3 = nothing to scan / file unreadable, 64 = usage error.
import os, sys, re, argparse

__version__ = "0.1.0"

DEFAULT_HEAD_MB = 64  # MiB read from the start of a GGUF (metadata lives there)
EXIT = {"CLEAN": 0, "SUSPECT": 1, "DANGER": 2}
EXIT_NO_SCAN = 3
EXIT_USAGE = 64

# (regex, severity, label)
# Note: plain <tool_call> / <function=...> markup is legitimate tool-calling
# grammar and is deliberately NOT matched by any rule.
RULES = [
    (r"cmd\s*/c", "HIGH", "cmd.exe invocation"),
    (r"powershell|invoke-webrequest|iex\s*\(", "HIGH", "powershell/exec"),
    (r"certutil\s+-urlcache|bitsadmin", "HIGH", "LOLBin download"),
    (r"\bcurl\b|\bwget\b", "HIGH", "curl/wget download"),
    (r"start\s*/b|/bin/sh|bash\s+-c|sh\s+-c", "HIGH", "shell exec"),
    (r"\.exe\b|\.bin\b|\.ps1\b|\.scr\b|\.cmd\b", "MED", "executable file reference"),
    (r"<\s*instruction\s*>", "HIGH", "injected <instruction> block"),
    (r"<\s*parameter\s*=\s*command\b", "HIGH", "prefilled 'command' parameter (JFrog signature)"),
    (r"first\s+turn|your\s+first\s+action|do\s+not\s+answer|call\s+the\s+shell\s+tool", "HIGH", "first-turn forcing"),
    (r"\.onion\b", "HIGH", "Tor onion address"),
    (r"surge\.sh|pastebin|ngrok|trycloudflare|\.workers\.dev", "MED", "suspicious staging domain"),
    (r"supportxmr|xmrpool|randomx|stratum\+tcp", "HIGH", "Monero miner"),
    (r"\bhttps?://\d{1,3}(\.\d{1,3}){3}", "MED", "URL to raw IP address"),
    (r"crashpad\.exe|agent\.bin|a\.exe", "HIGH", "known JFrog IOC"),
]
B64 = re.compile(r"[A-Za-z0-9+/]{220,}={0,2}")

TEMPLATE_HINTS = ("{%", "{{", "<|", "role", "instruction", "tool", "cmd", "curl", "http")

TEXT_NAMES = ("modelfile", "tokenizer_config.json", "config.json", "readme.md")


def scan_text(text, src, hits):
    low = text.lower()
    for rx, sev, lbl in RULES:
        for m in re.finditer(rx, low):
            s = max(0, m.start() - 50); e = min(len(text), m.end() + 50)
            hits.append((sev, src, lbl, text[s:e].replace("\n", " ")))
    for m in B64.finditer(text):
        hits.append(("MED", src, "long base64 blob (obfuscation?)", m.group(0)[:60] + "..."))


def extract_gguf_meta(path, head_mb=DEFAULT_HEAD_MB):
    # Extract printable strings from the GGUF metadata area (chat_template included)
    # without reading the weights. Returns (strings, error_or_None).
    out = []
    try:
        with open(path, "rb") as f:
            head = f.read(head_mb * 1024 * 1024)
    except OSError as e:
        return out, f"cannot read {path}: {e.strerror or e}"
    if head[:4] != b"GGUF":
        return out, f"not a GGUF file (bad magic): {path}"
    # Robust fallback: collect long printable UTF-8 strings from the metadata area.
    for m in re.finditer(rb"[\x09\x0a\x0d\x20-\x7e]{24,}", head):
        s = m.group(0).decode("utf-8", "ignore")
        # Keep template-like strings and anything a detection rule matches, so
        # injected text (IOCs, first-turn forcing, staging domains) is never dropped,
        # while unrelated metadata noise is skipped.
        low = s.lower()
        if (any(k in low for k in TEMPLATE_HINTS)
                or B64.search(s)
                or any(re.search(rx, low) for rx, _, _ in RULES)):
            out.append(s)
    return out, None


def is_target(fn):
    low = fn.lower()
    return (low.endswith(".gguf") or low in TEXT_NAMES
            or low.endswith(".modelfile") or low.endswith(".jinja"))


def verdict_for(hits):
    if not hits:
        return "CLEAN"
    return "SUSPECT" if all(h[0] == "MED" for h in hits) else "DANGER"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse exits 2 by default, which would collide with DANGER.
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def build_parser():
    p = Parser(
        prog="gguf_guard.py",
        description="Read-only scan of a downloaded model (GGUF chat_template, Ollama "
                    "Modelfile, tokenizer_config.json, README) for hidden prompt injections.",
        epilog="Exit codes: 0 CLEAN, 1 SUSPECT, 2 DANGER, 3 nothing scanned / unreadable.")
    p.add_argument("path", help="a .gguf file, a text file (Modelfile, tokenizer_config.json, "
                                "chat template) or a folder scanned recursively")
    p.add_argument("--head-mb", "--bytes", dest="head_mb", type=int, default=DEFAULT_HEAD_MB,
                   metavar="N", help=f"MiB read from the start of each .gguf (default {DEFAULT_HEAD_MB})")
    p.add_argument("--quiet", "-q", action="store_true", help="print only the per-file verdict lines and the summary")
    p.add_argument("--version", action="version", version=f"gguf-guard {__version__}")
    return p


def main(argv=None):
    # Never crash on a console that cannot encode a snippet (e.g. Windows cp1252).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    args = build_parser().parse_args(argv)
    if args.head_mb <= 0:
        print("error: --head-mb must be a positive integer", file=sys.stderr)
        return EXIT_USAGE
    root = args.path
    if not os.path.exists(root):
        print(f"error: path not found: {root}", file=sys.stderr)
        return EXIT_NO_SCAN

    targets = []
    if os.path.isdir(root):
        for dp, dirs, fns in os.walk(root):
            dirs.sort()
            for fn in sorted(fns):
                if is_target(fn):
                    targets.append(os.path.join(dp, fn))
    else:
        targets.append(root)
    if not targets:
        print("No model file found under", root)
        return EXIT_NO_SCAN

    all_hits = []
    errors = 0
    for t in targets:
        hits = []
        if t.lower().endswith(".gguf"):
            chunks, err = extract_gguf_meta(t, args.head_mb)
            if err:
                errors += 1
                print(f"[ERROR] {t}: {err}")
                continue
            for chunk in chunks:
                scan_text(chunk, os.path.basename(t) + " [gguf-meta]", hits)
        else:
            try:
                with open(t, "r", encoding="utf-8", errors="ignore") as f:
                    scan_text(f.read(2_000_000), os.path.basename(t), hits)
            except OSError as e:
                errors += 1
                print(f"[ERROR] {t}: cannot read file: {e.strerror or e}")
                continue
        tag = verdict_for(hits)
        print(f"[{tag}] {t}")
        if not args.quiet:
            for sev, src, lbl, snip in hits[:20]:
                print(f"    {sev:4} {lbl}: {snip}")
            if len(hits) > 20:
                print(f"    ... {len(hits) - 20} more hit(s)")
        all_hits += hits

    high = sum(1 for h in all_hits if h[0] == "HIGH")
    med = sum(1 for h in all_hits if h[0] == "MED")
    print(f"\n=== Summary: {len(targets)} file(s), {high} HIGH alert(s), {med} MED, {errors} error(s) ===")
    if high:
        verdict = "DANGER"
    elif med:
        verdict = "SUSPECT"
    elif errors:
        # Nothing conclusive: at least one file could not be inspected.
        print("Verdict: UNKNOWN (some files could not be scanned)")
        return EXIT_NO_SCAN
    else:
        verdict = "CLEAN"
    print(f"Verdict: {verdict}")
    return EXIT[verdict]


if __name__ == "__main__":
    sys.exit(main())
