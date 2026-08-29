"""
PhishLens command-line interface.

Single file:
    python -m phishlens.cli path/to/email.eml
    python -m phishlens.cli path/to/email.eml --json

Whole folder (batch triage):
    python -m phishlens.cli --dir path/to/folder
    python -m phishlens.cli --dir path/to/folder --json
"""
from __future__ import annotations
import argparse
import glob
import json
import os
import sys

from .parser import parse_email
from .scoring import analyze
from .registry import get_modules


# ANSI colours by verdict (fall back to plain on non-tty)
COLORS = {
    "Likely Legitimate": "\033[92m",   # green
    "Suspicious":        "\033[93m",   # yellow
    "Likely Phishing":   "\033[91m",   # red
    "Confirmed Phishing":"\033[1;91m", # bold red
}
RESET = "\033[0m"


def _c(text, verdict, use_color):
    if not use_color:
        return text
    return f"{COLORS.get(verdict, '')}{text}{RESET}"


def render_text(report, email, use_color=True) -> str:
    lines = []
    bar = "=" * 64
    lines.append(bar)
    lines.append("  PhishLens - Phishing Triage Report")
    lines.append(bar)
    lines.append(f"  Subject : {email.subject or '(none)'}")
    lines.append(f"  From    : {email.from_name} <{email.from_addr}>")
    lines.append("")
    lines.append(f"  RISK SCORE : {report.score}/100")
    lines.append(f"  VERDICT    : {_c(report.verdict, report.verdict, use_color)}")
    lines.append(f"  CONFIDENCE : {report.confidence}")
    lines.append("")
    lines.append(f"  Recommended action:")
    lines.append(f"    {report.action}")
    lines.append("")
    lines.append("-" * 64)
    lines.append("  EVIDENCE")
    lines.append("-" * 64)
    if report.findings:
        for f in report.findings:
            tag = f" [{f.attack_id}]" if f.attack_id else ""
            lines.append(f"  (+{f.points:>2}) {f.rule_id}{tag}")
            lines.append(f"        {f.description}")
            if f.evidence:
                lines.append(f"        evidence: {f.evidence}")
    else:
        lines.append("  No risk indicators found.")
    lines.append("")
    lines.append("-" * 64)
    lines.append("  MODULE BREAKDOWN")
    lines.append("-" * 64)
    for m in report.module_results:
        state = "" if m.evaluated else "  (not evaluated - no data)"
        lines.append(f"  {m.module:<24} {m.points:>3}/{m.max_points:<3}{state}")
    lines.append("")
    lines.append("-" * 64)
    lines.append("  INDICATORS OF COMPROMISE (IOCs)")
    lines.append("-" * 64)
    if report.iocs:
        for ioc in report.iocs:
            lines.append(f"  {ioc.type:<7} {ioc.value}")
    else:
        lines.append("  None extracted.")
    lines.append(bar)
    return "\n".join(lines)


def report_to_dict(report, email) -> dict:
    return {
        "subject": email.subject,
        "from": {"name": email.from_name, "address": email.from_addr},
        "score": report.score,
        "verdict": report.verdict,
        "confidence": report.confidence,
        "recommended_action": report.action,
        "findings": [
            {"rule_id": f.rule_id, "description": f.description,
             "points": f.points, "evidence": f.evidence, "attack_id": f.attack_id}
            for f in report.findings
        ],
        "modules": [
            {"module": m.module, "points": m.points,
             "max_points": m.max_points, "evaluated": m.evaluated}
            for m in report.module_results
        ],
        "iocs": [{"type": i.type, "value": i.value} for i in report.iocs],
    }


# ---------------------------------------------------------------------------
# Batch mode: scan every .eml in a folder and rank the results worst-first.
# ---------------------------------------------------------------------------

def _find_eml_files(folder: str, recursive: bool):
    pattern = os.path.join(folder, "**", "*.eml") if recursive else os.path.join(folder, "*.eml")
    return sorted(glob.glob(pattern, recursive=recursive))


def render_batch_table(rows, use_color=True) -> str:
    """rows: list of (score, verdict, subject, from_addr, filename)."""
    lines = []
    bar = "=" * 78
    lines.append(bar)
    lines.append("  PhishLens - Batch Triage  (highest risk first)")
    lines.append(bar)
    lines.append(f"  {'SCORE':>6}  {'VERDICT':<18} {'FROM':<26} FILE")
    lines.append("-" * 78)
    for score, verdict, subject, from_addr, fname in rows:
        v = _c(f"{verdict:<18}", verdict, use_color)
        frm = (from_addr or "")[:25]
        lines.append(f"  {score:>3}/100 {v} {frm:<26} {os.path.basename(fname)}")
    lines.append("-" * 78)

    # quick tally per verdict band
    tally = {}
    for score, verdict, *_ in rows:
        tally[verdict] = tally.get(verdict, 0) + 1
    summary = "  ".join(f"{v}: {n}" for v, n in tally.items())
    lines.append(f"  {len(rows)} email(s) scanned.   {summary}")
    lines.append(bar)
    return "\n".join(lines)


def run_batch(folder, as_json, use_color, recursive):
    files = _find_eml_files(folder, recursive)
    if not files:
        print(f"No .eml files found in: {folder}", file=sys.stderr)
        return 1

    modules = get_modules()
    results = []   # (score, verdict, subject, from_addr, filename, report, email)
    for path in files:
        try:
            email = parse_email(path)
            report = analyze(email, modules)
            results.append((report.score, report.verdict, email.subject,
                            email.from_addr, path, report, email))
        except Exception as e:  # one bad file must not kill the whole run
            print(f"  (skipped {os.path.basename(path)}: {e})", file=sys.stderr)

    # sort highest risk first
    results.sort(key=lambda r: r[0], reverse=True)

    if as_json:
        out = [
            {"file": os.path.basename(p), **report_to_dict(rep, em)}
            for (_s, _v, _sub, _fr, p, rep, em) in results
        ]
        print(json.dumps(out, indent=2))
    else:
        rows = [(s, v, sub, fr, p) for (s, v, sub, fr, p, _rep, _em) in results]
        print(render_batch_table(rows, use_color))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="phishlens", description="Phishing triage tool")
    ap.add_argument("email", nargs="?", help="path to a single .eml file")
    ap.add_argument("--dir", metavar="FOLDER",
                    help="scan every .eml in this folder and rank them")
    ap.add_argument("-r", "--recursive", action="store_true",
                    help="with --dir, also scan sub-folders")
    ap.add_argument("--json", action="store_true", help="output JSON instead of text")
    ap.add_argument("--no-color", action="store_true", help="disable coloured output")
    args = ap.parse_args(argv)

    use_color = sys.stdout.isatty() and not args.no_color

    # ---- batch mode ----
    if args.dir:
        if not os.path.isdir(args.dir):
            print(f"Error: not a folder: {args.dir}", file=sys.stderr)
            return 2
        return run_batch(args.dir, args.json, use_color, args.recursive)

    # ---- single-file mode ----
    if not args.email:
        ap.error("give a .eml file, or use --dir FOLDER to scan a whole folder")

    try:
        email = parse_email(args.email)
    except FileNotFoundError:
        print(f"Error: file not found: {args.email}", file=sys.stderr)
        return 2

    report = analyze(email, get_modules())

    if args.json:
        print(json.dumps(report_to_dict(report, email), indent=2))
    else:
        print(render_text(report, email, use_color))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
