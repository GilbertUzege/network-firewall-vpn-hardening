#!/usr/bin/env python3
"""Compare two Lynis report files (before vs after hardening) and print a Markdown summary.

Usage:
    python3 lynis_compare.py results/lynis-before-srv01.dat results/lynis-after-srv01.dat \
        > results/lynis-srv01-comparison.md

Lynis writes machine-readable results to /var/log/lynis-report.dat (or --report-file).
Each line is key=value; repeated keys use key[]=value, and findings look like
    warning[]=SSH-7408|Description|details|solution|
    suggestion[]=AUTH-9230|Description|details|solution|
"""
import sys
from collections import OrderedDict
from pathlib import Path


def parse(path):
    data = {"_multi": {}}
    for raw in Path(path).read_text(errors="replace").splitlines():
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        key, _, value = raw.partition("=")
        if key.endswith("[]"):
            data["_multi"].setdefault(key[:-2], []).append(value)
        else:
            data[key] = value
    return data


def findings(report, kind):
    """Return OrderedDict test_id -> description for warnings or suggestions."""
    out = OrderedDict()
    for entry in report["_multi"].get(kind, []):
        parts = entry.split("|")
        test_id = parts[0].strip()
        desc = parts[1].strip() if len(parts) > 1 else ""
        detail = parts[2].strip() if len(parts) > 2 and parts[2].strip() not in ("", "-") else ""
        key = f"{test_id}|{desc}"
        out[key] = (test_id, desc + (f" ({detail})" if detail else ""))
    return out


def md_escape(text):
    return text.replace("|", "\\|")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    before, after = parse(sys.argv[1]), parse(sys.argv[2])

    def num(rep, key):
        try:
            return int(rep.get(key, "0"))
        except ValueError:
            return 0

    def tests(rep):
        return len([t for t in rep.get("tests_executed", "").split("|") if t])

    hb, ha = num(before, "hardening_index"), num(after, "hardening_index")
    wb, wa = findings(before, "warning"), findings(after, "warning")
    sb, sa = findings(before, "suggestion"), findings(after, "suggestion")

    host = after.get("hostname", before.get("hostname", "?"))
    print(f"# Lynis compliance comparison: `{host}`\n")
    print(f"Lynis {after.get('lynis_version', '?')} on {after.get('os_name', '?')} "
          f"{after.get('os_version', '?')}. Before: {before.get('report_datetime_start', '?')}, "
          f"after: {after.get('report_datetime_start', '?')}.\n")
    print("| Metric | Before | After | Change |")
    print("|---|---|---|---|")
    print(f"| **Hardening index** | **{hb}** | **{ha}** | **{ha - hb:+d}** |")
    print(f"| Warnings | {len(wb)} | {len(wa)} | {len(wa) - len(wb):+d} |")
    print(f"| Suggestions | {len(sb)} | {len(sa)} | {len(sa) - len(sb):+d} |")
    print(f"| Tests executed | {tests(before)} | {tests(after)} | {tests(after) - tests(before):+d} |")

    def section(title, keys, source):
        print(f"\n## {title} ({len(keys)})\n")
        if not keys:
            print("_none_")
            return
        print("| Test | Finding |")
        print("|---|---|")
        for k in keys:
            test_id, desc = source[k]
            print(f"| [{test_id}](https://cisofy.com/lynis/controls/{test_id}/) | {md_escape(desc)} |")

    section("Warnings resolved", [k for k in wb if k not in wa], wb)
    section("Warnings remaining", list(wa), wa)
    section("New warnings (investigate)", [k for k in wa if k not in wb], wa)
    section("Suggestions resolved", [k for k in sb if k not in sa], sb)
    section("Suggestions remaining (accepted risk or future work)", list(sa), sa)


if __name__ == "__main__":
    main()
