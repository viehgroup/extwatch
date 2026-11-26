"""Keep extwatch's list of extensions Microsoft removed from the VS Marketplace current.

    python tools/update_data.py            # update extwatch/data/removed.json in place
    python tools/update_data.py --check    # report what would change, write nothing

Source: Microsoft's own list, github.com/microsoft/vsmarketplace, RemovedPackages.md.
VS Code uninstalls these automatically; Cursor, Windsurf, VSCodium and other editors
that use other marketplaces don't, so a removed extension can stay installed there.

Only removals that matter for security are kept: malware, impersonation, typo-squatting,
spam, untrustworthy publishers and expired publisher domains. Owner requests,
deprecations and copyright removals are left out.

The run stops with an error, and changes nothing, if the list looks wrong: a row it
can't read, far fewer entries than before, or too few overall.
"""

import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "extwatch", "data", "removed.json")
SOURCE = "https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md"
SOURCE_PAGE = "https://github.com/microsoft/vsmarketplace/blob/main/RemovedPackages.md"
MIN_ENTRIES = 1500
MAX_SHRINK = 0.05  # refuse if the list loses more than 5% at once
ID = re.compile(r"^[A-Za-z0-9][\w.-]*\.[\w.-]+$")
DATE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})$")
SECURITY = ("malware", "potentially malicious", "impersonation", "typo-squatting", "typosquatting",
            "spam", "untrustworthy", "expired domain")


class SourceError(Exception):
    """The list looks wrong; refuse to publish."""


def fetch(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "extwatch-data-updater"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(10 * 1024 * 1024)


def reasons(kind: str):
    """'Spam / Malware' -> ['spam', 'malware'], keeping only security reasons."""
    parts = [p.strip().lower() for p in re.split(r"[,/;]| and ", kind) if p.strip()]
    return [p.replace("typosquatting", "typo-squatting") for p in parts if p in SECURITY]


def parse(markdown: str) -> dict:
    out = {}
    for n, line in enumerate(markdown.splitlines(), 1):
        if not line.lstrip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells[0] == "Extension Identifier" or set(cells[0]) <= set("-: "):
            continue
        if len(cells) != 3:
            raise SourceError(f"line {n}: expected 3 columns, found {len(cells)}")
        ext_id, date, kind = cells
        m = DATE.match(date)
        if not ID.match(ext_id) or not m:
            raise SourceError(f"line {n}: can't read {line.strip()[:80]!r}")
        why = reasons(re.sub(r"\s+", " ", kind))
        if not why:
            continue
        month, day, year = map(int, m.groups())
        iso = f"{year:04d}-{month:02d}-{day:02d}"
        key = ext_id.lower()
        prev = out.get(key)
        if prev:  # removed more than once: keep the latest date and every reason
            prev["date"] = max(prev["date"], iso)
            prev["reasons"] = sorted(set(prev["reasons"]) | set(why))
        else:
            out[key] = {"date": iso, "reasons": sorted(set(why))}
    return dict(sorted(out.items()))


def check(old: dict, new: dict):
    if len(new) < MIN_ENTRIES:
        raise SourceError(f"only {len(new)} entries parsed (expected at least {MIN_ENTRIES})")
    if old and len(new) < len(old) * (1 - MAX_SHRINK):
        raise SourceError(f"the list shrank from {len(old)} to {len(new)} entries")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="report changes without writing")
    ap.add_argument("--file", help="read RemovedPackages.md from this file instead of GitHub")
    args = ap.parse_args(argv)
    old = {}
    if os.path.exists(DATA):
        with open(DATA, encoding="utf-8") as fh:
            old = json.load(fh).get("extensions", {})
    try:
        text = open(args.file, encoding="utf-8").read() if args.file else fetch(SOURCE).decode("utf-8")
        new = parse(text)
        check(old, new)
    except (SourceError, OSError, UnicodeDecodeError) as e:
        print(f"update_data: stopped, nothing changed: {e}", file=sys.stderr)
        return 2
    added = sorted(set(new) - set(old))
    if new == old:
        print("update_data: already up to date")
        return 0
    note = f"{len(added)} newly removed extension(s)" + (f": {', '.join(added[:8])}" if added else "") + \
        (" and more" if len(added) > 8 else "") + f"; {len(new)} in total"
    print("update_data: " + note)
    if args.check:
        return 0
    with open(DATA, "w", encoding="utf-8") as fh:
        json.dump({"source": SOURCE_PAGE, "retrieved": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                   "extensions": new}, fh, indent=0, sort_keys=True)
        fh.write("\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"## extwatch data update\n\n- {note}\n")
    with open(os.path.join(HERE, "..", ".data-changes.txt"), "w", encoding="utf-8") as fh:
        fh.write(note[:900] + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
