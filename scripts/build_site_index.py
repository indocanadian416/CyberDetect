#!/usr/bin/env python3
"""Build site/hunts.json from hunts/CD-*.md.

Runs in GitHub Actions on every push to main (see .github/workflows/pages.yml),
so any new hunt file added by the daily run appears on the site automatically.
Standard library only.
"""
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HUNTS = ROOT / "hunts"
OUT = ROOT / "site" / "hunts.json"

TITLE_RE = re.compile(r"^#\s+(CD-\d+)\s*[·\-:]\s*(.+?)\s*$")
FIELD_RE = re.compile(r"^\|\s*\*\*(.+?)\*\*\s*\|\s*(.*?)\s*\|\s*$")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# "T1190 Exploit Public-Facing Application" -> name up to the next comma / slash-ID
TECH_NAME_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\s+([A-Z][^,;()]*?)(?=\s*(?:,|;|\(|/\s*T\d|$))")


def plain(md: str) -> str:
    """Strip light Markdown so text is safe to show as plain text."""
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", md)
    s = re.sub(r"[*_`]+", "", s)
    s = s.replace("<br>", " ")
    return re.sub(r"\s+", " ", s).strip()


def platforms(headings):
    found = []
    joined = " ".join(headings).lower()
    if "sentinel" in joined:
        found.append("Sentinel")
    if "defender" in joined:
        found.append("Defender")
    if "crowdstrike" in joined or "(cql)" in joined:
        found.append("CrowdStrike")
    return found


def parse(path: Path):
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    m = TITLE_RE.match(lines[0]) if lines else None
    if not m:
        print(f"skip (no title): {path.name}", file=sys.stderr)
        return None
    hid, title = m.group(1), plain(m.group(2))

    fields = {}
    for ln in lines[1:40]:
        f = FIELD_RE.match(ln)
        if f:
            fields[f.group(1).strip().lower()] = f.group(2)

    headings = [ln[3:].strip() for ln in lines if ln.startswith("## ")]
    kql = len(re.findall(r"^```kql\s*$", text, re.M))
    # CrowdStrike blocks are bare ``` fences opened under a CrowdStrike heading
    cql = 0
    section = ""
    in_code = False
    for ln in lines:
        if ln.startswith("## "):
            section = ln.lower()
        if ln.startswith("```"):
            if not in_code and ("crowdstrike" in section or "(cql)" in section):
                cql += 1
            in_code = not in_code

    threat = fields.get("threat / cve", "")
    mitre = fields.get("mitre att&ck", "")
    summary = plain(fields.get("hunts for", ""))
    category = plain(fields.get("category", "")) or "Uncategorized"
    date = plain(fields.get("first published", ""))[:10]

    names = {}
    for tid, name in TECH_NAME_RE.findall(mitre):
        names.setdefault(tid, plain(name))
    techniques = sorted(set(TECH_RE.findall(mitre)))

    cves = list(dict.fromkeys(CVE_RE.findall(threat + " " + title)))
    blob = (title + " " + threat + " " + summary).lower()
    tags = []
    if "kev" in blob:
        tags.append("KEV")
    if category.lower().startswith("exposure") or "exposure check" in title.lower():
        tags.append("CVE Sweep")
    if "ransomware" in blob or "extortion" in blob:
        tags.append("Ransomware")
    if re.search(r"\b(ot|ics|plc|scada|hmi|modbus|codesys)\b", blob):
        tags.append("OT / ICS")
    if any(h.lower().startswith("indicators") for h in headings) or "ioc" in blob:
        tags.append("IOCs")

    return {
        "id": hid,
        "num": int(hid.split("-")[1]),
        "title": title,
        "file": path.name,
        "summary": summary,
        "threat": plain(threat),
        "category": category,
        "date": date,
        "platforms": platforms(headings),
        "kql": kql,
        "cql": cql,
        "cves": cves,
        "techniques": [{"id": t, "name": names.get(t, "")} for t in techniques],
        "tags": tags,
    }


def main():
    hunts = [h for h in (parse(p) for p in sorted(HUNTS.glob("CD-*.md"))) if h]
    hunts.sort(key=lambda h: (h["date"], h["num"]), reverse=True)
    sigma = sorted(p.name for p in (ROOT / "sigma").glob("*.yml")) if (ROOT / "sigma").is_dir() else []
    data = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": "indocanadian416/CyberDetect",
        "branch": "main",
        "count": len(hunts),
        "sigma": sigma,
        "hunts": hunts,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(hunts)} hunts, {len(sigma)} sigma rules")


if __name__ == "__main__":
    main()
