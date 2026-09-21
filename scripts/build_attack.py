"""Rebuild the shipped ATT&CK extract from MITRE's official STIX 2.1 bundle.

    .venv/bin/python scripts/build_attack.py enterprise-attack-19.2.json
    .venv/bin/python scripts/build_attack.py --download 19.2

`--download` fetches the versioned bundle from github.com/mitre-attack/attack-stix-data (about
54 MB) and prints its SHA-256, so the extract can be traced to the exact input. The output is
data/attack/enterprise-attack-<version>.min.json.gz, written deterministically (sorted keys, gzip
mtime 0): rebuilding from the same bundle gives the same bytes. Then point
`BANTEAY_ATTACK_FILE` (or the default in config.py) at the new file and run `banteay attack seed`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import sys
from pathlib import Path

import httpx

from banteay.sources.attack import extract_bundle, parse_catalogue

ROOT = Path(__file__).resolve().parents[1]
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{v}.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bundle", nargs="?", help="a downloaded enterprise-attack-<version>.json")
    parser.add_argument("--download", metavar="VERSION", help="download this version from MITRE's repository")
    parser.add_argument("--out-dir", default=str(ROOT / "data" / "attack"))
    args = parser.parse_args(argv)
    if args.download:
        response = httpx.get(URL.format(v=args.download), timeout=120, follow_redirects=True)
        response.raise_for_status()
        raw = response.content
        source = URL.format(v=args.download)
    elif args.bundle:
        raw = Path(args.bundle).read_bytes()
        source = args.bundle
    else:
        parser.error("give a bundle file or --download VERSION")

    extract = extract_bundle(json.loads(raw))
    extract["source"] = {"bundle": Path(source).name, "sha256": hashlib.sha256(raw).hexdigest()}
    catalogue = parse_catalogue(extract)
    if catalogue.skipped:
        print(f"refusing to write: the parser would skip entries of our own extract: {catalogue.skipped}", file=sys.stderr)
        return 1
    version = extract["attack_version"] or "unknown"
    out = Path(args.out_dir) / f"enterprise-attack-{version}.min.json.gz"
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(json.dumps(extract, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    out.write_bytes(buffer.getvalue())
    print(f"ATT&CK {version} from {source}\n  bundle sha256 {extract['source']['sha256']}")
    print(f"  {len(extract['tactics'])} tactics, {len(extract['techniques'])} techniques, {len(extract['groups'])} groups, "
          f"{len(extract['software'])} software, {len(extract['uses'])} uses, {len(extract['revoked_map'])} revoked ids")
    print(f"  wrote {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out} ({out.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
