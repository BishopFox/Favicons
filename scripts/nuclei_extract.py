#!/usr/bin/env python3
"""Extract favicon hashes, descriptions, and CPEs from local Nuclei templates.

Scans ~/nuclei-templates for YAML files containing favicon hashes in
shodan-query (http.favicon.hash:) or fofa-query (icon_hash=) metadata,
extracts descriptions and CPEs, and writes:
  - data/known_favicons.json   (hash → {description, cpe, template})
  - data/unknown_favicons.txt  (hashes with no description)
"""

import csv
import os
import subprocess
import yaml
import re
import json
import argparse
from pathlib import Path
from collections import defaultdict

DEFAULT_TEMPLATES = os.path.expanduser("~/nuclei-templates")
DEFAULT_DATA_DIR = Path(__file__).parent.parent / "data"

# Regex patterns for extracting hashes from metadata values
_RE_SHODAN = re.compile(r'favicon\.hash:["\']?([-\d]+)')
_RE_FOFA   = re.compile(r'icon_hash=["\']?([-\d]+)')

# Regex for DSL favicon matchers: "HASH" == mmh3(base64_py(body))
_RE_DSL_HASH = re.compile(r'"([-\d]+)"\s*==\s*mmh3\(base64_py\(body\)\)')

# Vendors that are packaging/hosting platforms, not the actual software maker.
# When the vendor is blocklisted, descriptions use only the product name.
VENDOR_BLOCKLIST = frozenset({
    "homebrew",
})


def extract_vendor_product_from_cpe(cpe_str):
    if cpe_str and cpe_str.startswith("cpe:2.3:"):
        parts = cpe_str.split(":")
        if len(parts) >= 5:
            return f"cpe:2.3:{parts[2]}:{parts[3]}:{parts[4]}:" + ":".join(["*"] * 7)
    return None


def clean_description(text):
    return text.replace("_", " ").replace("-", " ").title()


def _normalize(s):
    """Strip punctuation for fuzzy vendor/product comparison."""
    return s.lower().replace("-", "").replace("_", "").replace(".", "")


def description_from_cpe(cpe_str):
    """Derive a human-readable description from a CPE string.

    Rules:
      1. Blocklisted vendor  → product only
      2. Vendor == product (after normalising punctuation) → product only
      3. One contains the other → product only (more canonical)
      4. No overlap → "Vendor Product"
    """
    if not cpe_str:
        return None
    parts = cpe_str.split(":")
    if len(parts) < 5:
        return None

    vendor, product = parts[3], parts[4]
    if not vendor or not product or product == "*":
        return None

    if vendor.lower() in VENDOR_BLOCKLIST:
        return clean_description(product)

    vn, pn = _normalize(vendor), _normalize(product)

    if vn == pn or vn in pn or pn in vn:
        return clean_description(product)

    return clean_description(vendor) + " " + clean_description(product)


def nuclei_name_from_cpe(cpe_str: str | None, fallback_product: str | None = None,
                         fallback_name: str | None = None) -> str | None:
    """Derive a kebab-case vendor-product slug from a CPE string.

    cpe:2.3:a:apache:tomcat:...  →  'apache-tomcat'
    cpe:2.3:a:jenkins:jenkins:... →  'jenkins'   (vendor == product → deduplicate)

    Falls back to *fallback_product* (from metadata.product) or the cleaned
    *fallback_name* (from info.name) when no CPE is available.
    Returns None if nothing usable is found.
    """
    if cpe_str:
        parts = cpe_str.split(":")
        if len(parts) >= 5:
            vendor, product = parts[3].strip(), parts[4].strip()
            if vendor and product and product != "*":
                vn, pn = _normalize(vendor), _normalize(product)
                if vendor.lower() in VENDOR_BLOCKLIST or vn == pn or vn in pn or pn in vn:
                    return product.lower().replace("_", "-")
                return f"{vendor.lower().replace('_', '-')}-{product.lower().replace('_', '-')}"

    if fallback_product:
        return fallback_product.lower().replace(" ", "-").replace("_", "-")

    if fallback_name:
        # Strip common suffixes like " - Detect", " Detect", " Panel"
        clean = re.sub(r'\s*[-–]?\s*(detect|panel|login|technology|tech)\s*$',
                       '', fallback_name, flags=re.IGNORECASE).strip()
        return clean.lower().replace(" ", "-").replace("_", "-") or None

    return None


def _prefilter_templates(templates_path: str) -> list[str]:
    """Use grep to find only YAML files that mention favicon hashes."""
    try:
        result = subprocess.run(
            ["grep", "-rl", "-E", r"favicon\.hash|icon_hash|mmh3\(base64_py\(body\)\)",
             "--include=*.yaml", templates_path],
            capture_output=True, text=True, timeout=60,
        )
        return [p for p in result.stdout.strip().split("\n") if p]
    except Exception:
        # Fallback: walk everything (slow)
        return [
            os.path.join(dp, f)
            for dp, _, filenames in os.walk(templates_path)
            for f in filenames
            if f.endswith(".yaml")
        ]


def _extract_dsl_favicon_entries(content: dict, rel_path: str) -> list[tuple[int, dict]]:
    """Extract (hash, data) pairs from DSL favicon matchers.

    Handles templates like favicon-detect.yaml where each matcher looks like:
      type: dsl
      name: "product-name"
      dsl:
        - 'status_code==200 && ("HASH" == mmh3(base64_py(body)))'
    """
    entries = []
    for block in (content.get("http") or []):
        for matcher in (block.get("matchers") or []):
            if matcher.get("type") != "dsl":
                continue
            name = matcher.get("name", "")
            for expr in (matcher.get("dsl") or []):
                for hash_str in _RE_DSL_HASH.findall(str(expr)):
                    description = clean_description(name) if name else "UNKNOWN"
                    entries.append((int(hash_str), {
                        "description": description,
                        "cpe": None,
                        "template": rel_path,
                        "nuclei_name": nuclei_name_from_cpe(None, fallback_name=name),
                    }))
    return entries


def _extract_hashes(metadata: dict) -> list[str]:
    """Pull favicon hashes from shodan-query and fofa-query fields."""
    hashes: list[str] = []
    for key, regex in [("shodan-query", _RE_SHODAN), ("fofa-query", _RE_FOFA)]:
        val = metadata.get(key, "")
        if val:
            hashes.extend(regex.findall(str(val)))
    return hashes


def run(templates_path: str, data_dir: Path):
    if not Path(templates_path).is_dir():
        print(f"Error: nuclei-templates directory not found: {templates_path}")
        print("Clone it with: git clone https://github.com/projectdiscovery/nuclei-templates")
        return

    data_dir.mkdir(parents=True, exist_ok=True)
    known_json_path = data_dir / "known_favicons.json"

    templates = _prefilter_templates(templates_path)
    print(f"Pre-filtered to {len(templates)} candidate YAML files")

    dsl_map = {}           # hash_int → data  (lower priority: from DSL matchers)
    favicon_map = {}       # hash_int → data  (higher priority: from metadata fields)
    collisions = defaultdict(set)

    for template in templates:
        try:
            with open(template, "r", encoding="utf-8") as f:
                content = yaml.safe_load(f)

            if not isinstance(content, dict):
                continue

            metadata = content.get("info", {}).get("metadata", {}) or {}
            hash_strings = _extract_hashes(metadata)
            rel_path = os.path.relpath(template, templates_path)

            if not hash_strings:
                # No metadata hashes — try DSL favicon matchers instead
                for favicon_hash, data in _extract_dsl_favicon_entries(content, rel_path):
                    if favicon_hash not in dsl_map:
                        dsl_map[favicon_hash] = data
                continue

            for hash_str in hash_strings:
                favicon_hash = int(hash_str)
                description = None
                cpe = None

                classification = content.get("info", {}).get("classification", {}) or {}
                raw_cpe = classification.get("cpe")
                cpe = extract_vendor_product_from_cpe(raw_cpe)

                # Prefer CPE-derived description (vendor + product with dedup)
                description = description_from_cpe(cpe)

                # Fallback: template product metadata
                if not description:
                    product = metadata.get("product")
                    if product:
                        description = clean_description(product)

                # Fallback: template name
                if not description:
                    name = content.get("info", {}).get("name", "")
                    if name and name.endswith(" - Detect"):
                        description = name.replace(" - Detect", "").strip()
                        description = clean_description(description)

                description = description or "UNKNOWN"

                if favicon_hash in favicon_map:
                    prev = favicon_map[favicon_hash]["description"]
                    if description != prev:
                        collisions[favicon_hash].update([prev, description])

                favicon_map[favicon_hash] = {
                    "description": description,
                    "cpe": cpe,
                    "template": rel_path,
                    "nuclei_name": nuclei_name_from_cpe(
                        cpe,
                        fallback_product=metadata.get("product"),
                        fallback_name=content.get("info", {}).get("name", ""),
                    ),
                }

        except Exception as e:
            print(f"Failed to parse {template}: {e}")

    # Snapshot which hashes came from DSL (favicon-detect.yaml) before the merge
    dsl_hashes: set[int] = set(dsl_map.keys())

    # Merge: DSL entries provide the base, metadata entries overwrite them
    favicon_map = {**dsl_map, **favicon_map}

    # Write known_favicons.json (consumed by nuclei_import.py)
    known_output = {str(k): v for k, v in favicon_map.items()}
    with open(known_json_path, "w") as f:
        json.dump(known_output, f, indent=2)

    # Sort: not-in-favicon-detect first, then in-favicon-detect;
    # within each group, sort by template path then description
    def sort_key(item: tuple) -> tuple:
        h, d = item
        return (h in dsl_hashes, d["template"], (d["description"] or "").lower())

    sorted_items = sorted(favicon_map.items(), key=sort_key)

    # --- CSV ---
    csv_path = data_dir / "nuclei_comparison.csv"
    fieldnames = ["favicon_hash", "in_favicon_detect", "description", "nuclei_name", "cpe", "template"]
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for hash_val, data in sorted_items:
            writer.writerow({
                "favicon_hash": hash_val,
                "in_favicon_detect": "yes" if hash_val in dsl_hashes else "no",
                "description": data["description"],
                "nuclei_name": data["nuclei_name"] or "",
                "cpe": data["cpe"] or "",
                "template": data["template"],
            })

    # --- Markdown table ---
    md_path = data_dir / "nuclei_comparison.md"
    md_lines = [
        "# Nuclei Favicon Hash Comparison",
        "",
        f"All favicon hashes found across nuclei templates ({len(favicon_map)} total). "
        f"`in_favicon_detect` indicates whether the hash also appears in `favicon-detect.yaml`.",
        "",
        "| Hash | In favicon-detect | Description | Nuclei Name | CPE | Template |",
        "|-----:|:-----------------:|:------------|:------------|:----|:---------|",
    ]
    for hash_val, data in sorted_items:
        in_detect = "yes" if hash_val in dsl_hashes else "no"
        cpe_cell = f"`{data['cpe']}`" if data["cpe"] else ""
        md_lines.append(
            f"| `{hash_val}` | {in_detect} | {data['description']} "
            f"| {data['nuclei_name'] or ''} | {cpe_cell} | {data['template']} |"
        )
    md_path.write_text("\n".join(md_lines) + "\n")

    in_detect_count = len(dsl_hashes)
    not_in_count = len(favicon_map) - sum(1 for h in favicon_map if h in dsl_hashes)

    print(f"\nWrote {len(known_output)} entries to {known_json_path}")
    print(f"Wrote {len(favicon_map)} rows to {csv_path} and {md_path}")
    print(f"  {in_detect_count} in favicon-detect.yaml  |  {not_in_count} not in favicon-detect.yaml")

    if collisions:
        print("\nDetected hash collisions:")
        for h, descriptions in collisions.items():
            print(f"  {h}: {', '.join(descriptions)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract favicon hashes from Nuclei templates.")
    parser.add_argument("--templates", default=DEFAULT_TEMPLATES, help="Path to nuclei-templates directory")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR), help="Output directory for JSON/CSV/MD files")
    args = parser.parse_args()

    run(args.templates, Path(args.data_dir))
