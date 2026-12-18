"""Validate CryptoBOM-Guard CBOM against the official CycloneDX 1.6 JSON schema.

Install: python -m pip install 'jsonschema>=4,<5'
Usage: python cryptobom/validate_cbom.py cryptobom/output/cbom.json
"""
import argparse
import json
import sys
from pathlib import Path
from urllib.request import urlopen

SCHEMA_URL = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json"


def validate(path: Path) -> int:
    try:
        from jsonschema import Draft7Validator, RefResolver
    except ImportError:
        print("ERROR: Install dependency: python -m pip install 'jsonschema>=4,<5>'", file=sys.stderr)
        return 2

    try:
        bom = json.loads(path.read_text(encoding="utf-8"))
        with urlopen(SCHEMA_URL, timeout=20) as response:
            schema = json.load(response)
        Draft7Validator.check_schema(schema)
        resolver = RefResolver.from_schema(schema)
        validator = Draft7Validator(schema, resolver=resolver)
        errors = sorted(validator.iter_errors(bom), key=lambda e: tuple(map(str, e.absolute_path)))
    except (OSError, ValueError, Exception) as exc:
        print(f"ERROR: Validation could not run: {exc}", file=sys.stderr)
        return 2

    if errors:
        print(f"FAIL: {path}: {len(errors)} CycloneDX schema error(s)")
        for error in errors[:20]:
            location = "/".join(map(str, error.absolute_path)) or "(root)"
            print(f"  {location}: {error.message}")
        return 1

    print(f"PASS: {path} conforms to CycloneDX 1.6 JSON Schema")
    print(f"Cryptographic assets: {len(bom.get('components', []))}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a CycloneDX 1.6 CBOM")
    parser.add_argument("files", nargs="+", type=Path, help="CBOM JSON paths")
    args = parser.parse_args()
    statuses = [validate(path) for path in args.files]
    return max(statuses, default=0)


if __name__ == "__main__":
    sys.exit(main())
