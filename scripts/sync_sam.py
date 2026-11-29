"""Refresh the SAM data iam-trace uses from AWS's aws-sam-translator package (Apache-2.0).

    pip download aws-sam-translator --no-deps -d /tmp/sam
    python scripts/sync_sam.py /tmp/sam/aws_sam_translator-*.whl

Writes src/iamtrace/data/sam_policy_templates.json (each SAM policy template's parameters and policy
statements, exactly as SAM defines them) and src/iamtrace/data/sam_managed_policies.json (the names SAM
accepts for AWS managed policies in the aws partition, and their ARNs).
"""

from __future__ import annotations

import json
import re
import sys
import zipfile
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "src" / "iamtrace" / "data"


def main(wheel: str) -> int:
    with zipfile.ZipFile(wheel) as z:
        tpl = json.loads(z.read("samtranslator/policy_templates_data/policy_templates.json"))
        managed = json.loads(z.read("samtranslator/internal/data/aws_managed_policies.json"))
    version = re.search(r"aws_sam_translator-([\d.]+)", Path(wheel).name)
    templates = {
        name: {"Parameters": sorted((t.get("Parameters") or {}).keys()), "Definition": t["Definition"]}
        for name, t in sorted(tpl["Templates"].items())
    }
    source = f"aws-sam-translator {version.group(1) if version else '?'}"
    (DATA / "sam_policy_templates.json").write_text(
        json.dumps({"source": source, "templates": templates}, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    (DATA / "sam_managed_policies.json").write_text(
        json.dumps({"source": source, "aws": dict(sorted(managed["aws"].items()))}, indent=0, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"{len(templates)} policy templates and {len(managed['aws'])} managed policy names from {source}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
