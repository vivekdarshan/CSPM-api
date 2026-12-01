"""Write the files the frontend shares with the API.

  python -m scripts.export_openapi

openapi.json                                    the API contract
../CSPM-frontend/public/aws/vigil-read-only-role.yaml   demo copy of the template
"""

import json
from pathlib import Path

from app.aws.permissions import cloudformation_template
from app.main import create_app

ROOT = Path(__file__).parents[1]
OPENAPI = ROOT / "openapi.json"
TEMPLATE = ROOT.parent / "CSPM-frontend" / "public" / "aws" / "vigil-read-only-role.yaml"


def contract() -> str:
    return json.dumps(create_app().openapi(), indent=2) + "\n"


if __name__ == "__main__":
    OPENAPI.write_text(contract(), encoding="utf-8", newline="\n")
    print(f"Wrote {OPENAPI}")
    if TEMPLATE.parent.is_dir():
        TEMPLATE.write_text(cloudformation_template(), encoding="utf-8", newline="\n")
        print(f"Wrote {TEMPLATE}")
