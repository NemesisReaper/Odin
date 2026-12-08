"""Export the FastAPI OpenAPI schema to a JSON file (used by `make openapi`)."""

import json
import sys
from pathlib import Path

from services.api.main import app


def main() -> None:
    out_path = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/api/openapi.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    schema = app.openapi()
    out_path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote OpenAPI schema to {out_path}")


if __name__ == "__main__":
    main()
