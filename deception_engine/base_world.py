"""Active world identity and the retained HR generator baseline."""
from pathlib import Path
import yaml

SCHEMAS_DIR = Path(__file__).parent / "schemas"
RETAIL_WORLD = yaml.safe_load((SCHEMAS_DIR / "brightcart_retail.yaml").read_text(encoding="utf-8"))
ACTIVE_WORLD = RETAIL_WORLD
WORLD_ID = ACTIVE_WORLD["world_id"]
WORLD_VERSION = ACTIVE_WORLD["world_version"]
SERVER_PERSONAS = ACTIVE_WORLD["server_personas"]

HR_WORLD = yaml.safe_load((SCHEMAS_DIR / "hr.yaml").read_text(encoding="utf-8"))
REFERENCE_DATE = HR_WORLD["organization"]["reference_date"]
HR_TABLE_COUNTS = {name: table["row_count"] for name, table in HR_WORLD["tables"].items()}
