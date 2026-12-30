import os
import sys
from pathlib import Path

# Must run before the servers are imported: they read their config at import time.
os.environ["HOMELAB_MCP_CONFIG"] = str(Path(__file__).with_name("fixture.toml"))
sys.path.insert(0, str(Path(__file__).parents[1]))
