import os
from pathlib import Path

# Must run before homelab_mcp is imported: the servers read their config at import time.
os.environ["HOMELAB_MCP_CONFIG"] = str(Path(__file__).with_name("fixture.toml"))
