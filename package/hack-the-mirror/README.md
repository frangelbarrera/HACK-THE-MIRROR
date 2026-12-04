# hack-the-mirror

Node.js launcher for the HACK THE MIRROR read-only MCP server.

HACK THE MIRROR is a defensive, operator-controlled assessment platform for declarative simulation twins and operator-supplied offline evidence. It does not exploit systems, perform autonomous actions, or provide unrestricted live access.

## Requirements

- Node.js 18 or newer
- Python 3.10 or newer
- The HACK THE MIRROR Python package with the MCP extra

Install the Python engine:

```bash
python -m pip install "hack-the-mirror[mcp]"