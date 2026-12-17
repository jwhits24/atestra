"""Atestra agent-side MCP server (stdio).

An MCP client (Claude Code, Claude Desktop, MCP Inspector, ...) talks to this process. Every
tool call becomes a challenge-bound request naming the exact tool and arguments, signed with
the agent's key and sent over mutual TLS to the Atestra gateway service. Only the gateway holds
the certificate the mock procurement service accepts, and it forwards only calls its policy
allows. This process holds the agent's signing key and TLS client certificate, never a
downstream credential.

    python atestra_mcp.py               # starts gateway + downstream as separate processes for this session
    ATESTRA_GATEWAY_URL=https://127.0.0.1:8443 python atestra_mcp.py   # use services already running

State lives in $ATESTRA_HOME, else $CLAUDE_PLUGIN_DATA/server, else ~/.atestra/server.
Mock only: no real purchases, payments or external APIs. Software keys; no hardware claim.
"""
import json, os, signal, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path: sys.path.insert(0, str(HERE))

try:
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
except ImportError:  # fail loudly; never fall back to an unprotected path
    sys.stderr.write('Atestra MCP server needs the "mcp" Python package (>=2.3,<3). '
                     'It is installed into the plugin venv at session start; run /atestra:status for details.\n')
    raise SystemExit(1)

from tools_catalog import TOOLS

AGENT_ID = os.environ.get('ATESTRA_AGENT', 'procurement-agent')
INSTRUCTIONS = (
    'Mock procurement tools protected by the Atestra authorization gateway. Every call is signed by '
    'this agent and checked against a policy the agent cannot edit (allowed tools, approved vendors, '
    'per-order and daily limits). Denied calls return the gateway\'s reasons and a receipt number. '
    'Nothing real is purchased.'
)


def home_dir():
    if os.environ.get('ATESTRA_HOME'): return Path(os.environ['ATESTRA_HOME'])
    if os.environ.get('CLAUDE_PLUGIN_DATA'): return Path(os.environ['CLAUDE_PLUGIN_DATA']) / 'server'
    return Path.home() / '.atestra' / 'server'


def describe(status, reply):
    """Turn a gateway /v1/authorize reply into tool output text, or raise ToolError."""
    reply = reply if isinstance(reply, dict) else {}
    if status != 200:
        raise ToolError(f"Rejected by Atestra gateway (HTTP {status}): {reply.get('error') or 'no reason given'}")
    auth = reply['authorization']['body']
    if auth['decision'] != 'ALLOWED':
        raise ToolError(f"Denied by Atestra gateway: {'; '.join(auth.get('reasons') or ['policy'])} (receipt #{auth['seq']})")
    execution = (reply.get('execution') or {}).get('body') or {}
    if execution.get('outcome') != 'EXECUTED':
        raise ToolError(f"Authorized (receipt #{auth['seq']}) but the procurement service did not execute it: "
                        f"{reply.get('error') or 'no result'}")
    return json.dumps({'result': reply.get('result'), 'atestra': {
        'decision': 'ALLOWED', 'authorization_receipt': auth['seq'], 'execution_receipt': execution.get('seq'),
        'key_assurance': auth.get('key_assurance')}}, indent=2)


class GatewayBackend:
    """Adapter over client.AgentClient. call_tool returns (http_status, reply)."""
    def __init__(self, home, agent_id, gateway_url):
        from client import AgentClient
        self.home, self.agent_id, self.url = home, agent_id, gateway_url
        self.client = AgentClient.from_workspace(home, agent_id, gateway_url)

    def call_tool(self, tool, arguments): return self.client.call_tool(tool, arguments)

    def status(self):
        status, health = self.client.health()
        return {'agent': self.agent_id, 'gateway': self.url, 'gateway_health': health if status == 200 else f'HTTP {status}',
                'key_assurance': 'software (no hardware claim)', 'transport': 'mutual TLS, local dev PKI',
                'note': 'Mock procurement only. No real purchases.'}


def build_server(backend):
    server = MCPServer('atestra', instructions=INSTRUCTIONS, version='1.1.0', log_level=os.environ.get('ATESTRA_LOG_LEVEL', 'WARNING'))

    def call(tool, **arguments):
        try: return describe(*backend.call_tool(tool, arguments))
        except ToolError: raise
        except Exception as e: raise ToolError(f'Atestra gateway error: {e}') from e

    @server.tool(description=TOOLS['list_vendors'][0])
    def list_vendors() -> str: return call('list_vendors')

    @server.tool(description=TOOLS['list_purchase_orders'][0])
    def list_purchase_orders() -> str: return call('list_purchase_orders')

    @server.tool(description=TOOLS['create_purchase_order'][0])
    def create_purchase_order(vendor: str, amount_cents: int, description: str) -> str:
        return call('create_purchase_order', vendor=vendor, amount_cents=amount_cents, description=description)

    @server.tool(description=TOOLS['cancel_purchase_order'][0])
    def cancel_purchase_order(order_id: str) -> str: return call('cancel_purchase_order', order_id=order_id)

    @server.tool(description="Show this agent's Atestra identity, gateway address and key assurance class.")
    def atestra_status() -> str:
        try: return json.dumps(backend.status(), indent=2)
        except Exception as e: raise ToolError(f'Atestra gateway unreachable: {e}') from e

    return server


def main():
    home = home_dir(); home.mkdir(parents=True, exist_ok=True)
    services = None
    url = os.environ.get('ATESTRA_GATEWAY_URL')
    if not url:
        import launch
        services = launch.start(home, quiet=True)
        url = services.gateway_url
        # Stop our gateway and downstream when the MCP client stops us.
        signal.signal(signal.SIGTERM, lambda *_: (services.stop(), os._exit(0)))
    try:
        build_server(GatewayBackend(home, AGENT_ID, url)).run('stdio')
    finally:
        if services: services.stop()


if __name__ == '__main__': main()
