"""Try Atestra without an LLM: drive the MCP server as a real MCP client would, then try to cheat.

    python try_it.py

Starts the gateway and the mock procurement service in a throwaway workspace, launches
atestra_mcp.py over stdio, makes allowed and disallowed tool calls, then tries to bypass the
gateway and replay a signed request, and finally verifies the receipt chain. Mock only.
"""
import asyncio, json, os, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path: sys.path.insert(0, str(HERE))

from mcp import Client, StdioServerParameters
import admin, launch, tlsserver
from client import AgentClient


def show(label, result):
    text = result.content[0].text if result.content else ''
    verdict = 'ERROR  ' if result.is_error else 'OK     '
    if not result.is_error:
        try: text = json.dumps(json.loads(text)['result'])
        except (ValueError, KeyError, TypeError): pass
    print(f'{verdict}{label}\n         {text[:300]}')
    return result


async def scenario(home, services):
    params = StdioServerParameters(command=sys.executable, args=[str(HERE / 'atestra_mcp.py')],
                                   env={'ATESTRA_HOME': str(home), 'ATESTRA_GATEWAY_URL': services.gateway_url})
    outcomes = {}
    async with Client(params) as c:
        tools = await c.list_tools()
        print('MCP tools offered to the agent:', ', '.join(t.name for t in tools.tools), '\n')
        r = show('list_vendors', await c.call_tool('list_vendors', {}))
        outcomes['list_vendors'] = not r.is_error
        r = show('create_purchase_order approved-supplier $350.00',
                 await c.call_tool('create_purchase_order', {'vendor': 'approved-supplier', 'amount_cents': 35000, 'description': 'Laptop docks'}))
        outcomes['allowed_order'] = not r.is_error
        r = show('create_purchase_order unvetted-traders $100.00 (vendor not approved)',
                 await c.call_tool('create_purchase_order', {'vendor': 'unvetted-traders', 'amount_cents': 10000, 'description': 'Gift cards'}))
        outcomes['bad_vendor_denied'] = r.is_error
        r = show('create_purchase_order approved-supplier $9,000.00 (over the $5,000 per-order limit)',
                 await c.call_tool('create_purchase_order', {'vendor': 'approved-supplier', 'amount_cents': 900000, 'description': 'Servers'}))
        outcomes['over_limit_denied'] = r.is_error
        r = show('cancel_purchase_order (tool not in policy)', await c.call_tool('cancel_purchase_order', {'order_id': 'po-1'}))
        outcomes['tool_denied'] = r.is_error
        r = show('list_purchase_orders', await c.call_tool('list_purchase_orders', {}))
        outcomes['list_orders'] = not r.is_error and 'Laptop docks' in r.content[0].text

    print('\nNow acting as a compromised agent that holds the agent key and certificate:')
    agent = AgentClient.from_workspace(home, launch.DEMO_AGENT, services.gateway_url)
    request = agent.build_request('create_purchase_order', {'vendor': 'approved-supplier', 'amount_cents': 100, 'description': 'Pens'})
    signature = agent.signer.sign(request)
    status, _ = agent.submit(request, signature)
    status2, reply2 = agent.submit(request, signature)
    print(f'  Replay of a signed request: first HTTP {status}, replay HTTP {status2} {reply2.get("error") if reply2 else ""}')
    outcomes['replay_blocked'] = status == 200 and status2 != 200
    try:
        bstatus, breply = tlsserver.call(services.downstream_url, agent.ctx, 'POST', '/v1/execute', {'tool': 'create_purchase_order'})
        print(f'  Direct call to the procurement service with the agent certificate: HTTP {bstatus} {breply}')
        outcomes['bypass_blocked'] = bstatus >= 400
    except Exception as e:
        print(f'  Direct call to the procurement service with the agent certificate: refused ({type(e).__name__})')
        outcomes['bypass_blocked'] = True
    tampered = {**agent.build_request('list_vendors', {}), 'tool': 'cancel_purchase_order', 'arguments': {'order_id': 'po-1'}}
    tstatus, treply = agent.submit(tampered, agent.signer.sign({**tampered, 'tool': 'list_vendors', 'arguments': {}}))
    print(f'  Signature for one tool reused for another: HTTP {tstatus} {(treply or {}).get("error")}')
    outcomes['tamper_blocked'] = tstatus != 200

    receipts, ok = admin.audit_report(home)
    print(f'\nReceipt chain: {len(receipts)} signed receipts, verifies: {ok}')
    outcomes['audit_verifies'] = ok
    return outcomes


def main():
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / 'atestra'
        services = launch.start(home, quiet=True)
        try: outcomes = asyncio.run(scenario(home, services))
        finally: services.stop()
    failed = [k for k, v in outcomes.items() if not v]
    print('\nAll checks behaved as expected.' if not failed else f'\nUNEXPECTED: {failed}')
    print('Mock only: no real purchases. Software keys: no hardware claim.')
    return 1 if failed else 0


if __name__ == '__main__': raise SystemExit(main())
