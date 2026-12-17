"""End-to-end tests for the agent-side MCP server. Real subprocesses, real stdio MCP, mutual TLS. Simulated keys only."""
import asyncio, json, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from mcp import Client, StdioServerParameters
except ImportError:  # pragma: no cover
    Client = None

import launch, try_it


def service_pids(home):
    """PIDs of gateway/downstream processes started for this workspace."""
    out = subprocess.run(['ps', '-eo', 'pid,args'], capture_output=True, text=True).stdout
    return [l.split()[0] for l in out.splitlines() if str(home) in l and ('service.py' in l or 'downstream.py' in l)]


@unittest.skipIf(Client is None, 'mcp package not installed')
class MCPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)

    def test_scenario_against_running_services(self):
        home = Path(self.tmp.name) / 'ws'
        services = launch.start(home, quiet=True); self.addCleanup(services.stop)
        outcomes = asyncio.run(try_it.scenario(home, services))
        self.assertEqual([k for k, v in outcomes.items() if not v], [], outcomes)

    def test_plugin_mode_starts_and_stops_its_own_services(self):
        data = Path(self.tmp.name) / 'plugin-data'
        env = {'CLAUDE_PLUGIN_DATA': str(data), 'PATH': os.environ.get('PATH', '')}

        async def run():
            async with Client(StdioServerParameters(command=sys.executable, args=[str(ROOT / 'atestra_mcp.py')], env=env)) as c:
                self.assertEqual(len(service_pids(data / 'server')), 2)
                status = await c.call_tool('atestra_status', {})
                self.assertFalse(status.is_error, status.content)
                self.assertEqual(json.loads(status.content[0].text)['gateway_health'], {'ok': True})
                ok = await c.call_tool('create_purchase_order', {'vendor': 'northwind-office', 'amount_cents': 1200, 'description': 'Paper'})
                self.assertFalse(ok.is_error, ok.content)
                self.assertEqual(json.loads(ok.content[0].text)['atestra']['decision'], 'ALLOWED')
                bad = await c.call_tool('create_purchase_order', {'vendor': 'shell-company-llc', 'amount_cents': 1200, 'description': 'Paper'})
                self.assertTrue(bad.is_error)
                self.assertIn('vendor not approved', bad.content[0].text)

        asyncio.run(run())
        self.assertTrue((data / 'server' / 'config.json').exists())
        for _ in range(50):
            if not service_pids(data / 'server'): break
            time.sleep(0.1)
        self.assertEqual(service_pids(data / 'server'), [], 'gateway/downstream left running after MCP server exit')

    def test_daily_limit_via_mcp(self):
        home = Path(self.tmp.name) / 'ws'
        services = launch.start(home, quiet=True); self.addCleanup(services.stop)

        async def run():
            env = {'ATESTRA_HOME': str(home), 'ATESTRA_GATEWAY_URL': services.gateway_url, 'PATH': os.environ.get('PATH', '')}
            async with Client(StdioServerParameters(command=sys.executable, args=[str(ROOT / 'atestra_mcp.py')], env=env)) as c:
                results = [await c.call_tool('create_purchase_order', {'vendor': 'approved-supplier', 'amount_cents': 500000, 'description': f'Batch {i}'}) for i in range(5)]
                return [r.is_error for r in results], results[-1].content[0].text

        errors, last = asyncio.run(run())
        self.assertEqual(errors, [False, False, False, False, True])  # $20,000/day = four $5,000 orders
        self.assertIn('daily', last)


if __name__ == '__main__': unittest.main()
