"""Start the downstream and gateway services as separate processes for a workspace.

    from launch import start
    services = start(home)          # creates the workspace and a demo agent on first run
    services.gateway_url            # https://127.0.0.1:<port>
    services.stop()

Or from a shell: python launch.py --home DIR [--gateway-port 8443] (runs until Ctrl-C).
"""
import argparse, subprocess, sys, time
from dataclasses import dataclass
from pathlib import Path
import admin

HERE = Path(__file__).resolve().parent
DEMO_AGENT = 'procurement-agent'


@dataclass
class Services:
    home: Path
    gateway_url: str
    downstream_url: str
    processes: list

    def stop(self):
        for p in self.processes:
            if p.poll() is None: p.terminate()
        for p in self.processes:
            try: p.wait(5)
            except subprocess.TimeoutExpired: p.kill(); p.wait()
            if p.stdout: p.stdout.close()


def ensure_workspace(home, agent_id=DEMO_AGENT):
    if not admin.Workspace(home).exists():
        admin.init(home)
        admin.create_agent(home, agent_id)
    return admin.Workspace(home)


def _spawn(script, args, quiet):
    cmd = [sys.executable, str(HERE / script), *args] + (['--quiet'] if quiet else [])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, cwd=str(HERE))
    line = p.stdout.readline().strip()
    if not line.startswith('LISTENING '):
        p.kill(); raise RuntimeError(f'{script} failed to start: {line or p.wait()}')
    return p, int(line.split()[1])


def start(home, gateway_port=0, downstream_port=0, quiet=True):
    ensure_workspace(home)
    ds, dport = _spawn('downstream.py', ['--home', str(home), '--port', str(downstream_port)], quiet)
    try:
        downstream_url = f'https://127.0.0.1:{dport}'
        gw, gport = _spawn('service.py', ['--home', str(home), '--port', str(gateway_port), '--downstream', downstream_url], quiet)
    except Exception:
        ds.terminate(); raise
    return Services(Path(home), f'https://127.0.0.1:{gport}', downstream_url, [gw, ds])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--home', default='atestra-home'); p.add_argument('--gateway-port', type=int, default=8443)
    a = p.parse_args()
    s = start(a.home, a.gateway_port, quiet=False)
    print(f'Gateway:    {s.gateway_url}\nDownstream: {s.downstream_url} (reachable only with the gateway certificate)\nWorkspace:  {Path(a.home).resolve()}', flush=True)
    try:
        while all(p.poll() is None for p in s.processes): time.sleep(0.5)
    except KeyboardInterrupt: pass
    finally: s.stop()


if __name__ == '__main__': main()
