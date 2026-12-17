"""Agent-side client for the gateway service. Holds the agent's signing key and TLS client certificate.

    from client import AgentClient
    c = AgentClient.from_workspace(home, 'procurement-agent', 'https://127.0.0.1:8443')
    status, reply = c.call_tool('create_purchase_order', {'vendor': 'approved-supplier', 'amount_cents': 35000, 'description': 'Laptops'})
    # reply == {"authorization": receipt, "execution": receipt|None, "result": obj|None, "error": str|None}
"""
from pathlib import Path
import pki, tlsserver
from agent import SoftwareSigner


class GatewayError(Exception):
    def __init__(self, status, message): super().__init__(f'{status}: {message}'); self.status = status


class AgentClient:
    def __init__(self, agent_id, gateway_url, signer, tls_cert, tls_key, gateway_ca):
        self.agent_id, self.url, self.signer = agent_id, gateway_url, signer
        self.ctx = tlsserver.client_context(tls_cert, tls_key, gateway_ca)

    @classmethod
    def from_dir(cls, agent_dir, agent_id, gateway_url):
        d = Path(agent_dir)
        return cls(agent_id, gateway_url, SoftwareSigner(pki.load_private(d / 'signing.key')),
                   d / 'tls-client.crt', d / 'tls-client.key', d / 'gateway-ca.crt')

    @classmethod
    def from_workspace(cls, home, agent_id, gateway_url):
        return cls.from_dir(Path(home) / 'agents' / agent_id, agent_id, gateway_url)

    def challenge(self):
        status, reply = tlsserver.call(self.url, self.ctx, 'POST', '/v1/challenge', {'agent': self.agent_id})
        if status != 200: raise GatewayError(status, (reply or {}).get('error'))
        return reply

    def submit(self, request, signature):
        """POST /v1/authorize. Returns (http_status, reply). 200 means a decision receipt was issued (ALLOWED or DENIED)."""
        return tlsserver.call(self.url, self.ctx, 'POST', '/v1/authorize', {'request': request, 'signature': signature})

    def build_request(self, tool, arguments):
        return {**self.challenge(), 'agent': self.agent_id, 'tool': tool, 'arguments': arguments}

    def call_tool(self, tool, arguments):
        """Challenge, sign and submit one tool call. Returns (http_status, reply)."""
        request = self.build_request(tool, arguments)
        return self.submit(request, self.signer.sign(request))

    def health(self):
        return tlsserver.call(self.url, self.ctx, 'GET', '/v1/health')
