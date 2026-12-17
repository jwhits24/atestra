"""Mock MCP tool catalog shared by the gateway (argument schemas) and the MCP server (descriptions).

This is protocol data, not a trust decision: the gateway enforces policy, the mock tool
service only executes calls carrying a gateway-signed ALLOWED authorization receipt.
"""

MAX_TEXT = 200

# tool name -> (description, {argument: type})
TOOLS = {
    'list_vendors': ('List vendors known to the mock procurement system.', {}),
    'list_purchase_orders': ('List purchase orders created in the mock procurement system.', {}),
    'create_purchase_order': (
        'Create a purchase order with a vendor. amount_cents is an integer number of US cents. '
        'Mock only: no money moves.',
        {'vendor': str, 'amount_cents': int, 'description': str},
    ),
    'cancel_purchase_order': ('Cancel an existing purchase order by id.', {'order_id': str}),
}

# Tools whose amount_cents counts against transaction and daily limits.
SPENDING_TOOLS = {'create_purchase_order'}


def validate_arguments(tool, arguments):
    """Raise ValueError unless arguments exactly match the tool's schema."""
    if tool not in TOOLS: raise ValueError('unknown tool')
    schema = TOOLS[tool][1]
    if not isinstance(arguments, dict) or set(arguments) != set(schema): raise ValueError('invalid tool arguments')
    for name, kind in schema.items():
        value = arguments[name]
        if type(value) is not kind: raise ValueError(f'invalid type for argument {name}')
        if kind is str and not 0 < len(value) <= MAX_TEXT: raise ValueError(f'argument {name} must be 1-{MAX_TEXT} characters')
        if kind is int and abs(value) > 10**15: raise ValueError(f'argument {name} out of range')


# Demo policy enrolled for the default agent. cancel_purchase_order is deliberately absent (tool-level deny).
DEMO_VENDORS = ['approved-supplier', 'northwind-office']
DEMO_POLICY = {'tools': {
    'list_vendors': {'args': {}},
    'list_purchase_orders': {'args': {}},
    'create_purchase_order': {
        'args': {'vendor': {'type': 'string', 'enum': DEMO_VENDORS},
                 'amount_cents': {'type': 'integer', 'min': 1, 'max': 500000},
                 'description': {'type': 'string', 'max_length': MAX_TEXT}},
        'daily_total': {'arg': 'amount_cents', 'max': 2000000}},
}}

# Vendors the mock procurement system knows about (more than the demo policy approves).
MOCK_VENDORS = DEMO_VENDORS + ['unvetted-traders', 'shell-company-llc']
