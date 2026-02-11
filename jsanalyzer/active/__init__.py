"""
Active testing module for JSAnalyzer.

IMPORTANT: Active testing sends requests to target applications.
Only use with explicit authorization.
"""

from jsanalyzer.active.postmessage_fuzzer import (
    PostMessageFuzzer,
    PostMessageHandler,
    FuzzResult,
    fuzz_postmessage_handlers
)
from jsanalyzer.active.graphql_prober import (
    GraphQLAuthProber,
    GraphQLEndpoint,
    GraphQLProbeResult,
    probe_graphql_endpoints
)
from jsanalyzer.active.idor_fuzzer import (
    IDORFuzzer,
    IDOREndpoint,
    IDORTestResult,
    fuzz_idor_endpoints
)

__all__ = [
    "PostMessageFuzzer",
    "PostMessageHandler",
    "FuzzResult",
    "fuzz_postmessage_handlers",
    "GraphQLAuthProber",
    "GraphQLEndpoint",
    "GraphQLProbeResult",
    "probe_graphql_endpoints",
    "IDORFuzzer",
    "IDOREndpoint",
    "IDORTestResult",
    "fuzz_idor_endpoints"
]
