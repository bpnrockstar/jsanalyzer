"""
Payloads module for JSAnalyzer.
"""

from jsanalyzer.payloads.smart_payloads import (
    SmartPayloadGenerator,
    PayloadContext,
    enrich_findings_with_payloads
)

__all__ = [
    "SmartPayloadGenerator",
    "PayloadContext",
    "enrich_findings_with_payloads"
]
