"""
Taint Validator — shared utility for detectors to query pre-computed taint flows.

Usage in detectors:
    from jsanalyzer.analysis.taint_validator import TaintValidator

    taint = TaintValidator(parsed_file)
    if taint.has_user_input_flow(sink_line=42):
        # Confirmed: user input reaches this line
    if taint.has_flow_to_sink('eval'):
        # Confirmed: user input reaches an eval sink
"""

import logging
from typing import List, Optional, Set
from jsanalyzer.analysis.taint_engine import TaintFlow, TaintType

logger = logging.getLogger(__name__)


class TaintValidator:
    """
    Provides a query interface over pre-computed InverseTaintEngine results.

    Expected usage:
        parsed_file._taint_flows is populated by the scanner before detectors run.
        Each detector creates TaintValidator(parsed_file) to query flows.
    """

    def __init__(self, parsed_file):
        self.flows: List[TaintFlow] = getattr(parsed_file, '_taint_flows', None) or []
        self._flows_by_sink_line: dict = {}
        self._flows_by_sink_name: dict = {}
        self._index_flows()

    def _index_flows(self):
        """Build lookup indices for fast queries."""
        for flow in self.flows:
            # Index by sink line
            line = flow.sink.line
            if line:
                if line not in self._flows_by_sink_line:
                    self._flows_by_sink_line[line] = []
                self._flows_by_sink_line[line].append(flow)

            # Index by sink name
            name = flow.sink.name
            if name:
                if name not in self._flows_by_sink_name:
                    self._flows_by_sink_name[name] = []
                self._flows_by_sink_name[name].append(flow)

    @property
    def has_flows(self) -> bool:
        """Whether any taint flows were found at all."""
        return len(self.flows) > 0

    def has_user_input_flow(self, sink_line: int, tolerance: int = 3) -> bool:
        """Check if any taint flow reaches within ±tolerance lines of sink_line.

        Args:
            sink_line: Line number of the sink/vulnerable pattern
            tolerance: Allow ±N lines of slack (AST line numbers may vary)
        """
        for line in range(sink_line - tolerance, sink_line + tolerance + 1):
            if line in self._flows_by_sink_line:
                return True
        return False

    def has_flow_to_sink(self, sink_name: str) -> bool:
        """Check if any taint flow reaches a sink matching the given name."""
        if sink_name in self._flows_by_sink_name:
            return True
        # Partial match: e.g. "eval" matches "eval" or "Function"
        for name in self._flows_by_sink_name:
            if sink_name in name or name in sink_name:
                return True
        return False

    def get_flows_near_line(self, line: int, tolerance: int = 5) -> List[TaintFlow]:
        """Get all taint flows whose sink is near the given line."""
        results = []
        for l in range(line - tolerance, line + tolerance + 1):
            results.extend(self._flows_by_sink_line.get(l, []))
        return results

    def get_source_types_near_line(self, line: int, tolerance: int = 5) -> Set[str]:
        """Get the set of taint source types flowing to near this line."""
        types = set()
        for flow in self.get_flows_near_line(line, tolerance):
            types.add(flow.source.taint_type.value if hasattr(flow.source.taint_type, 'value') else str(flow.source.taint_type))
        return types

    def confidence_boost(self, finding_line: int, base_confidence: float) -> float:
        """Compute an adjusted confidence based on whether taint flow confirms the finding.

        - Taint flow confirms → boost confidence by up to 0.15
        - No taint flow but flows exist elsewhere → reduce by 0.10
        - No taint analysis available → return base unchanged
        """
        if not self.flows:
            # Taint engine didn't run or found nothing — don't penalize
            return base_confidence

        if self.has_user_input_flow(finding_line, tolerance=5):
            return min(base_confidence + 0.15, 0.98)
        else:
            # Taint engine ran but didn't confirm this finding
            return max(base_confidence - 0.10, 0.1)
