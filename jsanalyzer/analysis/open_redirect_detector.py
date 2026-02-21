"""
Open Redirect Detector.
Detects unvalidated URL redirects from user input.
"""

import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine
from jsanalyzer.analysis.taint_engine import TaintType
from jsanalyzer.analysis.ast_query_engine import ASTQueryEngine  # Keep TaintType if needed, or remove if unused

logger = logging.getLogger(__name__)


# Redirect sinks
REDIRECT_SINKS = [
    'location.href', 'location.assign', 'location.replace',
    'window.location', 'document.location', 'window.open',
    'location', 'window.location.href'
]

# URL sources (user-controlled)
URL_SOURCES = [
    'location.search', 'location.hash', 'URLSearchParams',
    'document.URL', 'document.referrer', 'window.name'
]

# Common redirect parameter names
REDIRECT_PARAMS = [
    'redirect', 'next', 'url', 'return', 'returnUrl', 'returnTo',
    'goto', 'target', 'dest', 'destination', 'continue', 'redir',
    'forward', 'callback', 'return_url', 'redirect_url', 'redirect_uri'
]

# Validation patterns
VALIDATION_PATTERNS = [
    'startsWith', 'indexOf', 'includes', 'match', 'test',
    'hostname', 'origin', 'protocol', 'whitelist', 'allowlist'
]


@dataclass
class RedirectCheck:
    """Represents an open redirect vulnerability."""
    sink_name: str
    source_name: str
    line: int
    has_validation: bool
    param_name: Optional[str]
    node: ASTNode


class OpenRedirectDetector:
    """
    Detects Open Redirect vulnerabilities.
    
    Identifies:
    - User input flowing to redirect sinks
    - Missing URL validation
    - Bypassable validation patterns
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.taint_engine = InverseTaintEngine()
        self.source_code: str = ""
        self._query_engine: Optional[ASTQueryEngine] = None
    
    
    def detect(self, parsed_file: Any, context=None) -> List[Finding]:
        """Detect open redirect vulnerabilities using taint analysis."""
        self.source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', None) or getattr(parsed_file, 'url', 'unknown')
        findings: List[Finding] = []

        # Use simple check if AST is missing
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        if not ast:
            return findings

        # Initialize AST Query Engine
        try:
            self._query_engine = ASTQueryEngine(ast, self.source_code, self.parser)
        except Exception:
            self._query_engine = None

        # Run taint analysis using shared AST (InverseTaintEngine)
        # Pass AnalyzabilityContext for minification-aware filtering
        flows = self.taint_engine.analyze(parsed_file, context=context)
        
        # Filter to redirect-related flows
        redirect_flows = [f for f in flows if f.sink.category == 'redirect']
        
        logger.debug(f"Found {len(redirect_flows)} potential open redirect flows")
        
        for flow in redirect_flows:
            # Check for validation
            has_validation = self._has_url_validation(flow.sink.node)
            
            # Create a check object for compatibility or just use flow directly
            # We'll adapt _create_finding to extract info from flow
            finding = self._create_finding_from_flow(flow, file_path, has_validation)
            finding = self._apply_three_gates(finding, flow, has_validation)
            findings.append(finding)
        
        return findings

    def _has_url_validation(self, node: ASTNode) -> bool:
        """Check if URL is validated before redirect using AST."""
        if not self._query_engine:
            return self._has_url_validation_text(node)

        # 1. Guard calls (isSafeUrl, checkDomain, etc.)
        # Note: VALIDATION_PATTERNS has generic terms, we need to be more specific for calls
        validation_calls = {
            'isSafeUrl', 'isAllowedUrl', 'checkDomain', 'validateUrl', 'isValid',
            'startsWith', 'includes', 'match', 'test', 'indexOf'
        }
        if self._query_engine.is_guarded_by_call(node, validation_calls):
            return True

        # 2. Guard conditions (binary checks)
        guard = self._query_engine.get_guard_info(node)
        if guard:
            test = guard.test_text.lower()
            # Hostname/Origin checks
            if 'hostname' in test or 'origin' in test:
                return True
            # Allowlist/Whitelist checks
            if 'whitelist' in test or 'allowlist' in test:
                return True
            # Protocol checks (checking for javascript:)
            if 'protocol' in test and ('===' in test or '!=' in test):
                return True
        
        return False

    def _has_url_validation_text(self, node: ASTNode) -> bool:
        """Legacy text-based validation check."""
        line = node.line
        lines = self.source_code.split('\n')
        
        # Check surrounding context
        start = max(0, line - 10)
        end = min(len(lines), line + 5)
        context = '\n'.join(lines[start:end])
        
        # Check for validation patterns
        if any(p in context for p in VALIDATION_PATTERNS):
            return True
        
        # Check for same-origin validation
        if 'origin' in context.lower() or 'hostname' in context.lower():
            return True
        
        return False
    
    def _create_finding_from_flow(self, flow: Any, file_path: str, has_validation: bool) -> Finding:
        """Create finding from taint flow."""
        lines = self.source_code.split('\n')
        line_no = flow.sink.line
        start = max(0, line_no - 2)
        end = min(len(lines), line_no + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        source_name = flow.source.name
        sink_name = flow.sink.name
        
        # Heuristic for param name involved (if any)
        param_name = "url"
        if "param" in source_name.lower() or "input" in source_name.lower():
             param_name = source_name
        
        # Generate payload
        payload = f"?{param_name}=https://evil.com"
        
        return Finding(
            vulnerability_type=VulnerabilityType.OPEN_REDIRECT,
            title=f"Open Redirect: {source_name} → {sink_name}",
            description=(
                f"User-controlled input `{source_name}` flows to redirect sink "
                f"`{sink_name}` without URL validation. Attackers can craft links "
                f"that redirect victims to malicious sites."
            ),
            severity=Severity.MEDIUM,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=line_no,
                line_end=line_no + 3,
                code_snippet=code_snippet
            ),
            metadata={
                "vuln_subtype": "open_redirect",
                "source": source_name,
                "sink": sink_name,
                "param": param_name,
                "payload": payload,
                "bypass_techniques": [
                    "//evil.com",
                    "https://trusted.com@evil.com",
                    "javascript:alert(1)",
                    "//evil.com/%2f.."
                ]
            }
        )
    
    def _apply_three_gates(self, finding: Finding, flow: Any, has_validation: bool) -> Finding:
        """Apply Three-Gate validation."""
        # Gate 1: AST Pattern
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.9,
            details=f"Taint flow detected from '{flow.source.name}' to '{flow.sink.name}'",
            evidence={"sink": flow.sink.name, "source": flow.source.name}
        )
        finding.add_gate_result(gate1)
        
        # Gate 2: Context
        is_test = any(t in finding.source_url.lower() for t in ['test', 'spec', 'mock'])
        score2 = 0.2 if is_test else 0.8
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=score2 > 0.5,
            score=score2,
            details="Production code" if score2 > 0.5 else "Test file",
            evidence={"is_test_file": is_test}
        )
        finding.add_gate_result(gate2)
        
        # Gate 3: Exploitability
        exploitable = not has_validation
        score3 = 0.85 if exploitable else 0.3
        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=score3 > 0.5,
            score=score3,
            details="No URL validation detected" if exploitable else "URL appears validated",
            evidence={"has_validation": has_validation}
        )
        finding.add_gate_result(gate3)
        
        return finding
