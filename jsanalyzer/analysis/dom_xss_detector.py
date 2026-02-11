"""
DOM-XSS Detector using AST-based taint analysis.
Implements Three-Gate validation for zero false positives.

Enhanced with:
- AnalyzabilityContext integration for minified/bundled code awareness
- Evidence-based gate scoring (source quality, sink quality, scope proximity)
- Safe receiver detection to avoid FormData.append false positives
"""

import logging
from typing import List, Optional, Any, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.taint_engine import TaintEngine, TaintFlow, TaintType, SAFE_RECEIVERS
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine
from jsanalyzer.analysis.call_graph import CallGraph
from jsanalyzer.analysis.symbolic_executor import ExecutionState

logger = logging.getLogger(__name__)


@dataclass
class DOMXSSFinding:
    """Represents a DOM XSS vulnerability finding."""
    flow: TaintFlow
    finding: Finding
    is_reachable: bool = True
    call_chain: List[str] = None


class DOMXSSDetector:
    """
    DOM-XSS Detector with Three-Gate validation.

    Gate 1: AST Pattern - Source-quality scoring based on taint type and evidence
    Gate 2: Context Check - Sanitization, scope proximity, webpack runtime check
    Gate 3: Exploitability - Sink-quality differentiation, reachability, safe receiver check
    """

    def __init__(self):
        # Use Inverse Taint Engine (Sink-First) for performance
        self.taint_engine = InverseTaintEngine()
        self.call_graph: Optional[CallGraph] = None
        self.source_code: str = ""
        self._analyzability_context = None
        self._is_minified = False
        self._is_webpack = False
        self._webpack_runtime_lines = (0, 0)

    def detect(self, parsed_file: Any, symbolic_state: Optional[ExecutionState] = None, context=None) -> List[Finding]:
        """
        Detect DOM-XSS vulnerabilities in JavaScript code.

        Args:
            parsed_file: ParsedFile object
            symbolic_state: Optional symbolic execution state for enhanced detection
            context: Optional AnalyzabilityContext from FileClassifier

        Returns:
            List of validated DOM-XSS findings
        """
        self.source_code = parsed_file.content
        file_path = parsed_file.url
        findings: List[Finding] = []

        # Store context for gate scoring
        self._analyzability_context = context
        if context:
            self._is_minified = context.is_minified
            self._is_webpack = context.is_webpack
            self._webpack_runtime_lines = getattr(context, 'webpack_runtime_lines', (0, 0))
        else:
            self._is_minified = False
            self._is_webpack = False
            self._webpack_runtime_lines = (0, 0)

        if not parsed_file.ast:
            return findings

        # Build call graph uses AST
        self.call_graph = CallGraph().build(parsed_file.ast)

        # Run taint analysis using shared AST, pass context
        flows = self.taint_engine.analyze(parsed_file, context=context)

        # Filter to XSS-related flows
        # CRITICAL FIX: Include 'sanitizer_bypass' category
        xss_flows = [f for f in flows if f.sink.category in ('xss', 'sanitizer_bypass')]

        logger.debug(f"Found {len(xss_flows)} potential XSS flows")
        
        # SYMBOLIC EXECUTION ENHANCEMENT
        if symbolic_state:
            symbolic_findings = self._detect_with_symbolic(parsed_file, symbolic_state, file_path)
            findings.extend(symbolic_findings)
            logger.debug(f"Symbolic execution found {len(symbolic_findings)} additional XSS flows")

        for flow in xss_flows:
            finding = self._create_finding(flow, file_path)

            # Apply Three-Gate validation with evidence-based scoring
            finding = self._gate1_ast_pattern(finding, flow)
            finding = self._gate2_context_check(finding, flow)
            finding = self._gate3_exploitability(finding, flow)

            findings.append(finding)

        return findings
    
    def _create_finding(self, flow: TaintFlow, file_path: str) -> Finding:
        """Create a Finding from a taint flow."""
        source_line = flow.source.line
        sink_line = flow.sink.line
        
        # Get code snippets
        lines = self.source_code.split('\n')
        source_code = lines[source_line - 1] if source_line <= len(lines) else ""
        sink_code = lines[sink_line - 1] if sink_line <= len(lines) else ""
        
        snippet = f"Source (L{source_line}): {source_code.strip()}\nSink (L{sink_line}): {sink_code.strip()}"
        
        return Finding(
            vulnerability_type=VulnerabilityType.DOM_XSS,
            title=f"DOM XSS: {flow.source.name} → {flow.sink.name}",
            description=(
                f"Tainted data flows from {flow.source.description} "
                f"to {flow.sink.description} without sanitization."
            ),
            severity=Severity.HIGH,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=source_line,
                line_end=sink_line,
                code_snippet=snippet
            ),
            metadata={
                "source": flow.source.name,
                "sink": flow.sink.name,
                "source_type": flow.source.taint_type.value,
                "sink_category": flow.sink.category
            }
        )
    
    def _gate1_ast_pattern(self, finding: Finding, flow: TaintFlow) -> Finding:
        """
        Gate 1: AST Pattern Detection with source-quality scoring.
        Score the SOURCE based on evidence strength.
        """
        score = 0.0
        source_name = flow.source.name
        source_type = flow.source.taint_type

        # URL sources: highest confidence - directly user-controlled
        if source_type == TaintType.URL:
            score = 1.0
        # PostMessage: high confidence - external origin
        elif source_type == TaintType.POSTMESSAGE:
            score = 0.9
        # Storage: good confidence - could be tampered
        elif source_type == TaintType.STORAGE:
            score = 0.85
        # DOM: medium-high - user can influence DOM values
        elif source_type == TaintType.DOM:
            score = 0.75
        # User input (confirmed entry-point param): medium
        elif source_type == TaintType.USER_INPUT:
            score = 0.7
        # Unknown: low for minified, medium otherwise
        elif source_type == TaintType.UNKNOWN:
            if self._is_minified and len(source_name) <= 2:
                score = 0.15  # Single-letter var in minified = very weak evidence
            elif self._is_minified:
                score = 0.3
            else:
                score = 0.5
        else:
            score = 0.5

        # Penalty for single-letter source names in any context
        if len(source_name) <= 1 and source_type not in (TaintType.URL, TaintType.POSTMESSAGE):
            score *= 0.3

        result = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=score > 0.3,
            score=score,
            details=f"Taint flow: {flow.source.name} → {flow.sink.name} (source quality: {score:.2f})",
            evidence={
                "source": flow.source.name,
                "source_line": flow.source.line,
                "source_type": source_type.value,
                "sink": flow.sink.name,
                "sink_line": flow.sink.line
            }
        )
        finding.add_gate_result(result)
        return finding
    
    def _gate2_context_check(self, finding: Finding, flow: TaintFlow) -> Finding:
        """
        Gate 2: Context Check with scope proximity.
        Checks sanitization, scope distance, webpack runtime, test files, dead code.
        """
        score = 1.0
        details = []

        # Check for sanitization
        if flow.is_sanitized:
            score = 0.1
            details.append(f"Sanitized by: {', '.join(flow.sanitizers_found)}")
        else:
            details.append("No sanitization detected")

        # Check if in test file
        file_path = finding.source_url or ""
        if any(t in file_path.lower() for t in ['test', 'spec', '__tests__', 'mock']):
            score *= 0.1
            details.append("In test file")

        # Check for dead code patterns
        lines = self.source_code.split('\n')
        source_line = flow.source.line - 1
        if source_line < len(lines):
            line = lines[source_line].strip()
            if line.startswith('//') or line.startswith('/*'):
                score = 0.0
                details.append("Code is commented out")

        # NEW: Scope proximity check - source and sink must be related
        line_distance = abs(flow.sink.line - flow.source.line)
        if self._is_minified and line_distance > 500:
            if not flow.path or len(flow.path) <= 2:
                score *= 0.1
                details.append(f"Source/sink {line_distance} lines apart in minified code (no call chain)")
        elif self._is_minified and line_distance > 200:
            score *= 0.5
            details.append(f"Source/sink {line_distance} lines apart in minified code")

        # NEW: Webpack runtime check - findings inside webpack bootstrap are noise
        if self._in_webpack_runtime(flow.sink.line):
            score *= 0.05
            details.append("Sink is inside webpack runtime (bootstrap code)")
        if self._in_webpack_runtime(flow.source.line):
            score *= 0.05
            details.append("Source is inside webpack runtime (bootstrap code)")

        result = GateResult(
            gate_name="Gate 2: Context Check",
            passed=score > 0.3,
            score=score,
            details="; ".join(details),
            evidence={
                "is_sanitized": flow.is_sanitized,
                "sanitizers": flow.sanitizers_found,
                "line_distance": line_distance,
                "is_minified": self._is_minified,
                "in_webpack_runtime": self._in_webpack_runtime(flow.sink.line)
            }
        )
        finding.add_gate_result(result)
        return finding
    
    def _gate3_exploitability(self, finding: Finding, flow: TaintFlow) -> Finding:
        """
        Gate 3: Exploitability Proof with sink-quality differentiation.
        Score the SINK based on danger level and context.
        """
        score = 0.8
        details = []
        sink_name = flow.sink.name

        # Check reachability using call graph
        source_line = flow.source.line
        is_reachable = self.call_graph.is_reachable(source_line) if self.call_graph else True

        if not is_reachable:
            score = 0.2
            details.append("Code appears unreachable (dead code)")
        else:
            details.append("Code is reachable from entry points")

        # Sink quality scoring - differentiate by danger level
        if sink_name in ('innerHTML', 'outerHTML', 'document.write', 'document.writeln'):
            score = min(score * 1.1, 1.0)
            details.append(f"{sink_name} is a high-risk HTML injection sink")
        elif sink_name in ('eval', 'Function', 'execScript'):
            score = min(score * 1.15, 1.0)
            details.append(f"{sink_name} is a critical code execution sink")
        elif sink_name in ('dangerouslySetInnerHTML', '__html', 'v-html', '@html'):
            score = min(score * 1.1, 1.0)
            details.append(f"{sink_name} is a framework XSS sink")
        elif sink_name in ('location.href', 'location.assign', 'location.replace', 'window.open'):
            score *= 0.9
            details.append(f"{sink_name} is a redirect sink")
        elif sink_name in ('bypassSecurityTrustHtml', 'bypassSecurityTrustScript'):
            score = min(score * 1.2, 1.0)
            details.append(f"{sink_name} is an Angular sanitizer bypass (CRITICAL)")
        elif sink_name in ('.append', 'append', '.prepend', 'prepend'):
            if self._is_safe_receiver_sink(flow):
                score = 0.0
                details.append(f"{sink_name} on safe receiver (FormData/Array/etc) - not exploitable")
            else:
                score *= 0.6
                details.append(f"{sink_name} on potential DOM element")
        elif sink_name in ('$', 'jQuery'):
            if self._is_jquery_html_context(flow):
                score *= 0.6
                details.append("jQuery constructor with potential HTML string")
            else:
                score = 0.0
                details.append("jQuery selector/element wrap - not exploitable")
        elif sink_name in ('.html', 'html'):
            score *= 0.7
            details.append(f"{sink_name} jQuery HTML method")
        else:
            score *= 0.5
            details.append(f"{sink_name} is a medium-risk sink")

        # Source type bonus for direct exploitability
        if flow.source.taint_type == TaintType.URL:
            score = min(score * 1.2, 1.0)
            details.append("URL-based source is directly exploitable")

        # Get call chain for evidence
        call_chain = []
        if self.call_graph:
            for func_name, func_info in self.call_graph.functions.items():
                if func_info.line <= source_line:
                    chain = self.call_graph.get_call_chain(func_name)
                    if chain:
                        call_chain = chain
                        break

        result = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=score > 0.3,
            score=score,
            details="; ".join(details),
            evidence={
                "is_reachable": is_reachable,
                "call_chain": call_chain,
                "source_type": flow.source.taint_type.value,
                "sink_name": sink_name,
                "is_safe_receiver": self._is_safe_receiver_sink(flow)
            }
        )
        finding.add_gate_result(result)
        return finding

    def _in_webpack_runtime(self, line: int) -> bool:
        """Check if a line number falls within the webpack runtime section."""
        rt_start, rt_end = self._webpack_runtime_lines
        if rt_start > 0 and rt_end > 0:
            return rt_start <= line <= rt_end
        return False

    def _is_safe_receiver_sink(self, flow: TaintFlow) -> bool:
        """
        Check if the sink's receiver object makes it safe using AST analysis.
        E.g., FormData.append() is safe, Element.append() is dangerous.

        Strategy:
        1. Walk up from the sink node to find its parent MemberExpression.
        2. Extract the receiver (object) from that MemberExpression.
        3. Check if the receiver name is in the SAFE_RECEIVERS set.
        4. Additionally check if the receiver was constructed with a safe
           constructor (new FormData, new URLSearchParams, etc.).
        """
        sink_name = flow.sink.name
        method_name = sink_name.lstrip('.')

        if method_name not in SAFE_RECEIVERS:
            return False

        safe_names = SAFE_RECEIVERS[method_name]
        if not safe_names:
            return False

        # Strategy 1: AST-based — inspect the sink node's parent chain
        sink_node = flow.sink.node
        if sink_node:
            receiver_name = self._get_receiver_from_ast(sink_node)
            if receiver_name:
                if receiver_name in safe_names:
                    return True
                # Check for constructor patterns like "new FormData"
                for safe in safe_names:
                    if safe in receiver_name:
                        return True

            # Check if the receiver was constructed with a known safe constructor
            # by looking at variable assignments in the same scope
            if self._receiver_is_safe_construction(sink_node, safe_names):
                return True

        # Strategy 2: Text fallback for lines where AST node is unavailable
        sink_line = flow.sink.line
        lines = self.source_code.split('\n')
        if 0 < sink_line <= len(lines):
            line_text = lines[sink_line - 1]
            # Scan for "receiver.method(" pattern by finding ".method("
            method_dot = f'.{method_name}('
            idx = line_text.find(method_dot)
            if idx > 0:
                # Walk backwards from idx to extract receiver identifier
                receiver = self._extract_identifier_before(line_text, idx)
                if receiver and receiver in safe_names:
                    return True
                # Check for constructor keywords on the same line
                for safe_ctor in ('FormData', 'URLSearchParams', 'Headers', 'Map', 'Set'):
                    if f'new {safe_ctor}' in line_text:
                        return True

        return False

    def _get_receiver_from_ast(self, node) -> Optional[str]:
        """Extract the receiver object name from a sink node's AST context."""
        try:
            # The sink node might be the member expression itself, or its child
            raw = node.node if hasattr(node, 'node') else node

            # If this is a MemberExpression, get the 'object' child
            if hasattr(raw, 'type') and raw.type in (
                'MemberExpression', 'member_expression'
            ):
                obj = None
                if hasattr(raw, 'child_by_field_name'):
                    obj = raw.child_by_field_name('object')
                if obj is None and hasattr(raw, 'children') and raw.children:
                    obj = raw.children[0]
                if obj:
                    text = getattr(obj, 'text', None)
                    if isinstance(text, bytes):
                        return text.decode('utf-8')
                    if text:
                        return str(text)

            # Walk parent chain
            parent = getattr(node, 'parent', None)
            if parent:
                return self._get_receiver_from_ast(parent)
        except Exception:
            pass
        return None

    def _receiver_is_safe_construction(self, sink_node, safe_names: set) -> bool:
        """Check if the receiver was constructed with a safe 'new' expression."""
        try:
            parent = getattr(sink_node, 'parent', None)
            while parent:
                ptype = parent.type if hasattr(parent, 'type') else ''
                if ptype in ('NewExpression', 'new_expression'):
                    ctor_name = None
                    raw = parent.node if hasattr(parent, 'node') else parent
                    if hasattr(raw, 'child_by_field_name'):
                        ctor = raw.child_by_field_name('constructor')
                        if ctor:
                            text = getattr(ctor, 'text', None)
                            ctor_name = text.decode('utf-8') if isinstance(text, bytes) else text
                    if ctor_name and ctor_name in safe_names:
                        return True
                parent = getattr(parent, 'parent', None)
        except Exception:
            pass
        return False

    @staticmethod
    def _extract_identifier_before(line: str, pos: int) -> str:
        """Walk backwards from *pos* to extract a contiguous identifier."""
        end = pos
        start = end - 1
        while start >= 0 and (line[start].isalnum() or line[start] in ('_', '$')):
            start -= 1
        start += 1
        return line[start:end] if start < end else ''

    def _is_jquery_html_context(self, flow: TaintFlow) -> bool:
        """
        Check if jQuery $() call is used with HTML string (dangerous)
        vs DOM element or CSS selector (safe).

        Uses AST inspection when available, text scanning as fallback.
        """
        sink_node = flow.sink.node

        # AST path: inspect arguments of the CallExpression
        if sink_node:
            try:
                raw = sink_node.node if hasattr(sink_node, 'node') else sink_node
                # If this is a CallExpression ($(...)), inspect first arg
                if hasattr(raw, 'type') and raw.type in ('CallExpression', 'call_expression'):
                    args = []
                    if hasattr(raw, 'child_by_field_name'):
                        arg_node = raw.child_by_field_name('arguments')
                        if arg_node and hasattr(arg_node, 'children'):
                            args = arg_node.children
                    if not args and hasattr(raw, 'children'):
                        for ch in raw.children:
                            ch_type = getattr(ch, 'type', '')
                            if ch_type in ('arguments', 'Arguments'):
                                args = ch.children if hasattr(ch, 'children') else []
                                break

                    for arg in args:
                        arg_text = getattr(arg, 'text', b'')
                        if isinstance(arg_text, bytes):
                            arg_text = arg_text.decode('utf-8', errors='ignore')
                        arg_text = arg_text.strip()
                        # HTML string passed: $('<div>...')
                        if arg_text.startswith(('"<', "'<", '`<')):
                            return True
                        # Variable / identifier passed: $(taintedVar)
                        arg_type = getattr(arg, 'type', '')
                        if arg_type in ('identifier', 'Identifier'):
                            return True
            except Exception:
                pass

        # Text fallback
        sink_line = flow.sink.line
        lines = self.source_code.split('\n')
        if 0 < sink_line <= len(lines):
            line_text = lines[sink_line - 1]
            # $( followed by a quote + '<'  →  HTML string
            dollar_idx = line_text.find('$(')
            if dollar_idx >= 0:
                after_paren = line_text[dollar_idx + 2:].lstrip()
                if after_paren.startswith(('"<', "'<", '`<')):
                    return True
                # $(variable)  — identifier after open paren
                if after_paren and (after_paren[0].isalpha() or after_paren[0] in ('_', '$')):
                    return True
        return False

    def _detect_with_symbolic(self, parsed_file: Any, symbolic_state: ExecutionState, file_path: str) -> List[Finding]:
        """
        Enhanced detection using symbolic execution.
        Catches cases that pattern matching misses (e.g., taint through wrapper functions).
        
        Args:
            parsed_file: Parsed JavaScript file
            symbolic_state: Symbolic execution state with abstract values
            file_path: Path to the file being analyzed
            
        Returns:
            List of XSS findings detected via symbolic execution
        """
        findings = []
        
        # Dangerous DOM sinks
        dangerous_sinks = {
            'innerHTML', 'outerHTML', 'insertAdjacentHTML', 
            'document.write', 'document.writeln',
            'eval', 'Function', 'setTimeout', 'setInterval',
            'execScript', 'location.href', 'location.assign'
        }
        
        # Check all variables in symbolic state
        for var_name, abstract_value in symbolic_state.memory.items():
            # If variable is tainted (user-controlled)
            if abstract_value.is_tainted():
                # Search for this variable being used in dangerous sinks
                sink_usages = self._find_variable_in_sinks(
                    parsed_file.content, 
                    var_name, 
                    dangerous_sinks
                )
                
                for sink_name, line_num in sink_usages:
                    # Calculate confidence based on symbolic analysis
                    confidence_score = self._calculate_symbolic_confidence(abstract_value, sink_name)
                    
                    # Create finding with proper gate scores
                    finding = Finding(
                        title=f"DOM XSS via {abstract_value.origin} (symbolic)",
                        description=(
                            f"User-controlled data from {abstract_value.origin} "
                            f"flows to dangerous sink '{sink_name}' without sanitization. "
                            f"Detected via symbolic execution tracking abstract values. "
                            f"Transformations: {' → '.join(abstract_value.transformations) if abstract_value.transformations else 'none'}"
                        ),
                        severity=Severity.CRITICAL,
                        location=Location(
                            file_path=file_path,
                            line_start=line_num,
                            line_end=line_num,
                            column_start=0,
                            column_end=0
                        ),
                        vulnerability_type=VulnerabilityType.DOM_XSS,
                        # Convert confidence score to gate scores
                        ast_score=0.9,  # High - symbolic execution found it
                        context_score=confidence_score / 100.0,  # Based on analysis
                        exploit_score=0.8,  # High - direct taint to sink
                        metadata={
                            'variable': var_name,
                            'source': abstract_value.origin,
                            'taint_path': abstract_value.transformations,
                            'trust_level': abstract_value.trust_level.name,
                            'sink': sink_name,
                            'detection_method': 'symbolic_execution',
                            'abstract_value_type': abstract_value.value_type.name
                        }
                    )
                    
                    findings.append(finding)
        
        return findings
    
    def _find_variable_in_sinks(self, source_code: str, var_name: str, dangerous_sinks: set) -> List[tuple]:
        """
        Find usages of a variable in dangerous sinks.
        
        Returns:
            List of (sink_name, line_number) tuples
        """
        usages = []
        lines = source_code.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            # Skip comments
            stripped = line.strip()
            if stripped.startswith('//') or stripped.startswith('/*'):
                continue
                
            # Check for variable usage in dangerous sinks
            for sink in dangerous_sinks:
                # Pattern: sink = varName  or  sink(varName)  or  sink += varName
                if sink in line and var_name in line:
                    # Simple heuristic: variable appears near sink
                    sink_idx = line.find(sink)
                    var_idx = line.find(var_name)
                    if sink_idx != -1 and var_idx != -1 and abs(sink_idx - var_idx) < 50:
                        usages.append((sink, line_num))
                        break
        
        return usages
    
    def _calculate_symbolic_confidence(self, abstract_value, sink_name: str) -> int:
        """
        Calculate confidence based on symbolic analysis.
        
        Args:
            abstract_value: AbstractValue from symbolic execution
            sink_name: Name of the dangerous sink
            
        Returns:
            Confidence score (0-100)
        """
        confidence = 50  # Base confidence
        
        # High confidence for direct user-controlled sources
        if abstract_value.origin in ['url', 'location', 'postMessage']:
            confidence += 30
        elif abstract_value.origin in ['storage', 'localStorage', 'sessionStorage']:
            confidence += 20
        elif abstract_value.origin == 'dom':
            confidence += 15
        
        # Boost for no transformations (direct flow)
        if len(abstract_value.transformations) == 0:
            confidence += 20
        # Penalty for many transformations (less clear)
        elif len(abstract_value.transformations) > 3:
            confidence -= 10
        
        # Trust level consideration
        if abstract_value.trust_level.value == 1:  # UNTRUSTED
            confidence += 10
        
        # Sink-specific confidence boost
        high_risk_sinks = {'innerHTML', 'outerHTML', 'eval', 'Function', 'execScript'}
        if sink_name in high_risk_sinks:
            confidence += 10
        
        return min(max(confidence, 40), 100)  # Clamp between 40-100

    def get_exploitable_findings(self, findings: List[Finding]) -> List[Finding]:
        """Filter to only exploitable findings."""
        return [f for f in findings if f.is_reportable()]
