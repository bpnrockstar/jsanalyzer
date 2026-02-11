"""
Semantic Code Analysis Engine.
Provides deep understanding of JavaScript code semantics.

This module goes beyond regex patterns to understand:
- Data flow through the code
- Variable assignments and usage
- Function call chains
- Object property access patterns
"""

import logging
import re
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class NodeType(Enum):
    """Types of semantic nodes."""
    VARIABLE = "variable"
    FUNCTION = "function"
    PROPERTY = "property"
    CALL = "call"
    ASSIGNMENT = "assignment"
    SOURCE = "source"
    SINK = "sink"
    SANITIZER = "sanitizer"


@dataclass
class SemanticNode:
    """A node in the semantic graph."""
    type: NodeType
    name: str
    line: int = 0
    context: str = ""
    is_tainted: bool = False
    taint_source: Optional[str] = None
    children: List['SemanticNode'] = field(default_factory=list)


@dataclass
class DataFlow:
    """Represents a data flow from source to sink."""
    source: str
    source_type: str
    sink: str
    sink_type: str
    path: List[str] = field(default_factory=list)
    is_sanitized: bool = False
    sanitizer: Optional[str] = None
    confidence: float = 0.0


class SemanticAnalyzer:
    """
    Semantic code analysis engine.
    
    Provides deep understanding of JavaScript code patterns that
    cannot be captured with simple regex matching.
    """
    
    # User-controlled sources (taint origins)
    TAINT_SOURCES = {
        # URL/Location
        'location.hash': 'url_fragment',
        'location.search': 'query_string',
        'location.href': 'full_url',
        'location.pathname': 'url_path',
        'document.URL': 'document_url',
        'document.documentURI': 'document_uri',
        'document.referrer': 'referrer',
        
        # Window
        'window.name': 'window_name',
        'window.opener': 'opener_reference',
        
        # Storage
        'localStorage.getItem': 'local_storage',
        'sessionStorage.getItem': 'session_storage',
        'document.cookie': 'cookie',
        
        # DOM
        'element.value': 'form_input',
        'event.data': 'message_data',
        
        # Server-side (Node.js)
        'req.body': 'request_body',
        'req.query': 'query_params',
        'req.params': 'url_params',
        'req.cookies': 'cookies',
        'req.headers': 'headers',
    }
    
    # Dangerous sinks (execution points)
    DANGEROUS_SINKS = {
        # DOM XSS
        'innerHTML': ('dom_xss', 'critical'),
        'outerHTML': ('dom_xss', 'critical'),
        'document.write': ('dom_xss', 'critical'),
        'document.writeln': ('dom_xss', 'critical'),
        'insertAdjacentHTML': ('dom_xss', 'critical'),
        
        # Script execution
        'eval': ('code_exec', 'critical'),
        'Function': ('code_exec', 'critical'),
        'setTimeout': ('code_exec', 'high'),
        'setInterval': ('code_exec', 'high'),
        
        # URL manipulation
        'location.href': ('redirect', 'high'),
        'location.assign': ('redirect', 'high'),
        'location.replace': ('redirect', 'high'),
        'window.open': ('redirect', 'medium'),
        
        # Server-side
        'exec': ('command_injection', 'critical'),
        'execSync': ('command_injection', 'critical'),
        'spawn': ('command_injection', 'critical'),
    }
    
    # Sanitizers that break taint chains
    SANITIZERS = {
        # Encoding
        'encodeURIComponent': 'url_encoding',
        'encodeURI': 'url_encoding',
        'escape': 'js_escape',
        
        # HTML sanitization
        'DOMPurify.sanitize': 'html_sanitize',
        'sanitizeHtml': 'html_sanitize',
        'escapeHtml': 'html_escape',
        'textContent': 'text_only',
        'innerText': 'text_only',
        'createTextNode': 'text_node',
        
        # Validation
        'parseInt': 'numeric_cast',
        'parseFloat': 'numeric_cast',
        'Number': 'numeric_cast',
        'JSON.parse': 'json_parse',
        
        # Custom patterns
        'sanitize': 'custom_sanitize',
        'escape': 'custom_escape',
        'validate': 'custom_validate',
        'clean': 'custom_clean',
    }
    
    def __init__(self):
        self._source_patterns = self._compile_patterns(self.TAINT_SOURCES.keys())
        self._sink_patterns = self._compile_patterns(self.DANGEROUS_SINKS.keys())
        self._sanitizer_patterns = self._compile_patterns(self.SANITIZERS.keys())
    
    def _compile_patterns(self, patterns: List[str]) -> List[re.Pattern]:
        """Compile patterns with word boundaries."""
        compiled = []
        for p in patterns:
            # Escape dots for regex
            escaped = re.escape(p)
            # Make it a complete word/expression match
            pattern = rf'(?:^|[^\w.])({escaped})(?:[^\w]|$)'
            try:
                compiled.append(re.compile(pattern))
            except re.error:
                logger.warning(f"Failed to compile pattern: {p}")
        return compiled
    
    def analyze(self, code: str) -> Dict[str, Any]:
        """
        Perform semantic analysis on code.
        
        Args:
            code: JavaScript code to analyze
            
        Returns:
            Analysis results including sources, sinks, data flows
        """
        result = {
            'sources': [],
            'sinks': [],
            'sanitizers': [],
            'data_flows': [],
            'variables': {},
            'risk_score': 0.0,
        }
        
        # Find taint sources
        result['sources'] = self._find_sources(code)
        
        # Find dangerous sinks
        result['sinks'] = self._find_sinks(code)
        
        # Find sanitizers
        result['sanitizers'] = self._find_sanitizers(code)
        
        # Track variables
        result['variables'] = self._track_variables(code)
        
        # Identify data flows
        result['data_flows'] = self._trace_data_flows(
            code, 
            result['sources'], 
            result['sinks'],
            result['sanitizers'],
            result['variables']
        )
        
        # Calculate risk score
        result['risk_score'] = self._calculate_risk(result)
        
        return result
    
    def _find_sources(self, code: str) -> List[Dict[str, Any]]:
        """Find taint sources in code."""
        sources = []
        lines = code.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            for source, source_type in self.TAINT_SOURCES.items():
                if source in line:
                    sources.append({
                        'name': source,
                        'type': source_type,
                        'line': line_num,
                        'context': line.strip()
                    })
        
        return sources
    
    def _find_sinks(self, code: str) -> List[Dict[str, Any]]:
        """Find dangerous sinks in code."""
        sinks = []
        lines = code.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            for sink, (vuln_type, severity) in self.DANGEROUS_SINKS.items():
                # Use word boundary matching for accuracy
                pattern = rf'(?:^|[^\w.])({re.escape(sink)})(?:\s*\(|=)'
                if re.search(pattern, line):
                    sinks.append({
                        'name': sink,
                        'vuln_type': vuln_type,
                        'severity': severity,
                        'line': line_num,
                        'context': line.strip()
                    })
        
        return sinks
    
    def _find_sanitizers(self, code: str) -> List[Dict[str, Any]]:
        """Find sanitizers that might break taint chains."""
        sanitizers = []
        lines = code.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            for sanitizer, san_type in self.SANITIZERS.items():
                if sanitizer.lower() in line.lower():
                    sanitizers.append({
                        'name': sanitizer,
                        'type': san_type,
                        'line': line_num,
                        'context': line.strip()
                    })
        
        return sanitizers
    
    def _track_variables(self, code: str) -> Dict[str, Dict[str, Any]]:
        """Track variable assignments and usage."""
        variables = {}
        
        # Match variable declarations and assignments
        patterns = [
            # const/let/var declarations
            r'(?:const|let|var)\s+(\w+)\s*=\s*([^;]+)',
            # Object destructuring
            r'(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*([^;]+)',
            # Assignments
            r'(\w+)\s*=\s*([^;=]+)(?:;|$)',
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, code):
                var_name = match.group(1).strip()
                value = match.group(2).strip() if len(match.groups()) > 1 else ""
                
                # Check if value contains a taint source
                is_tainted = any(src in value for src in self.TAINT_SOURCES)
                
                variables[var_name] = {
                    'value': value,
                    'is_tainted': is_tainted,
                    'taint_source': next(
                        (src for src in self.TAINT_SOURCES if src in value), 
                        None
                    )
                }
        
        return variables
    
    def _trace_data_flows(
        self,
        code: str,
        sources: List[Dict],
        sinks: List[Dict],
        sanitizers: List[Dict],
        variables: Dict
    ) -> List[DataFlow]:
        """Trace data flows from sources to sinks."""
        flows = []
        
        # Direct flows (source and sink on same line)
        for source in sources:
            for sink in sinks:
                if source['line'] == sink['line']:
                    # Check for sanitizer on same line
                    is_sanitized = any(
                        san['line'] == source['line'] for san in sanitizers
                    )
                    sanitizer_name = next(
                        (san['name'] for san in sanitizers if san['line'] == source['line']),
                        None
                    )
                    
                    flows.append(DataFlow(
                        source=source['name'],
                        source_type=source['type'],
                        sink=sink['name'],
                        sink_type=sink['vuln_type'],
                        path=[source['name'], sink['name']],
                        is_sanitized=is_sanitized,
                        sanitizer=sanitizer_name,
                        confidence=0.9 if not is_sanitized else 0.3
                    ))
        
        # Variable-mediated flows
        for var_name, var_info in variables.items():
            if var_info['is_tainted']:
                # Check if this variable is used in any sink
                for sink in sinks:
                    if var_name in sink['context']:
                        # Check for sanitization between assignment and use
                        is_sanitized = any(
                            san['line'] > 0 and san['line'] <= sink['line']
                            and var_name in san['context']
                            for san in sanitizers
                        )
                        
                        flows.append(DataFlow(
                            source=var_info['taint_source'] or 'unknown',
                            source_type='variable',
                            sink=sink['name'],
                            sink_type=sink['vuln_type'],
                            path=[var_info['taint_source'], var_name, sink['name']],
                            is_sanitized=is_sanitized,
                            confidence=0.7 if not is_sanitized else 0.2
                        ))
        
        return flows
    
    def _calculate_risk(self, analysis: Dict[str, Any]) -> float:
        """Calculate overall risk score from analysis."""
        score = 0.0
        
        # Sources contribute to attack surface
        score += len(analysis['sources']) * 5
        
        # Sinks contribute to potential impact
        for sink in analysis['sinks']:
            if sink['severity'] == 'critical':
                score += 20
            elif sink['severity'] == 'high':
                score += 10
            else:
                score += 5
        
        # Data flows are the real risk
        for flow in analysis['data_flows']:
            if not flow.is_sanitized:
                score += flow.confidence * 30
            else:
                score += flow.confidence * 5
        
        # Sanitizers reduce risk
        score -= len(analysis['sanitizers']) * 3
        
        return max(0.0, min(100.0, score))
    
    def has_taint_flow(self, code: str) -> bool:
        """Quick check if code has any unsanitized taint flows."""
        analysis = self.analyze(code)
        return any(
            not flow.is_sanitized and flow.confidence > 0.5
            for flow in analysis['data_flows']
        )
    
    def get_vulnerability_type(self, code: str) -> Optional[str]:
        """Determine the most likely vulnerability type from code."""
        analysis = self.analyze(code)
        
        # Find highest confidence unsanitized flow
        best_flow = None
        for flow in analysis['data_flows']:
            if not flow.is_sanitized:
                if best_flow is None or flow.confidence > best_flow.confidence:
                    best_flow = flow
        
        if best_flow:
            return best_flow.sink_type
        
        # Fall back to sink analysis
        if analysis['sinks']:
            return analysis['sinks'][0]['vuln_type']
        
        return None
    
    def explain_vulnerability(self, code: str) -> str:
        """Generate human-readable explanation of vulnerability."""
        analysis = self.analyze(code)
        
        if not analysis['data_flows']:
            if analysis['sinks']:
                return f"Dangerous sink '{analysis['sinks'][0]['name']}' found but no clear data flow from user input."
            return "No obvious vulnerability pattern detected."
        
        # Find best unsanitized flow
        for flow in sorted(analysis['data_flows'], key=lambda f: -f.confidence):
            if not flow.is_sanitized:
                path_str = " → ".join(flow.path)
                return (
                    f"Data flows from {flow.source} ({flow.source_type}) to "
                    f"{flow.sink} ({flow.sink_type}) via: {path_str}. "
                    f"No sanitization detected. Confidence: {flow.confidence*100:.0f}%"
                )
        
        return "Potential vulnerability detected but appears to be sanitized."
