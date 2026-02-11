"""
Attribute Injection Detector.
Detects unsafe attribute assignments (e.g. setAttribute, React.createElement) that could lead to XSS.
"""

import logging
from typing import List, Any
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine

logger = logging.getLogger(__name__)

class AttributeInjectionDetector:
    """
    Detects Attribute Injection vulnerabilities.
    Focuses on:
    1. setAttribute('href', ...)
    2. React.createElement('a', {href: ...})
    3. v-bind:href patterns (if compiled to JS)
    """
    
    DANGEROUS_ATTRIBUTES = {'href', 'src', 'formaction', 'data', 'v-bind:href'}
    
    def __init__(self):
        self.parser = ASTParser()
        self.taint_engine = InverseTaintEngine()
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        findings = []
        if not parsed_file.ast:
            return findings
            
        # Use taint engine to find flows to attribute sinks
        flows = self.taint_engine.analyze(parsed_file.ast)
        
        # We need to filter filters that end up in attribute sinks.
        # But wait, TaintEngine sinks are pre-defined. 
        # We need to custom check for setAttribute HERE or update TaintEngine.
        # It's better to implement specific logic here if TaintEngine doesn't cover setAttribute.
        
        # Manually walk for setAttribute pattern, then use taint engine helper if possible?
        # Or Just use InverseTaintEngine but we need to Add sinks dynamically?
        # InverseTaintEngine uses a fixed list TAINT_SINKS.
        
        # Let's do a custom pass for setAttribute and check inputs.
        
        for node in self.parser.walk(parsed_file.ast):
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                
                # 1. element.setAttribute('href', val)
                if callee and 'setAttribute' in callee:
                    args = getattr(node.node, 'arguments', [])
                    if len(args) >= 2:
                        attr_name = getattr(args[0], 'value', '')
                        if attr_name in self.DANGEROUS_ATTRIBUTES:
                            # Found dangerous attribute assignment
                            # Check source of args[1]
                            val_node = ASTNode(args[1], node, node.line)
                            # We can try to trace it back using a mini-tracer or just flag it
                            # For now, flag it as Medium/High
                            findings.append(self._create_finding(node, parsed_file.url, f"Unsafe setAttribute('{attr_name}')"))
                            
                # 2. React.createElement('a', {href: val})
                if callee and 'createElement' in callee:
                     args = getattr(node.node, 'arguments', [])
                     if len(args) >= 2:
                         tag = getattr(args[0], 'value', '')
                         props = args[1]
                         if tag == 'a' and props.type == 'ObjectExpression':
                             for prop in props.properties:
                                 key = getattr(prop.key, 'name', '') or getattr(prop.key, 'value', '')
                                 if key in self.DANGEROUS_ATTRIBUTES:
                                      findings.append(self._create_finding(node, parsed_file.url, f"Unsafe React prop '{key}'"))

        return findings

    def _create_finding(self, node: ASTNode, file_path: str, desc: str) -> Finding:
        return Finding(
            vulnerability_type=VulnerabilityType.DOM_XSS,
            title="Attribute Injection",
            description=desc,
            severity=Severity.MEDIUM,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=node.line,
                line_end=node.line,
                code_snippet="[Attribute Assignment]"
            ),
            metadata={'detector': 'AttributeInjectionDetector'}
        )
