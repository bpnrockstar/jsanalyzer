
import logging
import re
from typing import List, Any, Dict, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

@dataclass
class XPathCandidate:
    line: int
    code: str
    source_var: str
    confidence: str

class XPathInjectionDetector:
    """
    Detects XPath Injection vulnerabilities.
    
    1. Taint Analysis: Sinks like xpath.select() (via ServerSideVulnerabilityDetector)
    2. Heuristic Analysis: Concatenation of strings creating XPath queries (this detector)
    
    Target Patterns:
    - "//user[name/text()='" + input + "']"
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
        
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect XPath injection patterns."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', 'unknown')
             # Handle ParsedFile object
            if hasattr(parsed_file, 'url'):
                 file_path = parsed_file.url
            ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            ast = self.parser.parse(self.source_code)

        findings: List[Finding] = []

        # PHASE 1 FIX: Skip XPath detection in webpack/minified bundles.
        # XPath injection requires server-side XML processing, which is
        # extremely unlikely in a client-side webpack bundle.
        head = self.source_code[:5000]
        is_webpack = any(sig in head for sig in [
            'webpackJsonp', 'webpackChunk', '__webpack_require__',
            'webpackRequire', '__webpack_modules__'
        ])
        if is_webpack:
            return findings
        
        if not ast:
            return findings

        # Strategy: Walk AST to find BinaryExpression (+) 
        # that combine XPath syntax with Variables
        
        candidates = self._find_xpath_concatenations(ast)
        
        for candidate in candidates:
            finding = self._create_finding(candidate, file_path)
            findings.append(finding)
            
        return findings
    
    def _find_xpath_concatenations(self, ast: Any) -> List[XPathCandidate]:
        candidates = []
        
        # Handle Tree-sitter Tree object wrapper
        if hasattr(ast, 'root_node'):
            ast = ast.root_node
            
        # Manual AST traversal 
        def visitor(node):
            if not node:
                return
            
            # 1. Get Node Type
            node_type = None
            if hasattr(node, 'type'):
                val = node.type
                node_type = val() if callable(val) else val
            elif isinstance(node, dict) and 'type' in node:
                node_type = node['type']
                
            if node_type == 'binary_expression' or node_type == 'BinaryExpression':
                candidates.extend(self._analyze_binary_expression(node))
                
            # 2. Get Children
            children = []
            if hasattr(node, 'children'):
                val = node.children
                children = val() if callable(val) else val
            elif isinstance(node, list):
                children = node
            elif isinstance(node, dict):
                # Esprima style: iterate values
                for k, v in node.items():
                    if isinstance(v, (dict, list)):
                        children.append(v)
            
            # Recurse
            if isinstance(children, list):
                for child in children:
                    visitor(child)
            elif isinstance(children, dict):
                visitor(children)
                
        visitor(ast)
        return candidates

    def _analyze_binary_expression(self, node: Any) -> List[XPathCandidate]:
        """Check if binary expression concatenates XPath strings."""
        text = self._get_source(node)
        if not text or len(text) > 500: # optimization
            return []
            
        # XPath characteristics: //slash, brackets [], @attributes
        if not ('//' in text or 'xpath' in text.lower()):
            if not ('[' in text and ']' in text and '@' in text):
                return []
            
        # Check if it looks like concatenation with a variable
        # Rough heuristic: Quotes + Variable
        if re.search(r'[\'"]\s*\+\s*[a-zA-Z_]', text) or re.search(r'[a-zA-Z_]\s*\+\s*[\'"]', text):
             return [XPathCandidate(
                line=getattr(node, 'start_point', (0,0))[0] + 1,
                code=text,
                source_var="User Input Concatenation",
                confidence="High"
            )]
        
        return []

    def _get_source(self, node: Any) -> str:
        """Extract source code for a node."""
        # Same helper as SQLInjectionDetector
        if hasattr(node, 'text'):
            val = node.text
            if callable(val): val = val()
            if isinstance(val, bytes):
                return val.decode('utf-8', errors='replace')
            if isinstance(val, str):
                return val
                
        if hasattr(node, 'start_byte') and hasattr(node, 'end_byte') and self.source_code:
            try:
                return self.source_code[node.start_byte:node.end_byte]
            except:
                pass
                
        if isinstance(node, dict) and 'range' in node and self.source_code:
            start, end = node['range']
            return self.source_code[start:end]
            
        return ""

    def _create_finding(self, candidate: XPathCandidate, file_path: str) -> Finding:
        """Create a finding object."""
        return Finding(
            vulnerability_type=VulnerabilityType.XPATH_INJECTION,
            title="XPath Injection (Query Construction)",
            description=(
                f"Potential XPath Injection detected. The application constructs an XPath query using "
                f"concatenation with data: `{candidate.source_var}`.\n\n"
                f"**Vulnerable Code:**\n```javascript\n{candidate.code}\n```\n\n"
                f"This can allow an attacker to bypass authentication or access unauthorized data structure."
            ),
            severity=Severity.HIGH,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=candidate.code
            ),
            ast_score=0.8,
            context_score=0.8
        )
