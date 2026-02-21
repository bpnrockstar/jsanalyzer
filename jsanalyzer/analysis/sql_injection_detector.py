"""
SQL Injection Detector.
Detects SQL queries constructed using string concatenation or template literals with user input.
Refactored to use AST traversal and Taint Analysis (Phase 10).
"""

import logging
import re
from typing import List, Any, Dict, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.universal_sink_validator import UniversalSinkValidator
# Lazy import for TaintValidator to avoid circular deps if any
# though usually safe here

logger = logging.getLogger(__name__)

@dataclass
class SQLCandidate:
    line: int
    code: str
    source_var: str
    confidence: str
    _validation_result: Optional[GateResult] = None

class SQLInjectionDetector:
    """
    Detects SQL Injection vulnerabilities caused by string concatenation or template literals.
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._sink_validator: Optional[UniversalSinkValidator] = None
        self._taint = None

    def detect(self, parsed_file: Any, context=None) -> List[Finding]:
        """Detect SQL injection patterns."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'url', None) or getattr(parsed_file, 'file_path', 'unknown')
            ast = parsed_file.ast
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            ast = self.parser.parse(self.source_code)
            
        findings: List[Finding] = []
        
        if not ast:
            return findings

        # Initialize Taint Validator
        from jsanalyzer.analysis.taint_validator import TaintValidator
        try:
            self._taint = TaintValidator(parsed_file)
        except Exception:
            self._taint = None
            
        # Initialize Sink Validator (for metadata / secondary checks)
        self._sink_validator = UniversalSinkValidator(parsed_file, context)

        # Strategy: Walk AST to find SQL patterns
        candidates = self._find_sql_patterns(ast)
        
        for candidate in candidates:
             # Create finding directly (validation is done during candidate selection via taint)
             # But we can attach sink validator info if we want extended metadata
             if self._sink_validator:
                 # Optional: Re-validate with sink validator for consistent metadata
                 # This is a bit redundant but keeps the metadata structure consistent
                 pass 
                 
             finding = self._create_finding(candidate, file_path)
             findings.append(finding)
            
        return findings
    
    def _find_sql_patterns(self, ast: Any) -> List[SQLCandidate]:
        candidates: List[SQLCandidate] = []
        
        # Manual walk or using parser.walk() 
        # parser.walk() is cleaner if available and handles both backends
        for node in self.parser.walk(ast):
            # Pattern 1: Template Literals
            if node.type == 'TemplateLiteral' or node.type == 'template_string':
                candidate = self._analyze_template_literal(node)
                if candidate:
                    candidates.append(candidate)
            
            # Pattern 2: Binary Expression (String Concatenation)
            elif node.type == 'BinaryExpression' or node.type == 'binary_expression':
                # Optimization: only check if it looks like a string op
                candidate = self._analyze_binary_expression(node)
                if candidate:
                    candidates.append(candidate)
        
        return candidates

    def _analyze_template_literal(self, node: Any) -> Optional[SQLCandidate]:
        """Check if template literal contains SQL keywords and user-controlled variables."""
        source = self.parser.get_node_text(node)
        if not source or '${' not in source:
            return None
            
        # Structural check: must look like SQL
        if not self._contains_sql_keywords(source):
            return None
        
        # Extract variables
        id_variables = []
        # Walk children of the template literal to find identifiers
        # This handles nested expressions too
        for child in self.parser.walk(node):
            if child.type in ['Identifier', 'identifier']:
                name = self.parser.get_node_text(child)
                if name and name not in id_variables:
                    id_variables.append(name)
        
        for var in id_variables:
            is_controlled = self._is_user_controlled(var, node)
            if is_controlled:
                 return SQLCandidate(
                    line=node.line,
                    code=source,
                    source_var=var,
                    confidence="High"
                )
        return None

    def _analyze_binary_expression(self, node: Any) -> Optional[SQLCandidate]:
        """Check if binary expression concatenates SQL and variables."""
        # Top-level check to assume it's a concatenation chain
        # If parent is also BinaryExpression (concatenation), we might process duplicates.
        # Ideally we only process the root of the expression.
        if getattr(node, 'parent', None):
             p_type = getattr(node.parent, 'type', '')
             if p_type == 'BinaryExpression' or p_type == 'binary_expression':
                 return None
        
        text = self.parser.get_node_text(node)
        if not text or len(text) > 500: 
            return None
            
        if not self._contains_sql_keywords(text):
            return None
            
        # Walk the binary tree to find identifiers
        identifiers = []
        for child in self.parser.walk(node):
            if child.type in ['Identifier', 'identifier']:
                 name = self.parser.get_node_text(child)
                 if name and name not in identifiers:
                     identifiers.append(name)
        
        for var in identifiers:
             if self._is_user_controlled(var, node):
                 return SQLCandidate(
                    line=node.line,
                    code=text,
                    source_var=var,
                    confidence="High"
                )
        return None

    def _is_user_controlled(self, var_name: str, node: Any) -> bool:
        """Check if variable is user controlled using TaintValidator."""
        if self._taint:
            # Check if taint flow reaches this line (tolerance=3)
            if self._taint.has_user_input_flow(sink_line=node.line, tolerance=3):
                return True
                
        # Fallback heuristics (only if taint failed or unavailable)
        # Use word boundary matching to avoid false positives like 'requestId', 'bodyParser'
        import re
        COMMON_INPUTS = ['req', 'request', 'params', 'query', 'body', 'ctx', 'event', 'input']
        # Check against common input patterns with word boundaries
        for inp in COMMON_INPUTS:
            # Match word boundaries or property access (req.body, params.id, etc.)
            pattern = r'\b' + re.escape(inp) + r'\b|\b' + re.escape(inp) + r'\.'
            if re.search(pattern, var_name):
                return True
            if var_name.startswith(inp + '.'):
                return True
            
        return False

    def _contains_sql_keywords(self, text: str) -> bool:
        """Check for presence of SQL keywords."""
        upper_text = text.upper()
        # Need at least one primary command and one structural keyword
        primary = {'SELECT ', 'INSERT ', 'UPDATE ', 'DELETE ', 'DROP ', 'ALTER ', 'CREATE ', 'TRUNCATE '}
        secondary = {' FROM ', ' INTO ', ' SET ', ' WHERE ', ' VALUES ', ' JOIN ', ' TABLE '}
        
        has_primary = any(k in upper_text for k in primary)
        has_secondary = any(k in upper_text for k in secondary)
        
        return has_primary and has_secondary

    def _create_finding(self, candidate: SQLCandidate, file_path: str) -> Finding:
        return Finding(
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            title="SQL Injection (String Concatenation)",
            description=f"Potential SQL Injection detected via string concatenation.\nSource: `{candidate.source_var}`\nCode:\n```javascript\n{candidate.code}\n```",
            severity=Severity.CRITICAL,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=candidate.code
            ),
            metadata={
                "vuln_subtype": "sql_injection",
                "source_variable": candidate.source_var,
                "confidence_level": candidate.confidence
            },
            ast_score=0.8,
            context_score=0.8,
            exploit_score=0.9
        )
