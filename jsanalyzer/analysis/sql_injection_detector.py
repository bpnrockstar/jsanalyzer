"""
SQL Injection Detector.
Detects SQL queries constructed using string concatenation or template literals with user input.
"""

import logging
import re
import sys
from typing import List, Any, Dict, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

# SQL Keywords to identify potential queries
SQL_KEYWORDS = {
    'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE', 'TRUNCATE',
    'UNION', 'JOIN', 'FROM', 'WHERE', 'HAVING'
}

# User input sources (simplified list for pattern matching)
USER_INPUT_IDENTIFIERS = {
    'req', 'request', 'ctx', 'event', 'input', 'params', 'query', 'body'
}

@dataclass
class SQLCandidate:
    line: int
    code: str
    source_var: str
    confidence: str

class SQLInjectionDetector:
    """
    Detects SQL Injection vulnerabilities caused by string concatenation or template literals.
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect SQL injection patterns."""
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
        
        if not ast:
            return findings

        # Strategy: Walk AST to find BinaryExpression (+) or TemplateLiteral
        # that combine SQL strings with Variables
        
        candidates = self._find_sql_concatenations(ast)
        
        for candidate in candidates:
            finding = self._create_finding(candidate, file_path)
            findings.append(finding)
            
        return findings
    
    def _find_sql_concatenations(self, ast: Any) -> List[SQLCandidate]:
        candidates = []
        node_types_seen = set()
        
        # Handle Tree-sitter Tree object wrapper
        if hasattr(ast, 'root_node'):
            ast = ast.root_node
            
        # Manual AST traversal to handle various node types (Tree-sitter/Esprima/Wrapper)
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
                
            if node_type:
                node_types_seen.add(str(node_type))
                if node_type == 'template_string' or node_type == 'TemplateLiteral':
                    candidates.extend(self._analyze_template_literal(node))
                elif node_type == 'binary_expression' or node_type == 'BinaryExpression':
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
            # Tree-sitter returns list of nodes. Esprima might return list of dicts.
            if isinstance(children, list):
                for child in children:
                    visitor(child)
            elif isinstance(children, dict):
                visitor(children)
                
        visitor(ast)
        return candidates

    def _analyze_template_literal(self, node: Any) -> List[SQLCandidate]:
        """Check if template literal contains SQL keywords and variables."""
        # Get full text of the template string
        text = self._get_source(node)
        if not text:
            return []
            
        # Check for SQL keywords (case-insensitive)
        if not self._contains_sql_keywords(text):
            return []
            
        # Check for user input expressions inside ${...}
        # In tree-sitter, substitutions are children
        return [SQLCandidate(
            line=getattr(node, 'start_point', (0,0))[0] + 1,
            code=text,
            source_var="Template Variable",
            confidence="High"
        )]

    def _analyze_binary_expression(self, node: Any) -> List[SQLCandidate]:
        """Check if binary expression concatenates SQL and variables."""
        # We need to flatten the binary expression tree (a + b + c)
        # For simplicity, we get the whole text and check logic
        text = self._get_source(node)
        if not text or len(text) > 500: # optimization
            return []
            
        if not self._contains_sql_keywords(text):
            return []
            
        # Check if it looks like concatenation with a variable
        # Rough heuristic: Quotes + Variable
        if re.search(r'[\'"]\s*\+\s*[a-zA-Z_]', text) or re.search(r'[a-zA-Z_]\s*\+\s*[\'"]', text):
            # Refine: Check if the variable looks like user input (req.body, etc)
            if any(src in text for src in USER_INPUT_IDENTIFIERS):
                 return [SQLCandidate(
                    line=getattr(node, 'start_point', (0,0))[0] + 1,
                    code=text,
                    source_var="User Input Concatenation",
                    confidence="High"
                )]
        
        return []

    def _get_source(self, node: Any) -> str:
        """Extract source code for a node."""
        # 1. Try node.text (Tree-sitter)
        if hasattr(node, 'text'):
            val = node.text
            if callable(val): val = val()
            if isinstance(val, bytes):
                return val.decode('utf-8', errors='replace')
            if isinstance(val, str):
                return val
                
        # 2. Try byte offsets (Tree-sitter)
        if hasattr(node, 'start_byte') and hasattr(node, 'end_byte') and self.source_code:
            try:
                # Handle source as string (assuming it matches)
                # Ideally should encode to bytes first, but let's try direct slice if simple
                return self.source_code[node.start_byte:node.end_byte]
            except:
                pass
                
        # 3. Try Esprima style (range)
        if isinstance(node, dict) and 'range' in node and self.source_code:
            start, end = node['range']
            return self.source_code[start:end]
            
        return ""

    def _contains_sql_keywords(self, text: str) -> bool:
        """Check for presence of SQL keywords."""
        upper_text = text.upper()
        # Must contain SELECT/INSERT/UPDATE/DELETE and FROM/INTO/SET/WHERE
        # to be confident it's SQL
        primary = {'SELECT', 'INSERT', 'UPDATE', 'DELETE'}
        secondary = {'FROM', 'INTO', 'SET', 'WHERE', 'VALUES'}
        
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
            ast_score=0.8,
            context_score=0.8,
            exploit_score=0.9
        )
