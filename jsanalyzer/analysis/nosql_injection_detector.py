"""
NoSQL Injection Detector.
Detects MongoDB/Mongoose injection vulnerabilities in JavaScript using AST and Taint Analysis.
"""

import logging
from typing import List, Any, Dict, Optional, Set
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

# Lazy import
_TaintValidator = None
def _get_taint_validator():
    global _TaintValidator
    if _TaintValidator is None:
        from jsanalyzer.analysis.taint_validator import TaintValidator
        _TaintValidator = TaintValidator
    return _TaintValidator

# Dangerous MongoDB operators
DANGEROUS_OPERATORS = {
    '$where': Severity.CRITICAL,  # JS execution
    '$regex': Severity.HIGH,      # ReDoS / Logic bypass
    '$ne': Severity.MEDIUM,       # Auth bypass
    '$gt': Severity.MEDIUM,
    '$func': Severity.CRITICAL
}

# MongoDB query methods
MONGO_METHODS = {
    'find', 'findOne', 'findById', 'findOneAndUpdate', 'findOneAndDelete',
    'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'countDocuments',
    'aggregate'
}

class NoSQLInjectionDetector:
    """
    Detects NoSQL Injection using AST traversal and Taint Analysis.
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
        self._taint = None
        self._taint_tolerance = 3

    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect NoSQL injection."""
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            ast = source_code.ast
            if hasattr(source_code, 'url'):
                file_path = source_code.url
            elif hasattr(source_code, 'file_path'):
                file_path = source_code.file_path
        else:
            self.source_code = str(source_code)
            ast = self.parser.parse(self.source_code)
        
        findings: List[Finding] = []
        if not ast:
            return findings

        # Init Taint
        try:
            TV = _get_taint_validator()
            self._taint = TV(source_code)
        except Exception:
            self._taint = None

        # AST Walk
        for node in self.parser.walk(ast):
            if node.type == 'CallExpression':
                finding = self._analyze_call_expression(node, file_path)
                if finding:
                    findings.append(finding)
        
        return findings

    def _analyze_call_expression(self, node: Any, file_path: str) -> Optional[Finding]:
        callee_name = self.parser.get_callee_name(node)
        if not callee_name:
            return None
        
        # Check if MongoDB method (e.g. db.users.find)
        method_part = callee_name.split('.')[-1]
        
        if method_part not in MONGO_METHODS:
            return None
            
        args = self.parser.get_call_arguments(node)
        if not args:
            return None
            
        # Analyze first argument (query object)
        query_arg = args[0]
        
        arg_text = self.parser.get_node_text(query_arg)
        arg_line = query_arg.line if hasattr(query_arg, 'line') else node.line
        
        # 1. Check for dangerous operators ($where)
        for op, sev in DANGEROUS_OPERATORS.items():
            if op in arg_text:
                if op == '$where':
                    if self._is_user_controlled_any(arg_line):
                        return self._create_finding(
                            method_part, arg_line, file_path, sev,
                            f"Usage of {op} with user input enables arbitrary JavaScript execution."
                        )

        # 2. Check for direct object structure or variable injection
        vars_in_arg = self._extract_identifiers(query_arg)
        for var in vars_in_arg:
             if self._is_user_controlled(var, query_arg):
                  return self._create_finding(
                      method_part, arg_line, file_path, Severity.HIGH,
                      f"User input '{var}' flows into MongoDB query '{method_part}'."
                  )
                  
        if self._is_user_controlled(arg_text, query_arg):
             return self._create_finding(
                 method_part, arg_line, file_path, Severity.HIGH,
                 f"User-controlled object '{arg_text}' used directly as MongoDB query."
             )

        return None

    def _extract_identifiers(self, node: Any) -> List[str]:
        """Recursively extract variable names from a node."""
        ids = []
        # Simple walk on the node subtree
        for child in self.parser.walk(node if isinstance(node, ASTNode) else ASTNode(node)):
            name = self.parser.get_identifier_name(child)
            if name:
                ids.append(name)
        return ids

    def _is_user_controlled(self, var_name: str, node: Any) -> bool:
        line = node.line if hasattr(node, 'line') else 0
        
        # 1. Try Taint Analysis
        if self._taint:
            if self._taint.has_user_input_flow(line, tolerance=self._taint_tolerance):
                return True
                
        # 2. Fallback to Heuristic
        return self._fallback_check(var_name)

    def _is_user_controlled_any(self, line: int) -> bool:
        if self._taint:
             return self._taint.has_user_input_flow(line, tolerance=self._taint_tolerance)
        return False

    def _fallback_check(self, var_name: str) -> bool:
        # Heuristic if taint engine unavailable
        # Use word boundary matching to avoid false positives
        import re
        inputs = ['req', 'params', 'query', 'body', 'args', 'input']
        for inp in inputs:
            # Match word boundaries or property access
            pattern = r'\b' + re.escape(inp) + r'\b|\b' + re.escape(inp) + r'\.'
            if re.search(pattern, var_name):
                return True
        return False

    def _create_finding(self, method: str, line: int, file: str, severity: Severity, details: str) -> Finding:
        snippet = " "
        if self.source_code:
            lines = self.source_code.split('\n')
            if 0 < line <= len(lines):
                 snippet = lines[line-1].strip() or " "

        return Finding(
            vulnerability_type=VulnerabilityType.OTHER,
            severity=severity,
            title=f"NoSQL Injection in {method}",
            description=f"Potential NoSQL injection in `{method}`.\n{details}",
            location=Location(file, line, line, snippet),
            exploit_score=0.8
        )
