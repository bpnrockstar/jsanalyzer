"""
Mass Assignment Detector.
Detects dangerous object spreading/assignment patterns that allow privilege escalation.
"""

import logging
# import re  <-- Removed regex import
from typing import List, Any, Optional

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)

# Dangerous patterns for mass assignment - REMOVED (AST based now)
# Protected fields that should never be mass-assigned - KEEP for future context check if needed
PROTECTED_FIELDS = {
    'isAdmin', 'is_admin', 'admin', 'role', 'roles', 'permissions',
    'verified', 'is_verified', 'emailVerified', 'email_verified',
    'balance', 'credits', 'premium', 'subscription',
    'password', 'passwordHash', 'password_hash',
    'apiKey', 'api_key', 'secret', 'token'
}


class MassAssignmentDetector:
    """Detects mass assignment vulnerabilities using AST and Taint Analysis."""
    
    # Dangerous sinks for mass assignment
    DANGEROUS_SINKS = {
        'Object.assign',
        '_.extend',
        '_.assign',
        'angular.extend',
        'Object.setPrototypeOf'
    }
    
    # ORM Methods that are dangerous if passed raw objects
    ORM_METHODS = {
        'create', 'update', 'updateAttributes', 'save', 'set'
    }

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._taint = None

    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect mass assignment vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', 'unknown')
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

        # Initialize Taint Validator
        try:
            from jsanalyzer.analysis.taint_validator import TaintValidator
            self._taint = TaintValidator(parsed_file)
        except Exception:
            self._taint = None

        # AST Traversal
        findings.extend(self._find_mass_assignment_ast(ast, file_path))
        
        return findings

    def _find_mass_assignment_ast(self, ast: Any, file_path: str) -> List[Finding]:
        """Find mass assignment using AST traversal."""
        findings = []
        
        for node in self.parser.walk(ast):
            # 1. Check Object Spread: { ...req.body }
            if node.type == 'ObjectExpression':
                findings.extend(self._check_object_spread(node, file_path))
                
            # 2. Check Call Expressions: Object.assign(target, req.body)
            elif node.type == 'CallExpression':
                findings.extend(self._check_call_expression(node, file_path))
                
        return findings

    def _get_object_properties(self, node: Any) -> List[Any]:
        """Get properties of an ObjectExpression (unified Esprima/Tree-sitter)."""
        # Esprima
        if hasattr(node, 'properties'):
            return node.properties
        
        # Tree-sitter: iterate children, filter out syntax
        props = []
        for child in getattr(node, 'children', []):
            if child.type not in ('{', '}', ',', '(', ')', 'Comment'):
                props.append(child)
        return props

    def _get_call_arguments(self, node: Any) -> List[Any]:
        """Get arguments of a CallExpression (unified)."""
        # Esprima
        if hasattr(node, 'arguments') and isinstance(node.arguments, list):
            return node.arguments
            
        # Tree-sitter
        # Arguments are in a child node of type 'arguments'
        args_node = None
        if hasattr(node, 'child_by_field_name'):
            args_node = node.child_by_field_name('arguments')
        
        if not args_node:
            # Fallback: search children for 'args' type logic?
            # Usually tree-sitter CallExpression has 'arguments' field.
            return []
            
        # Filter syntax from arguments node children
        args = []
        for child in getattr(args_node, 'children', []):
             if child.type not in ('(', ')', ',', 'Comment'):
                 args.append(child)
        return args

    def _get_spread_argument(self, spread_node: Any) -> Optional[Any]:
        """Get the argument of a SpreadElement."""
        # Esprima
        if hasattr(spread_node, 'argument'):
            return spread_node.argument
            
        # Tree-sitter: SpreadElement has '...' and the expression
        # The expression is usually the named child, or second child
        children = getattr(spread_node, 'named_children', [])
        if children:
            return children[0]
            
        # Fallback for children
        children = getattr(spread_node, 'children', [])
        for child in children:
            if child.type != '...':
                return child
        return None

    def _check_object_spread(self, node: Any, file_path: str) -> List[Finding]:
        """Check for spreads of tainted objects."""
        findings = []
        properties = self._get_object_properties(node)
        
        for prop in properties:
            # Check for spread element (SpreadElement or ExperimentalSpreadProperty)
            if prop.type in ('SpreadElement', 'ExperimentalSpreadProperty'):
                argument = self._get_spread_argument(prop)
                if not argument:
                    continue
                
                # Check if the spread argument is tainted (user input)
                if self._is_tainted(argument):
                    findings.append(self._create_finding(
                        line=getattr(node, 'loc', {}).get('start', {}).get('line', node.line),
                        code=self._get_source(node),
                        pattern_type='object_spread',
                        file_path=file_path,
                        details="Spreading user input into an object (Mass Assignment risk)"
                    ))
        return findings

    def _check_call_expression(self, node: Any, file_path: str) -> List[Finding]:
        """Check for Object.assign or ORM calls with tainted objects."""
        findings = []
        callee_name = self.parser.get_callee_name(node)
        if not callee_name:
            return []
            
        # Get arguments using unified helper
        arguments = self._get_call_arguments(node)

        # Case A: Object.assign(target, source)
        if callee_name in self.DANGEROUS_SINKS:
            # Check arguments from index 1 onwards (sources) for Object.assign
            # For _.extend, all arguments are sources except maybe destination
            start_index = 1 if 'assign' in callee_name or 'extend' in callee_name else 0
            
            # Slice safely
            if len(arguments) > start_index:
                for arg in arguments[start_index:]:
                    if self._is_tainted(arg):
                        findings.append(self._create_finding(
                            line=node.line,
                            code=self._get_source(node),
                            pattern_type='object_assign',
                            file_path=file_path,
                            details=f"User input passed to {callee_name} (Mass Assignment risk)"
                        ))
                    
        # Case B: Model.update(req.body) 
        # Heuristic: method name matches ORM pattern AND arg is tainted
        else:
            method_name = callee_name.split('.')[-1]
            if method_name in self.ORM_METHODS:
                if arguments and self._is_tainted(arguments[0]):
                    findings.append(self._create_finding(
                        line=node.line,
                        code=self._get_source(node),
                        pattern_type='orm_update',
                        file_path=file_path,
                        details=f"User input passed directly to ORM method {method_name}"
                    ))

        return findings

    def _is_tainted(self, node: Any) -> bool:
        """Check if a node is tainted using TaintValidator or simple heuristics."""
        # 1. Use TaintValidator if available (Line-based check usually)
        if self._taint:
            # TaintValidator usually works on lines, but let's see if we can check specific nodes/vars
            # For now, falls back to line-heuristic if loose, or we check variable name
            line = getattr(node, 'line', 0)
            if line and self._taint.has_user_input_flow(line):
                return True
        
        # 2. Variable Name Heuristics (Fallback / Complementary)
        source = self._get_source(node)
        if not source:
            return False
            
        # Common tainted sources
        taint_indicators = ['req.body', 'req.query', 'req.params', 'request.body', 'input', 'data']
        for indicator in taint_indicators:
            if indicator in source:
                return True
                
        return False

    def _get_source(self, node: Any) -> str:
        """Get source code for a node."""
        # Tree-sitter uses start_byte/end_byte
        if hasattr(node, 'start_byte') and hasattr(node, 'end_byte') and self.source_code:
             return self.source_code[node.start_byte:node.end_byte]
             
        # Esprima uses range [start, end]
        if hasattr(node, 'range') and isinstance(node.range, (list, tuple)) and self.source_code:
            return self.source_code[node.range[0]:node.range[1]]
            
        return ""

    def _create_finding(self, line: int, code: str, pattern_type: str, file_path: str, details: str) -> Finding:
        """Create a Finding object."""
        return Finding(
            vulnerability_type=VulnerabilityType.OTHER, # Should be MASS_ASSIGNMENT
            title="Mass Assignment Vulnerability",
            description=f"Mass Assignment detected via {pattern_type}.\nDetails: {details}",
            severity=Severity.HIGH,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=line,
                line_end=line,
                code_snippet=code
            ),
            remediation="Use a DTO or whitelist specific fields instead of passing raw user input.",
            metadata={
                'pattern_type': pattern_type,
                'detector': 'MassAssignmentDetector'
            }
        )

