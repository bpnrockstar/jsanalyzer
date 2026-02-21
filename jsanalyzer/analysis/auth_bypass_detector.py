"""
Client-Side Authorization Bypass Detector.
Detects authorization checks without server-side validation.
"""

import logging
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.call_graph import CallGraph
from jsanalyzer.analysis.symbolic_executor import ExecutionState
from jsanalyzer.analysis.ast_query_engine import ASTQueryEngine

logger = logging.getLogger(__name__)


# Auth-related function name patterns
AUTH_KEYWORDS = [
    'checkAuth', 'isAuth', 'validateAuth', 'isAuthenticated',
    'checkAdmin', 'isAdmin', 'validateAdmin', 'hasAdmin',
    'checkAccess', 'hasPermission', 'authorize', 'isAuthorized',
    'checkRole', 'validateRole', 'hasRole', 'getRole',
    'canAccess', 'isAllowed', 'checkPermission', 'verifyAccess',
    'requireAuth', 'requireAdmin', 'requireRole', 'guardRoute'
]

# Role/permission property patterns
ROLE_PROPERTIES = [
    'role', 'permission', 'permissions', 'access', 'accessLevel',
    'isAdmin', 'isAuthorized', 'isSuperuser', 'isStaff',
    'userRole', 'userType', 'accountType', 'memberType',
    'canEdit', 'canDelete', 'canCreate', 'canView'
]

# API call patterns (indicates server-side validation)
API_PATTERNS = [
    'fetch', 'axios', 'XMLHttpRequest', 'http.get', 'http.post',
    '$.ajax', '$.get', '$.post', 'request', 'superagent'
]

# Client-modifiable sources
CLIENT_SOURCES = [
    'localStorage', 'sessionStorage', 'window.', 'this.',
    'document.cookie', 'user.', 'currentUser.', 'state.'
]


@dataclass
class AuthCheck:
    """Represents an authorization check in code."""
    function_name: str
    line: int
    condition: str
    checked_variable: str
    has_server_call: bool
    is_client_modifiable: bool
    node: ASTNode


class AuthBypassDetector:
    """
    Detects client-side authorization bypass vulnerabilities.
    
    Identifies authorization checks that:
    - Are performed only on the client side
    - Use client-modifiable variables
    - Have no server-side validation
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.call_graph: Optional[CallGraph] = None
        self.source_code: str = ""
        self._query_engine: Optional[ASTQueryEngine] = None
    
    def detect(self, parsed_file: Any, symbolic_state: Optional[ExecutionState] = None, context=None) -> List[Finding]:
        """
        Detect client-side authorization bypass vulnerabilities.
        
        Args:
            parsed_file: ParsedFile object or raw source code string
            symbolic_state: Optional symbolic execution state for enhanced detection
            context: Optional analyzability context
        
        Returns:
            List of findings
        """
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', None) or getattr(parsed_file, 'url', 'unknown')
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        self.source_code = source_code
        findings: List[Finding] = []
        
        # Parse AST
        ast = self.parser.parse(source_code)
        if not ast:
            return findings

        # Initialize AST Query Engine (use shared if available)
        self._query_engine = getattr(parsed_file, 'query_engine', None)
        if not self._query_engine:
            try:
                self._query_engine = ASTQueryEngine(ast, source_code, self.parser)
            except Exception:
                self._query_engine = None
        
        # Build call graph for server-call detection
        self.call_graph = CallGraph().build(source_code)
        
        # Find auth-related functions
        auth_checks = self._find_auth_checks(ast)
        
        for check in auth_checks:
            # Validate: no server call + client-modifiable = vulnerable
            if not check.has_server_call and check.is_client_modifiable:
                finding = self._create_finding(check, file_path)
                finding = self._apply_three_gates(finding, check)
                findings.append(finding)
        
        # SYMBOLIC EXECUTION ENHANCEMENT
        if symbolic_state:
            symbolic_findings = self._detect_auth_bypass_symbolic(parsed_file, symbolic_state, file_path)
            findings.extend(symbolic_findings)
            logger.debug(f"Symbolic execution found {len(symbolic_findings)} auth bypass issues")
        
        logger.debug(f"Found {len(findings)} auth bypass vulnerabilities")
        return findings
    
    def _find_auth_checks(self, ast: Any) -> List[AuthCheck]:
        """Find all authorization checks in the AST."""
        checks: List[AuthCheck] = []
        
        for node in self.parser.walk(ast):
            # Find function declarations
            if node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'):
                func_name = self._get_function_name(node)
                if not func_name:
                    continue
                
                # Check if function name suggests authorization
                if not self._is_auth_function(func_name):
                    continue
                
                # Analyze function body for role/permission checks
                conditions = self._find_role_conditions(node)
                
                for condition in conditions:
                    checked_var = self._extract_checked_variable(condition)
                    has_server = self._has_server_call(node)
                    is_modifiable = self._is_client_modifiable(checked_var)
                    
                    checks.append(AuthCheck(
                        function_name=func_name,
                        line=node.line,
                        condition=self._node_to_code(condition),
                        checked_variable=checked_var,
                        has_server_call=has_server,
                        is_client_modifiable=is_modifiable,
                        node=node
                    ))
        
        return checks
    
    def _get_function_name(self, node: ASTNode) -> Optional[str]:
        """Extract function name from node."""
        # Try using the parser's helper method first
        id_node = self.parser.get_node_field(node, 'id')
        if id_node:
            return self.parser.get_identifier_name(id_node)
        
        # Check parent for variable declarator or property
        if node.parent:
            if node.parent.type == 'VariableDeclarator':
                parent_id = self.parser.get_node_field(node.parent, 'id')
                if parent_id:
                    return self.parser.get_identifier_name(parent_id)
            if node.parent.type == 'Property':
                key_node = self.parser.get_node_field(node.parent, 'key')
                if key_node:
                    return self.parser.get_identifier_name(key_node)
        return None
    
    def _is_auth_function(self, func_name: str) -> bool:
        """Check if function name suggests authorization."""
        name_lower = func_name.lower()
        return any(kw.lower() in name_lower for kw in AUTH_KEYWORDS)
    
    def _find_role_conditions(self, func_node: ASTNode) -> List[Any]:
        """Find conditional checks for roles/permissions."""
        conditions = []
        
        for node in self.parser.walk(func_node.node):
            if node.type == 'IfStatement':
                test = node.node.test if hasattr(node.node, 'test') else None
                if test and self._is_role_check(test):
                    conditions.append(test)
            
            elif node.type == 'ConditionalExpression':
                test = node.node.test if hasattr(node.node, 'test') else None
                if test and self._is_role_check(test):
                    conditions.append(test)
        
        return conditions
    
    def _is_role_check(self, test_node: Any) -> bool:
        """Check if condition tests role/permission using AST."""
        if not self._query_engine:
             code = self._node_to_code(test_node)
             return any(prop.lower() in code.lower() for prop in ROLE_PROPERTIES)

        # Inspect identifier and member expression usage
        for node in self.parser.walk(test_node):
            node_type = self._query_engine._node_type(node)
            
            # Check property names (e.g. user.role, user.isAdmin)
            if node_type == 'MemberExpression':
                prop = self._query_engine._get_field(node, 'property')
                if prop:
                    prop_name = self._query_engine._get_text(prop)
                    if any(p.lower() == prop_name.lower() or p.lower() in prop_name.lower() for p in ROLE_PROPERTIES):
                        return True
            
            # Check identifiers (e.g. isAdmin)
            elif node_type == 'Identifier':
                name = self._query_engine._get_text(node)
                if any(p.lower() == name.lower() for p in ROLE_PROPERTIES):
                    return True
                    
        return False
    
    def _extract_checked_variable(self, condition: Any) -> str:
        """Extract the variable being checked in condition."""
        if hasattr(condition, 'type'):
            if condition.type == 'MemberExpression':
                return self.parser.get_identifier_name(condition) or "unknown"
            elif condition.type in ('BinaryExpression', 'LogicalExpression'):
                if hasattr(condition, 'left'):
                    return self._extract_checked_variable(condition.left)
            elif condition.type == 'UnaryExpression':
                if hasattr(condition, 'argument'):
                    return self._extract_checked_variable(condition.argument)
            elif condition.type == 'Identifier':
                return condition.name
        return "unknown"
    
    def _has_server_call(self, func_node: ASTNode) -> bool:
        """Check if function makes server-side API call."""
        if self._query_engine:
            # Use ASTQueryEngine to find calls
            calls = self._query_engine.find_calls_in_scope(func_node)
            for call in calls:
                callee = self._query_engine._get_callee_name(call)
                if not callee:
                    continue
                callee_lower = callee.lower()
                
                # Check against API patterns
                if any(callee_lower == api.lower() or callee_lower.endswith('.' + api.lower()) for api in API_PATTERNS):
                    return True
                if any(api in callee_lower for api in ['$.ajax', '$.get', '$.post', 'http.get', 'http.post']):
                    return True
            return False
            
        # Legacy fallback
        for node in self.parser.walk(func_node.node):
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee:
                    callee_lower = callee.lower()
                    # Fix pattern matching like the fetch fix
                    is_api_call = any(
                        callee_lower == api.lower() or callee_lower.endswith('.' + api.lower())
                        for api in API_PATTERNS
                    ) or any(
                        api in callee_lower
                        for api in ['$.ajax', '$.get', '$.post', 'http.get', 'http.post']
                    )
                    if is_api_call:
                        return True
        return False
    
    def _is_client_modifiable(self, variable: str) -> bool:
        """Check if variable can be modified from DevTools."""
        var_lower = variable.lower()
        
        # Check against known client sources
        if any(src.lower() in var_lower for src in CLIENT_SOURCES):
            return True
        
        # Global variables are modifiable
        if '.' in variable:
            root = variable.split('.')[0]
            if root in ['window', 'this', 'user', 'currentUser', 'state', 'store']:
                return True
        
        return True  # Assume modifiable unless proven otherwise
    
    def _node_to_code(self, node: Any) -> str:
        """Convert AST node back to code representation."""
        if not node:
            return ""
        
        if hasattr(node, 'type'):
            if node.type == 'Identifier':
                return node.name
            elif node.type == 'MemberExpression':
                obj = self._node_to_code(node.object)
                prop = self._node_to_code(node.property)
                return f"{obj}.{prop}"
            elif node.type == 'BinaryExpression':
                left = self._node_to_code(node.left)
                right = self._node_to_code(node.right)
                return f"{left} {node.operator} {right}"
            elif node.type == 'Literal':
                return repr(node.value)
            elif node.type == 'UnaryExpression':
                arg = self._node_to_code(node.argument)
                return f"{node.operator}{arg}"
        
        return str(node)
    
    def _create_finding(self, check: AuthCheck, file_path: str) -> Finding:
        """Create a Finding from an auth check."""
        lines = self.source_code.split('\n')
        start = max(0, check.line - 3)
        end = min(len(lines), check.line + 5)
        code_snippet = '\n'.join(lines[start:end])
        
        return Finding(
            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
            title=f"Client-Side Authorization Bypass: {check.function_name}",
            description=(
                f"Authorization check in function `{check.function_name}` uses "
                f"client-modifiable variable `{check.checked_variable}` without "
                f"server-side validation. Attackers can bypass via DevTools console."
            ),
            severity=Severity.CRITICAL,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=check.line,
                line_end=check.line + 5,
                code_snippet=code_snippet
            ),
            metadata={
                "vuln_subtype": "client_side_auth",
                "function": check.function_name,
                "condition": check.condition,
                "checked_variable": check.checked_variable,
                "has_server_call": check.has_server_call,
                "bypass_method": "DevTools console modification"
            }
        )
    
    def _apply_three_gates(self, finding: Finding, check: AuthCheck) -> Finding:
        """Apply Three-Gate validation."""
        from jsanalyzer.core.finding import GateResult
        
        # Gate 1: AST Pattern (found auth check without server validation)
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.9,
            details=f"Auth function '{check.function_name}' with role check detected",
            evidence={"condition": check.condition}
        )
        finding.add_gate_result(gate1)
        
        # Gate 2: Context Check
        is_test = any(t in finding.source_url.lower() for t in ['test', 'spec', 'mock'])
        score2 = 0.2 if is_test else 0.9
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=score2 > 0.5,
            score=score2,
            details="Not in test file" if score2 > 0.5 else "In test file",
            evidence={"is_test_file": is_test}
        )
        finding.add_gate_result(gate2)
        
        # Gate 3: Exploitability
        exploitable = not check.has_server_call and check.is_client_modifiable
        score3 = 0.95 if exploitable else 0.3
        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=score3 > 0.5,
            score=score3,
            details="Client-side only, exploitable via DevTools",
            evidence={
                "has_server_call": check.has_server_call,
                "is_client_modifiable": check.is_client_modifiable
            }
        )
        finding.add_gate_result(gate3)
        
        return finding
    
    def _detect_auth_bypass_symbolic(self, parsed_file, symbolic_state: ExecutionState, file_path: str) -> List[Finding]:
        """Detect auth bypasses using symbolic execution - tracks role/permission variables."""
        findings = []
        
        # Check for role/permission variables that are user-controlled
        for var_name, abstract_value in symbolic_state.memory.items():
            var_lower = var_name.lower()
            
            # Check if it's an auth-related variable
            is_auth_var = any(keyword in var_lower for keyword in [
                'role', 'permission', 'admin', 'auth', 'access', 'isadmin', 'privilege'
            ])
            
            if is_auth_var and abstract_value.is_tainted():
                # User can control auth variable - potential bypass
                from jsanalyzer.core.finding import Finding, Location, Severity, VulnerabilityType
                findings.append(Finding(
                    title=f"Client-Side Auth Bypass via {var_name}",
                    description=(
                        f"Authorization variable '{var_name}' is user-controlled (from {abstract_value.origin}). "
                        f"Attacker can manipulate this to bypass authorization checks. "
                        f"Detected via symbolic execution."
                    ),
                    severity=Severity.HIGH,
                    location=Location(
                        file_path=file_path,
                        line_start=abstract_value.source_line,
                        line_end=abstract_value.source_line
                    ),
                    vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                    ast_score=0.85,
                    context_score=0.75,
                    exploit_score=0.80,
                    metadata={
                        'variable': var_name,
                        'source': abstract_value.origin,
                        'detection_method': 'symbolic_execution',
                        'trust_level': abstract_value.trust_level.name
                    }
                ))
        
        return findings
