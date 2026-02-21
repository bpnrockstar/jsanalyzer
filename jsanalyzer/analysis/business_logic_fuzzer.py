"""
Business Logic Fuzzer
=====================

This module performs SEMANTIC ANALYSIS to detect business logic flaws that
traditional pattern-based scanners miss.

Key Capabilities:
1. Financial Variable Detection (price, balance, amount, credit)
2. State Variable Detection (isAdmin, role, status, step)
3. Race Condition Detection (Check-Gap-Act pattern)
4. Workflow Bypass Detection (state transition skipping)
5. Price Manipulation Detection (negative numbers, overflow)

Algorithm:
- Parse AST to identify "critical variables" by name/context
- Trace control flow to find Check-Then-Act patterns
- Detect async gaps between check and act
- Flag violations as high-confidence business logic bugs
"""

import logging
import re
from typing import List, Dict, Any, Set, Optional, Tuple
from dataclasses import dataclass
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.ast_query_engine import ASTQueryEngine
from jsanalyzer.core.detector_timeout import timeout

logger = logging.getLogger(__name__)

@dataclass
class CriticalVariable:
    """Represents a variable that affects business logic."""
    name: str
    var_type: str  # 'financial', 'state', 'auth', 'limit'
    first_seen_line: int
    operations: List[str]  # 'read', 'write', 'check'

class BusinessLogicFuzzer:
    """
    Advanced semantic analyzer for business logic vulnerabilities.
    """
    
    # Financial keywords
    FINANCIAL_KEYWORDS = {
        'price', 'amount', 'balance', 'credit', 'debit', 'payment', 'total',
        'cost', 'fee', 'charge', 'refund', 'discount', 'coupon', 'wallet',
        'money', 'currency', 'value', 'quantity', 'stock', 'inventory'
    }
    
    # State/Authorization keywords
    STATE_KEYWORDS = {
        'admin', 'role', 'permission', 'access', 'auth', 'authenticated',
        'authorized', 'privilege', 'level', 'status', 'state', 'step',
        'stage', 'phase', 'verified', 'approved', 'confirmed', 'owner',
        'isadmin', 'isowner', 'isverified', 'ispaid', 'ispremium'
    }
    
    # Limit/Counter keywords
    LIMIT_KEYWORDS = {
        'limit', 'max', 'min', 'count', 'attempts', 'tries', 'quota',
        'threshold', 'capacity', 'remaining', 'available'
    }
    
    # Async/Wait patterns (indicate potential race condition gaps)
    ASYNC_PATTERNS = {
        'await', 'then', 'setTimeout', 'setInterval', 'Promise',
        'async', 'callback', 'nextTick', 'queueMicrotask'
    }
    
    def __init__(self):
        self.parser = ASTParser()
        self._query_engine: Optional[ASTQueryEngine] = None
        self.source_code = ""
    
    def _is_heavily_minified_or_too_large(self, source: str) -> bool:
        """
        Quick heuristic to detect minified/obfuscated files or files too large 
        for deep semantic analysis.
        """
        if not source:
            return False
        
        # Check file size: skip if >1MB or >20000 lines (too expensive for fuzzer)
        if len(source) > 1024 * 1024:  # 1MB
            return True
        
        line_count = source.count('\n')
        if line_count > 20000:
            return True
        
        # Sample first 5000 chars for minification detection
        sample = source[:5000]
        lines = sample.split('\n')
        
        # Check average line length (minified files have very long lines)
        if lines:
            avg_len = sum(len(l) for l in lines) / len(lines)
            if avg_len > 500:
                return True
        
        return False

    def _is_exported_or_public(self, node: ASTNode) -> bool:
        """Check if a function/variable is exported or public."""
        # 1. Check for 'export' keyword usage (ESM)
        if hasattr(node, 'type'):
            if node.type in ('ExportNamedDeclaration', 'export_statement', 'ExportDefaultDeclaration'):
                return True
            
            # Check parent for export
            parent = getattr(node, 'parent', None)
            if parent and parent.type in ('ExportNamedDeclaration', 'export_statement', 'ExportDefaultDeclaration'):
                return True

        # 2. Check for module.exports or exports.foo assignment (CommonJS)
        # 3. Check for window.foo assignment (Global)
        # This requires checking the context of the node, which is hard without parent pointers
        # But we can check if the node ITSELF is part of such assignment
        
        return False
        
    def _is_framework_handler(self, node: ASTNode) -> bool:
        """Check if function looks like Express/Next.js/HTTP handler."""
        # Heuristic: Function with (req, res, next) arguments
        if node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 
                        'function_declaration', 'function_expression', 'arrow_function'):
             
             # Get params
             params = []
             if hasattr(node.node, 'params'): # Esprima
                 params = node.node.params
             elif hasattr(node.node, 'parameters'): # Tree-sitter
                 params = node.node.parameters
                 
             param_names = []
             for p in params:
                 p_name = self.parser.get_identifier_name(p)
                 if p_name: 
                     param_names.append(p_name)
                     
             if len(param_names) >= 2:
                 if 'req' in param_names[0] and 'res' in param_names[1]:
                     return True
                 if 'request' in param_names[0] and 'response' in param_names[1]:
                     return True
                 if 'ctx' in param_names[0] or 'context' in param_names[0]: # Koa/GraphQL
                     return True
        
        return False
        
    def _get_analyzable_scopes(self, ast: ASTNode) -> List[ASTNode]:
        """
        Get the list of AST scopes to analyze.
        
        Optimization:
        - If we find exports or framework handlers, ONLY analyze those.
        - If we find nothing specific (legacy script), analyze the whole AST.
        """
        target_scopes = []
        
        # Walk the AST once to find targets
        # We only look at top-level or near-top-level functions to avoid deep traversal
        # But parser.walk does deep traversal. We might want a shallow walk?
        # For now, standard walk is fine as finding targets is fast.
        
        for node in self.parser.walk(ast):
            # Check for exports
            if self._is_exported_or_public(node):
                target_scopes.append(node)
                continue
                
            # Check for framework handlers
            if self._is_framework_handler(node):
                target_scopes.append(node)
                continue
                
        # If we found targets, return them
        if target_scopes:
            logger.info(f"BusinessLogicFuzzer: Targeted analysis on {len(target_scopes)} scopes (skipping internals)")
            return target_scopes
            
        # Fallback: Analyze everything
        logger.debug("BusinessLogicFuzzer: No targets found, analyzing full AST")
        return [ast]

    def _walk_scopes(self, scopes: List[ASTNode]):
        """Yield nodes from specific scopes only."""
        for scope in scopes:
            yield from self.parser.walk(scope)

    @timeout(60)
    def detect(self, parsed_file: Any, context: Any = None) -> List[Finding]:
        """Pipeline-compatible entry point (delegates to analyze)."""
        return self.analyze(parsed_file, context)

    def analyze(self, parsed_file: Any, context: Any = None) -> List[Finding]:
        """
        Main entry point for business logic analysis.
        """
        findings: List[Finding] = []
        
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = parsed_file.file_path
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"

        # OPTIMIZATION: Cache lines once to avoid repeated splitting in _get_code_snippet
        self._source_lines = self.source_code.split('\n')
        
        # Early bailout for minified/large files (performance optimization)
        # Use AnalyzabilityContext if available, otherwise fallback to heuristic
        should_skip = False

        # Check context first
        if context and hasattr(context, 'should_skip_aggressive_detectors'):
            if context.should_skip_aggressive_detectors:
                should_skip = True
                logger.debug(
                    f"BusinessLogicFuzzer: Skipping {file_path} - "
                    f"minified file (score: {getattr(context, 'minification_score', 0):.2f})"
                )
        
        # Also check size heuristic if not already skipped
        if not should_skip and self._is_heavily_minified_or_too_large(self.source_code):
            should_skip = True
            logger.debug(
                f"BusinessLogicFuzzer: Skipping {file_path} "
                f"({len(self.source_code)} bytes, {self.source_code.count(chr(10))} lines) - "
                f"file is minified or too large for deep semantic analysis"
            )
        
        if should_skip:
            return findings
            
        # Initialize AST if not provided in parsed_file
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        
        if not ast:
            return findings

        # Initialize AST Query Engine if possible
        try:
            self._query_engine = ASTQueryEngine(ast, self.source_code, self.parser)
        except Exception:
            self._query_engine = None
        
        # OPTIMIZATION: Get analyzable scopes (exports only)
        analyzable_scopes = self._get_analyzable_scopes(ast)

        # Step 1: Identify critical variables
        critical_vars = self._identify_critical_variables(analyzable_scopes)
        
        if not critical_vars:
            return findings  # No business logic variables found
        
        # Step 2: Detect Race Conditions (Check-Gap-Act)
        findings.extend(self._detect_race_conditions(analyzable_scopes, critical_vars, file_path))
        
        # Step 3: Detect Price Manipulation
        findings.extend(self._detect_price_manipulation(analyzable_scopes, critical_vars, file_path))
        
        # Step 4: Detect Privilege Escalation
        findings.extend(self._detect_privilege_escalation(analyzable_scopes, critical_vars, file_path))
        
        # Step 5: Detect Workflow Bypass
        findings.extend(self._detect_workflow_bypass(analyzable_scopes, critical_vars, file_path))
        
        return findings
    
    def _identify_critical_variables(self, scopes: List[ASTNode]) -> Dict[str, CriticalVariable]:
        """
        Scan AST scopes to find variables with business-critical names.
        """
        critical_vars: Dict[str, CriticalVariable] = {}
        
        for node in self._walk_scopes(scopes):
            # Look for variable declarations and identifiers
            if node.type in ('VariableDeclarator', 'variable_declarator'):
                var_name = self._get_variable_name(node)
                if var_name:
                    var_type = self._classify_variable(var_name)
                    if var_type:
                        critical_vars[var_name] = CriticalVariable(
                            name=var_name,
                            var_type=var_type,
                            first_seen_line=node.line,
                            operations=[]
                        )
        
        return critical_vars
    
    def _classify_variable(self, var_name: str) -> Optional[str]:
        """
        Classify a variable based on its name.
        Returns: 'financial', 'state', 'auth', 'limit', or None
        """
        lower_name = var_name.lower()
        
        if any(keyword in lower_name for keyword in self.FINANCIAL_KEYWORDS):
            return 'financial'
        if any(keyword in lower_name for keyword in self.STATE_KEYWORDS):
            return 'state'
        if any(keyword in lower_name for keyword in self.LIMIT_KEYWORDS):
            return 'limit'
        
        return None
    
    def _get_variable_name(self, node: ASTNode) -> Optional[str]:
        """Extract variable name from a declarator node."""
        if hasattr(node.node, 'id'):
            return self.parser.get_identifier_name(node.node.id)
        return None
    
    def _detect_race_conditions(
        self, 
        ast: ASTNode, 
        critical_vars: Dict[str, CriticalVariable],
        file_path: str
    ) -> List[Finding]:
        """
        Detect Check-Gap-Act patterns that could lead to race conditions.
        
        Pattern:
        1. Read critical variable (e.g., if (balance >= amount))
        2. Async operation (await, setTimeout, etc.)
        3. Write to critical variable (balance -= amount)
        """
        findings: List[Finding] = []
        
        # Track state: variable -> (check_line, has_async_gap)
        check_state: Dict[str, Tuple[int, bool]] = {}
        
        for node in self.parser.walk(ast):
            # Detect reads in conditionals
            if node.type in ('IfStatement', 'if_statement'):
                vars_in_condition = self._extract_variables_from_node(node)
                for var in vars_in_condition:
                    if var in critical_vars:
                        check_state[var] = (node.line, False)
            
            # Detect async gaps
            if self._is_async_operation(node):
                # Mark all tracked variables as having an async gap
                for var in check_state:
                    line, _ = check_state[var]
                    check_state[var] = (line, True)
            
            # Detect writes (assignments)
            if node.type in ('AssignmentExpression', 'assignment_expression', 
                            'UpdateExpression', 'update_expression'):
                var = self._get_assignment_target(node)
                if var and var in check_state:
                    check_line, has_gap = check_state[var]
                    if has_gap:
                        # RACE CONDITION FOUND!
                        findings.append(self._create_race_finding(
                            var, check_line, node.line, file_path
                        ))
                        del check_state[var]  # Clear to avoid duplicates
        
        return findings
    
    def _detect_price_manipulation(
        self,
        ast: ASTNode,
        critical_vars: Dict[str, CriticalVariable],
        file_path: str
    ) -> List[Finding]:
        """
        Detect price manipulation vulnerabilities.
        
        Patterns:
        - User-controlled price/amount without validation
        - No check for negative numbers
        - No check for overflow
        """
        findings: List[Finding] = []
        
        financial_vars = [v for v in critical_vars.values() if v.var_type == 'financial']
        
        for node in self.parser.walk(ast):
            if node.type in ('AssignmentExpression', 'assignment_expression'):
                target = self._get_assignment_target(node)
                
                # Check if assigning to a financial variable
                if target and any(v.name == target for v in financial_vars):
                    # Check if the source is user-controlled
                    source = self._get_assignment_source(node)
                    if self._is_user_controlled(source):
                        # Check if there's validation nearby
                        if not self._has_validation_nearby(node, target):
                            findings.append(Finding(
                                vulnerability_type=VulnerabilityType.OTHER,
                                title="Price Manipulation: Unvalidated User Input",
                                description=f"Financial variable `{target}` is assigned from user input without validation. "
                                           f"An attacker could provide negative numbers or extremely large values.",
                                severity=Severity.HIGH,
                                location=Location(
                                    file_path=file_path,
                                    line_start=node.line,
                                    line_end=node.line,
                                    code_snippet=self._get_code_snippet(node.line)
                                ),
                                ast_score=0.85,
                                context_score=0.8,
                                exploit_score=0.9,
                                remediation="Add validation: ensure the value is positive and within acceptable range.",
                                metadata={"variable": target, "type": "price_manipulation"}
                            ))
        
        return findings
    
    def _detect_privilege_escalation(
        self,
        ast: ASTNode,
        critical_vars: Dict[str, CriticalVariable],
        file_path: str
    ) -> List[Finding]:
        """
        Detect privilege escalation through state variable manipulation.
        
        Pattern:
        - isAdmin, role, permission set from user input
        """
        findings: List[Finding] = []
        
        state_vars = [v for v in critical_vars.values() if v.var_type == 'state']
        
        for node in self.parser.walk(ast):
            if node.type in ('AssignmentExpression', 'assignment_expression'):
                target = self._get_assignment_target(node)
                
                if target and any(v.name == target for v in state_vars):
                    source = self._get_assignment_source(node)
                    if self._is_user_controlled(source):
                        findings.append(Finding(
                            vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                            title="Privilege Escalation: Client-Controlled Authorization",
                            description=f"Authorization variable `{target}` is set from user input. "
                                       f"An attacker can manipulate this to gain elevated privileges.",
                            severity=Severity.CRITICAL,
                            location=Location(
                                file_path=file_path,
                                line_start=node.line,
                                line_end=node.line,
                                code_snippet=self._get_code_snippet(node.line)
                            ),
                            ast_score=0.95,
                            context_score=0.9,
                            exploit_score=0.95,
                            remediation="Never trust client-provided authorization data. Validate against server-side session.",
                            metadata={"variable": target, "type": "privilege_escalation"}
                        ))
        
        return findings
    
    def _detect_workflow_bypass(
        self,
        ast: ASTNode,
        critical_vars: Dict[str, CriticalVariable],
        file_path: str
    ) -> List[Finding]:
        """
        Detect workflow bypass vulnerabilities.
        
        Pattern:
        - State transitions (step1 -> step2 -> step3) that can be skipped
        """
        findings: List[Finding] = []
        
        # Look for state variables that represent workflow steps
        workflow_vars = [v for v in critical_vars.values() 
                        if v.var_type == 'state' and 
                        any(kw in v.name.lower() for kw in ['step', 'stage', 'phase', 'status'])]
        
        for var in workflow_vars:
            # Check if the variable is set from user input anywhere
            for node in self.parser.walk(ast):
                if node.type in ('AssignmentExpression', 'assignment_expression'):
                    target = self._get_assignment_target(node)
                    if target == var.name:
                        source = self._get_assignment_source(node)
                        if self._is_user_controlled(source):
                            findings.append(Finding(
                                vulnerability_type=VulnerabilityType.OTHER,
                                title="Workflow Bypass: Client-Controlled State",
                                description=f"Workflow state variable `{var.name}` can be manipulated by the user. "
                                           f"An attacker could skip payment or verification steps.",
                                severity=Severity.HIGH,
                                location=Location(
                                    file_path=file_path,
                                    line_start=node.line,
                                    line_end=node.line,
                                    code_snippet=self._get_code_snippet(node.line)
                                ),
                                ast_score=0.9,
                                context_score=0.85,
                                exploit_score=0.9,
                                remediation="Enforce workflow transitions server-side. Never trust client state.",
                                metadata={"variable": var.name, "type": "workflow_bypass"}
                            ))
        
        return findings
    
    # Helper methods
    
    def _is_async_operation(self, node: ASTNode) -> bool:
        """Check if a node represents an async operation."""
        code = self._get_node_text(node)
        return any(pattern in code for pattern in self.ASYNC_PATTERNS)
    
    def _extract_variables_from_node(self, node: ASTNode) -> Set[str]:
        """Extract all variable names from a node."""
        variables = set()
        for child in self.parser.walk(node):
            if child.type in ('Identifier', 'identifier'):
                name = self.parser.get_identifier_name(child.node)
                if name:
                    variables.add(name)
        return variables
    
    def _get_assignment_target(self, node: ASTNode) -> Optional[str]:
        """Get the variable being assigned to."""
        if hasattr(node.node, 'left'):
            return self.parser.get_identifier_name(node.node.left)
        elif hasattr(node.node, 'argument'):
            return self.parser.get_identifier_name(node.node.argument)
        return None
    
    def _get_assignment_source(self, node: ASTNode) -> str:
        """Get the source of an assignment as text."""
        if hasattr(node.node, 'right'):
            return self._get_node_text(node.node.right)
        return ""
    
    def _is_user_controlled(self, source_text: str) -> bool:
        """Heuristic: Check if source appears to be user-controlled."""
        user_patterns = [
            'req.body', 'req.query', 'req.params', 'request.body',
            'params.', 'query.', 'body.', 'input.', 'form.',
            'location.search', 'window.location', 'document.cookie',
            'localStorage', 'sessionStorage', 'URLSearchParams'
        ]
        return any(pattern in source_text for pattern in user_patterns)
    
    def _has_validation_nearby(self, node: ASTNode, var_name: str) -> bool:
        """
        Check if there's validation logic near this assignment.
        Heuristic: Look for comparisons or Math.max/min within 5 lines.
        """
        # OPTIMIZATION: Use cached source lines
        if not hasattr(self, '_source_lines'):
            self._source_lines = self.source_code.split('\n')
            
        start_line = max(1, node.line - 5)
        end_line = node.line + 5
        
        # Slicing list is much faster than split()
        lines = self._source_lines[start_line-1:end_line]
        code_context = '\n'.join(lines)
        
        validation_patterns = [
            f'{var_name} > 0',
            f'{var_name} >= 0',
            f'{var_name} < ',
            'Math.max',
            'Math.min',
            'parseInt',
            'parseFloat',
            'isNaN',
            'Number.isFinite'
        ]
        
        return any(pattern in code_context for pattern in validation_patterns)
    
    def _get_node_text(self, node: Any) -> str:
        """Get text representation of a node."""
        try:
            if hasattr(node, 'text'):
                return node.text.decode('utf-8') if isinstance(node.text, bytes) else str(node.text)
            return str(node)
        except:
            return ""
    
    def _get_code_snippet(self, line: int, context: int = 2) -> str:
        """Get code snippet around a line."""
        # OPTIMIZATION: Use cached source lines
        if not hasattr(self, '_source_lines'):
            self._source_lines = self.source_code.split('\n')
            
        start = max(0, line - context - 1)
        end = min(len(self._source_lines), line + context)
        return '\n'.join(self._source_lines[start:end])
    
    def _create_race_finding(
        self, 
        var_name: str, 
        check_line: int, 
        write_line: int,
        file_path: str
    ) -> Finding:
        """Create a race condition finding."""
        return Finding(
            vulnerability_type=VulnerabilityType.RACE_CONDITION,
            title=f"Race Condition: TOCTOU on `{var_name}`",
            description=f"Critical variable `{var_name}` is checked at line {check_line}, "
                       f"then an async operation occurs, then it's modified at line {write_line}. "
                       f"This creates a Time-of-Check Time-of-Use (TOCTOU) race condition. "
                       f"An attacker can send parallel requests to exploit this gap.",
            severity=Severity.HIGH,
            location=Location(
                file_path=file_path,
                line_start=check_line,
                line_end=write_line,
                code_snippet=self._get_code_snippet(check_line, context=5)
            ),
            ast_score=0.9,
            context_score=0.85,
            exploit_score=0.9,
            remediation="Use database transactions or atomic operations. Lock the resource during the check-act sequence.",
            metadata={
                "variable": var_name,
                "check_line": check_line,
                "write_line": write_line,
                "type": "toctou_race"
            }
        )
