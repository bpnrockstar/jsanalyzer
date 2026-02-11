"""
PostMessage Detector.
Detects unsafe window.postMessage handlers.
Enhanced with taint validation for event.data → sink flow confirmation.
"""

import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

# Lazy import to avoid circular deps
_TaintValidator = None

def _get_taint_validator():
    global _TaintValidator
    if _TaintValidator is None:
        from jsanalyzer.analysis.taint_validator import TaintValidator
        _TaintValidator = TaintValidator
    return _TaintValidator

@dataclass
class PostMessageCheck:
    line: int
    has_origin_check: bool
    sinks_found: List[str]
    handler_code: str
    node: ASTNode
    # Rich metadata for analysis-derived PoC generation
    handler_actions: List[str] = None       # action strings dispatched (e.g., ['navigate', 'setConfig'])
    message_format: str = 'unknown'         # expected format: 'json_object', 'string', 'structured'
    origin_check_type: str = 'none'         # 'none', 'weak', 'strict'
    event_param_name: str = 'event'         # parameter name for the event (e, evt, msg, event)
    dangerous_operations: List[str] = None  # what handler does with data (eval, innerHTML, location)

    def __post_init__(self):
        if self.handler_actions is None:
            self.handler_actions = []
        if self.dangerous_operations is None:
            self.dangerous_operations = []

class PostMessageDetector:
    """
    Detects insecure postMessage event handlers.
    Checks for:
    1. missing event.origin validation
    2. usage of event.data in dangerous sinks
    """
    
    SINKS = [
        'eval', 'setTimeout', 'setInterval', 'Function',
        'document.write', 'document.writeln', 'innerHTML', 'outerHTML',
        'location.href', 'location.assign', 'location.replace', 'window.location'
    ]
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._taint = None  # TaintValidator instance

    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            ast = source_code.ast
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
            ast = self.parser.parse(self.source_code)

        # Initialize taint validator from pre-computed flows
        try:
            TV = _get_taint_validator()
            self._taint = TV(source_code)
        except Exception:
            self._taint = None

        findings = []
        if not ast:
            return findings
            
        handlers = self._find_message_handlers(ast)
        
        for handler in handlers:
            # Analyze handler for security
            check = self._analyze_handler(handler)
            
            if not check.has_origin_check or check.sinks_found:
                finding = self._create_finding(check, file_path)
                findings.append(finding)
                
        return findings

    def _find_message_handlers(self, ast: Any) -> List[ASTNode]:
        """Find addEventListener('message', ...) or onmessage = ..."""
        handlers = []
        for node in self.parser.walk(ast):
            # 1. addEventListener
            if node.type == 'CallExpression':
                callee = self.parser.get_callee_name(node)
                if callee and 'addEventListener' in callee:
                    args = getattr(node.node, 'arguments', [])
                    if args and len(args) >= 2:
                        event_type = getattr(args[0], 'value', '')
                        if event_type == 'message':
                            handlers.append(ASTNode(args[1], None)) # The callback
                            
            # 2. onmessage assignment
            if node.type == 'AssignmentExpression':
                left = getattr(node.node, 'left', None)
                name = self.parser.get_identifier_name(left)
                if name and 'onmessage' in name:
                    handlers.append(ASTNode(getattr(node.node, 'right', None), None))
                    
        return handlers

    def _analyze_handler(self, handler_node: ASTNode) -> PostMessageCheck:
        """Analyze logic inside the handler with rich metadata extraction."""
        handler_ast = handler_node.node
        
        has_origin_check = False
        origin_in_condition = False
        origin_check_type = 'none'
        sinks = []
        has_event_data_access = False
        event_data_vars = set()  # Track aliases of event.data
        event_param_name = 'event'  # Default, will try to detect actual name
        handler_actions = []  # Dispatch action strings
        message_format = 'unknown'
        dangerous_operations = []
        
        # Detect event parameter name from function parameters
        event_param_name = self._detect_event_param(handler_ast)
        event_aliases = {event_param_name, 'event', 'e', 'evt', 'msg'}
        
        sub_walker = self.parser.walk(handler_ast)
        
        for n in sub_walker:
            # Origin Check — track whether it's inside a conditional
            if n.type == 'MemberExpression':
                prop = self.parser.get_identifier_name(getattr(n.node, 'property', None))
                obj = self.parser.get_identifier_name(getattr(n.node, 'object', None))
                if prop == 'origin' and obj in event_aliases:
                    has_origin_check = True
                # Track event.data access and aliases
                if prop == 'data' and obj in event_aliases:
                    has_event_data_access = True

            # Track assignments like: var data = event.data; const {action, url} = event.data
            if n.type in ('VariableDeclarator', 'AssignmentExpression'):
                raw = n.node
                rhs = getattr(raw, 'init', None) or getattr(raw, 'right', None)
                if rhs:
                    rhs_name = self.parser.get_identifier_name(rhs)
                    if rhs_name and '.data' in rhs_name:
                        lhs = getattr(raw, 'id', None) or getattr(raw, 'left', None)
                        lhs_name = self.parser.get_identifier_name(lhs)
                        if lhs_name:
                            event_data_vars.add(lhs_name)
                        # Detect destructuring: const {action, url} = event.data
                        if hasattr(lhs, 'type') and lhs.type in ('ObjectPattern', 'object_pattern'):
                            message_format = 'json_object'
                            for prop_node in (lhs.properties if hasattr(lhs, 'properties') else []):
                                key = self.parser.get_identifier_name(getattr(prop_node, 'key', None))
                                if key:
                                    handler_actions.append(key)

            # Detect action dispatch: switch(data.action) or if(data.type === 'navigate')
            if n.type in ('SwitchStatement', 'switch_statement'):
                disc = getattr(n.node, 'discriminant', None)
                disc_name = self.parser.get_identifier_name(disc) if disc else ''
                if disc_name and ('data' in disc_name.lower() or 'action' in disc_name.lower() or 'type' in disc_name.lower() or disc_name in event_data_vars):
                    message_format = 'json_object'
                    # Extract case values as handler actions
                    for child in (n.node.cases if hasattr(n.node, 'cases') else []):
                        test = getattr(child, 'test', None)
                        if test:
                            val = getattr(test, 'value', None)
                            if val and isinstance(val, str):
                                handler_actions.append(val)

            # Detect if(data.action === 'something') or if(data.type === 'navigate')
            if n.type in ('BinaryExpression', 'binary_expression'):
                left_name = self.parser.get_identifier_name(getattr(n.node, 'left', None)) or ''
                right_node = getattr(n.node, 'right', None)
                op = getattr(n.node, 'operator', '')
                if op in ('===', '==', '!==', '!='):
                    # Check if left side references data.action/data.type
                    if any(kw in left_name.lower() for kw in ('action', 'type', 'command', 'cmd', 'method')):
                        if any(alias in left_name for alias in event_data_vars) or 'data.' in left_name:
                            val = getattr(right_node, 'value', None)
                            if val and isinstance(val, str):
                                handler_actions.append(val)
                                message_format = 'json_object'

            # Check if origin is inside IfStatement or conditional expression
            if n.type in ('IfStatement', 'if_statement', 'ConditionalExpression'):
                test_node = getattr(n.node, 'test', None) or getattr(n.node, 'condition', None)
                if test_node:
                    for inner in self.parser.walk(test_node):
                        inner_prop = self.parser.get_identifier_name(getattr(inner.node, 'property', None)) if hasattr(inner.node, 'property') else None
                        if inner_prop == 'origin':
                            origin_in_condition = True
                            # Classify origin check strength
                            origin_check_type = self._classify_origin_check(test_node)
            
            # Sinks - fix overly broad pattern matching
            if n.type == 'CallExpression':
                callee = self.parser.get_callee_name(n)
                if callee:
                    callee_lower = callee.lower()
                    # Precise matching for function calls
                    is_sink = any(
                        callee_lower == s.lower() or callee_lower.endswith('.' + s.lower())
                        for s in ('eval', 'setTimeout', 'setInterval', 'Function')
                    ) or any(
                        s in callee_lower
                        for s in ('document.write', 'document.writeln', 'location.href', 
                                 'location.assign', 'location.replace', 'window.location')
                    )
                    if is_sink:
                        # Check if event.data flows to this sink
                        sink_has_data_flow = False
                        args = getattr(n.node, 'arguments', [])
                        if hasattr(n.node, 'children') and n.node.children:
                            for child in n.node.children:
                                child_name = self.parser.get_identifier_name(child)
                                if child_name and ('.data' in child_name or child_name in event_data_vars):
                                    sink_has_data_flow = True
                                    break
                        if args:
                            for arg in args:
                                arg_name = self.parser.get_identifier_name(arg)
                                if arg_name and ('.data' in arg_name or arg_name in event_data_vars):
                                    sink_has_data_flow = True
                                    break
                        # Also check via taint validator
                        if not sink_has_data_flow and self._taint:
                            sink_line = getattr(n, 'line', 0)
                            if sink_line and self._taint.has_user_input_flow(sink_line, tolerance=2):
                                sink_has_data_flow = True
                        sinks.append((callee, sink_has_data_flow))
                        # Track the dangerous operation
                        dangerous_operations.append(callee)

            # innerHTML/outerHTML assignment: element.innerHTML = event.data
            if n.type == 'AssignmentExpression':
                 left = self.parser.get_identifier_name(getattr(n.node, 'left', None))
                 if left and any(sink in left for sink in ('innerHTML', 'outerHTML')):
                     sinks.append((left, True))
                     dangerous_operations.append(left)
                 if left and 'location' in left:
                     sinks.append(('location assignment', True))
                     dangerous_operations.append('location assignment')

        # Detect JSON.parse usage → message_format = 'json_object'
        handler_text = ''
        if hasattr(handler_ast, 'text'):
            handler_text = handler_ast.text.decode('utf-8', errors='replace') if isinstance(handler_ast.text, bytes) else str(handler_ast.text or '')
        if 'JSON.parse' in handler_text:
            message_format = 'json_object'
        elif message_format == 'unknown' and has_event_data_access:
            # If data is accessed but not parsed, likely string
            message_format = 'string' if not handler_actions else 'json_object'

        # Refined origin check classification
        if origin_in_condition:
            # Already classified in the loop
            pass
        elif has_origin_check:
            origin_check_type = 'weak'  # origin accessed but not in condition
        # else remains 'none'
        effective_origin_check = origin_in_condition or has_origin_check
        
        loc = getattr(handler_node.node, 'loc', None)
        start_line = 0
        if loc:
             if hasattr(loc, 'start'):
                 start_line = getattr(loc.start, 'line', 0)
             elif isinstance(loc, dict):
                 start_line = loc.get('start', {}).get('line', 0)

        # Extract handler code snippet for metadata
        handler_code_snippet = handler_text[:500] if handler_text else ''
                 
        return PostMessageCheck(
            line=start_line,
            has_origin_check=effective_origin_check,
            sinks_found=[s[0] for s in sinks],
            handler_code=handler_code_snippet,
            node=handler_node,
            handler_actions=list(set(handler_actions)),  # deduplicate
            message_format=message_format,
            origin_check_type=origin_check_type if origin_in_condition else ('weak' if has_origin_check else 'none'),
            event_param_name=event_param_name,
            dangerous_operations=list(set(dangerous_operations)),
        )

    def _detect_event_param(self, handler_ast) -> str:
        """Detect the parameter name used for the message event.
        
        e.g., function(event), (e) =>, function handleMsg(evt)
        """
        # Check for function parameters
        params = getattr(handler_ast, 'params', None)
        if params and isinstance(params, list) and len(params) > 0:
            first_param = params[0]
            name = self.parser.get_identifier_name(first_param)
            if name:
                return name
        # tree-sitter: child_by_field_name('parameters')
        if hasattr(handler_ast, 'child_by_field_name'):
            params_node = handler_ast.child_by_field_name('parameters')
            if params_node and hasattr(params_node, 'children'):
                for child in params_node.children:
                    name = self.parser.get_identifier_name(child)
                    if name and name not in ('(', ')', ','):
                        return name
        return 'event'

    def _classify_origin_check(self, test_node) -> str:
        """Classify origin check strength from a conditional test node.
        
        Returns:
            'strict': event.origin === 'https://exact-domain.com'
            'weak': event.origin.includes('domain') or indexOf
            'none': no origin check found
        """
        test_text = ''
        if hasattr(test_node, 'text'):
            raw = test_node.text
            test_text = raw.decode('utf-8', errors='replace') if isinstance(raw, bytes) else str(raw or '')
        
        test_lower = test_text.lower()
        
        # Strict: exact equality check
        if 'origin' in test_lower and ('===' in test_lower or '!==' in test_lower):
            return 'strict'
        # Weak: includes/indexOf/startsWith/regex
        if 'origin' in test_lower and any(pat in test_lower for pat in ('.includes(', '.indexof(', '.startswith(', '.match(', '.test(')):
            return 'weak'
        # Weak: any origin access without strict equality
        if 'origin' in test_lower:
            return 'weak'
        return 'none'

    def _create_finding(self, check: PostMessageCheck, file_path: str) -> Finding:
        
        # Generate PoC
        poc_html = f'''
<html>
<body>
<iframe src="TARGET_URL" onload="this.contentWindow.postMessage('<img src=x onerror=alert(1)>', '*')"></iframe>
<script>
    // Malicious PoC for {file_path}
    // Target listens to messages without origin validation.
</script>
</body>
</html>
        '''
        
        desc = "Insecure `postMessage` handler detected."
        if not check.has_origin_check:
            desc += " Missing `event.origin` validation."
        if check.sinks_found:
            desc += f" Data flows to sinks: {', '.join(check.sinks_found)}."
            
        loc = getattr(check.node.node, 'loc', None)
        start_line = 0
        if loc:
            if isinstance(loc, dict):
                start_line = loc.get('start', {}).get('line', 0)
            else:
                start = getattr(loc, 'start', None)
                start_line = getattr(start, 'line', 0)
        
        # Calculate confidence based on findings
        has_sinks = bool(check.sinks_found)
        no_origin = not check.has_origin_check
        
        # Higher exploit score if dangerous sinks are used without origin check
        exploit_score = 0.9 if (has_sinks and no_origin) else 0.7
        ast_score = 0.9  # We found the pattern in AST
        context_score = 0.8 if no_origin else 0.5  # No origin check is more concerning
                    
        return Finding(
            vulnerability_type=VulnerabilityType.DOM_XSS, # or create specialized type
            title="Insecure PostMessage Handler",
            description=desc,
            severity=Severity.HIGH if check.sinks_found else Severity.MEDIUM,
            source_url=file_path,
            location=Location(
                file_path=file_path, 
                line_start=start_line,
                line_end=start_line,
                code_snippet=check.handler_code[:200] if check.handler_code else "[Handler Code]"
            ),
            ast_score=ast_score,
            context_score=context_score,
            exploit_score=exploit_score,
            metadata={
                'vuln_subtype': 'postmessage',
                'sinks': check.sinks_found,
                'origin_check': check.has_origin_check,
                'origin_check_type': check.origin_check_type,
                'handler_actions': check.handler_actions,
                'message_format': check.message_format,
                'event_param_name': check.event_param_name,
                'dangerous_operations': check.dangerous_operations,
                'handler_code': check.handler_code[:300] if check.handler_code else '',
            },
            poc=poc_html
        )
