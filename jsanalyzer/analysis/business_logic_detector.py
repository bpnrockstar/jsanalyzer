
import logging
import re
from typing import List, Any, Dict, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

class BusinessLogicDetector:
    """
    Enhanced Business Logic Detector with AST-based object validation.
    
    PATCH #3: Added payment payload validation through AST analysis.
    """
    
    def __init__(self, parser=None):
        self._parser = parser if parser is not None else ASTParser()
    
    # Legacy regex patterns (keeping for backwards compatibility)
    PATTERNS = {
        'negative_price': {
            'patterns': [
                r'price\s*<\s*0',
                r'total\s*<\s*0', 
                r'amount\s*<\s*0',
            ],
            'title': 'Potential Negative Price/Amount Check',
            'severity': Severity.MEDIUM,
            'description': 'Checking for negative prices client-side might imply that negative values are technically possible but "blocked" by UI only.'
        },
        'client_side_admin': {
            'patterns': [
                r'isAdmin\s*=\s*true',
                r'role\s*=\s*[\'"]admin[\'"]',
                r'localStorage\.setItem\s*\(\s*[\'"]admin[\'"]',
                r'localStorage\.admin',
            ],
            'title': 'Potential Client-Side Privilege Escalation',
            'severity': Severity.HIGH,
            'description': 'Storing or assigning admin privileges on the client-side is insecure.'
        },
        'free_order': {
            'patterns': [
                r'total\s*===\s*0',
                r'price\s*===\s*0',
                r'isPaid\s*=\s*true',
            ],
            'title': 'Potential Free Order Logic',
            'severity': Severity.MEDIUM,
            'description': 'Logic checking for zero price or forcing payment status client-side.'
        }
    }

    def detect(self, parsed_file: Any, context: Any = None) -> List[Finding]:
        """Enhanced detection with AST-based object validation and function-scoped pattern matching."""
        source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', 'unknown') or getattr(parsed_file, 'url', 'unknown')
        
        findings = []
        
        # Early bailout for minified/large files (performance optimization)
        if context and hasattr(context, 'should_skip_aggressive_detectors'):
            if context.should_skip_aggressive_detectors:
                logger.debug(
                    f"BusinessLogicDetector: Skipping {file_path} - "
                    f"minified file (score: {getattr(context, 'minification_score', 0):.2f})"
                )
                return findings
        
        # Parse AST once for all detections
        ast = self._parser.parse(source_code, tolerant=True)
        
        # PHASE 2C: Function-scoped legacy pattern detection
        if ast:
            findings.extend(self._detect_legacy_patterns_scoped(source_code, file_path, ast))
        else:
            # Fallback to global regex if AST parsing fails
            findings.extend(self._detect_legacy_patterns(source_code, file_path))
        
        # AST-based payment object validation  
        if ast:
            findings.extend(self._detect_payment_object_issues(ast, source_code, file_path))
        
        return findings

    def _detect_legacy_patterns(self, source_code: str, file_path: str) -> List[Finding]:
        """Legacy regex-based detection (fallback when AST unavailable)."""
        findings = []
        
        for category, config in self.PATTERNS.items():
            for pattern in config['patterns']:
                for match in re.finditer(pattern, source_code, re.IGNORECASE):
                    line_num = source_code[:match.start()].count('\n') + 1
                    
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.OTHER,
                        title=config['title'],
                        description=config['description'] + f"\nPattern: `{pattern}`",
                        severity=config['severity'],
                        source_url=file_path,
                        location=Location(file_path, line_num, line_num, match.group(0))
                    ))
        
        return findings
    
    def _detect_legacy_patterns_scoped(self, source_code: str, file_path: str, ast: Any) -> List[Finding]:
        """PHASE 2C: Function-scoped regex pattern detection to reduce false positives.
        
        Only reports matches that occur within function bodies, ignoring:
        - Top-level variable declarations
        - Comments and documentation
        - Test files (detected via function names)
        - String literals in unrelated code
        """
        findings = []
        
        # Extract all function boundaries from AST
        function_ranges = self._extract_function_ranges(ast, source_code)
        
        if not function_ranges:
            # No functions found, fall back to whole-file detection
            logger.debug(f"No functions found in {file_path}, using whole-file detection")
            return self._detect_legacy_patterns(source_code, file_path)
        
        for category, config in self.PATTERNS.items():
            for pattern in config['patterns']:
                for match in re.finditer(pattern, source_code, re.IGNORECASE):
                    match_line = source_code[:match.start()].count('\n') + 1
                    
                    # Check if match is within any function body
                    in_function = False
                    function_name = None
                    
                    for func_info in function_ranges:
                        if func_info['start_line'] <= match_line <= func_info['end_line']:
                            in_function = True
                            function_name = func_info['name']
                            
                            # Skip test functions (common source of false positives)
                            if self._is_test_function(function_name):
                                logger.debug(f"Skipping match in test function: {function_name}")
                                in_function = False
                            break
                    
                    if in_function:
                        findings.append(Finding(
                            vulnerability_type=VulnerabilityType.OTHER,
                            title=config['title'],
                            description=config['description'] + f"\nPattern: `{pattern}`\nFound in function: `{function_name}`",
                            severity=config['severity'],
                            source_url=file_path,
                            location=Location(file_path, match_line, match_line, match.group(0)),
                            metadata={
                                'function_scoped': True,
                                'function_name': function_name,
                                'pattern_category': category
                            }
                        ))
        
        return findings
    
    def _extract_function_ranges(self, ast: Any, source_code: str) -> List[Dict]:
        """Extract line ranges for all function definitions in the AST.
        
        Returns list of dicts with 'name', 'start_line', 'end_line' for each function.
        """
        functions = []
        
        for node in self._parser.walk(ast):
            # Function declarations: function foo() {}
            if node.type in ('FunctionDeclaration', 'function_declaration'):
                func_name = self._get_function_name(node)
                if func_name:
                    functions.append({
                        'name': func_name,
                        'start_line': node.start_point[0] + 1,
                        'end_line': node.end_point[0] + 1
                    })
            
            # Arrow functions and function expressions assigned to variables
            # const foo = () => {} or const foo = function() {}
            elif node.type in ('VariableDeclarator', 'variable_declarator'):
                name_node = node.child_by_field_name('name')
                value_node = node.child_by_field_name('value')
                
                if name_node and value_node:
                    if value_node.type in ('ArrowFunction', 'arrow_function', 
                                          'FunctionExpression', 'function_expression'):
                        func_name = self._parser.get_node_text(name_node)
                        functions.append({
                            'name': func_name,
                            'start_line': value_node.start_point[0] + 1,
                            'end_line': value_node.end_point[0] + 1
                        })
            
            # Method definitions in classes/objects
            elif node.type in ('MethodDefinition', 'method_definition'):
                func_name = self._get_function_name(node)
                if func_name:
                    functions.append({
                        'name': func_name,
                        'start_line': node.start_point[0] + 1,
                        'end_line': node.end_point[0] + 1
                    })
        
        return functions
    
    def _get_function_name(self, node: ASTNode) -> Optional[str]:
        """Extract function name from a function node."""
        # Try to get name from 'name' field
        name_node = node.child_by_field_name('name')
        if name_node:
            return self._parser.get_node_text(name_node)
        
        # Try to find Identifier child
        for child in getattr(node, 'children', []):
            if child.type in ('Identifier', 'identifier'):
                return self._parser.get_node_text(child)
        
        return 'anonymous'
    
    def _is_test_function(self, func_name: str) -> bool:
        """Check if function name suggests it's a test function."""
        if not func_name:
            return False
        
        test_indicators = [
            'test', 'spec', 'describe', 'it', 'should',
            'mock', 'stub', 'fixture', 'setup', 'teardown'
        ]
        
        func_lower = func_name.lower()
        return any(indicator in func_lower for indicator in test_indicators)

    # =====================================================================
    # PATCH #3 — AST-Based Payment Object Validation
    # =====================================================================
    
    def _detect_payment_object_issues(self, ast: Any, source: str, file_path: str) -> List[Finding]:
        """
        Detect weak payment payload validation through AST analysis.
        
        Looks for fetch calls with object payloads containing payment fields 
        and checks for missing validation patterns.
        """
        findings = []
        
        # Find all fetch/payment calls with object payloads
        payment_calls = self._find_payment_api_calls(ast)
        
        for call_info in payment_calls:
            # Analyze the payload object for validation issues
            validation_issues = self._analyze_payment_payload(call_info['payload'], ast, source)
            
            for issue in validation_issues:
                risk_label = {
                    "items": "possible_empty_cart_free_checkout",
                    "total": "possible_price_manipulation",
                    "quantity": "possible_overflow_or_zero_quantity"
                }.get(issue["field"], "generic_validation_issue")

                findings.append(Finding(
                    vulnerability_type=VulnerabilityType.OTHER,
                    title="Weak Client-Side Payment Validation",
                    description=f"Business risk: {risk_label}\n" + issue["description"] + (
                        f"\n\n"
                        f"**Field:** `{issue['field']}`\n"
                        f"**Endpoint:** `{call_info.get('endpoint', '?')}`\n"
                        f"**Exploit:** {issue.get('exploit_type', 'field_manipulation')}\n\n"
                        f"**Code:**\n```javascript\n{call_info['code_snippet']}\n```"
                    ),
                    severity=Severity.HIGH,
                    source_url=file_path,
                    location=Location(file_path, call_info['line'], call_info['line'],
                                    call_info['code_snippet']),
                    metadata={'vuln_subtype': 'object_validity',
                              'exploit_field': issue['field'],
                              'exploit_type': issue.get('exploit_type', 'unknown'),
                              'business_risk': risk_label,
                              'fact_based': True, 'rule_id': 'OBJECT-VALIDITY-001'},
                ))
        
        return findings
    
    def _find_payment_api_calls(self, ast: Any) -> List[Dict]:
        """Find fetch/axios calls that appear to be payment-related."""
        payment_calls = []
        
        for node in self._parser.walk(ast):
            if node.type != 'CallExpression':
                continue
                
            callee_name = self._parser.get_callee_name(node) or ''
            
            # Check if this is a fetch/axios call
            if not any(api in callee_name.lower() for api in ['fetch', 'axios', 'post', 'put']):
                continue
                
            # Check if URL or endpoint suggests payment
            url_arg = self._get_first_call_argument(node)
            if url_arg:
                url_text = self._parser.get_node_text(url_arg).lower()
                is_payment_endpoint = any(
                    keyword in url_text 
                    for keyword in ['pay', 'payment', 'checkout', 'purchase', 'order', 'transaction']
                )
                
                if is_payment_endpoint:
                    # Look for object payload in arguments
                    payload_obj = self._find_object_payload(node)
                    if payload_obj:
                        payment_calls.append({
                            'line': node.start_point[0] + 1,
                            'endpoint': url_text,
                            'payload': payload_obj,
                            'code_snippet': self._parser.get_node_text(node)[:100]
                        })
        
        return payment_calls
    
    def _get_first_call_argument(self, call_node: ASTNode) -> Optional[ASTNode]:
        """Get the first argument of a call expression."""
        args = call_node.child_by_field_name('arguments')
        if args and args.named_children:
            return args.named_children[0]
        return None
    
    def _find_object_payload(self, call_node: ASTNode) -> Optional[Dict]:
        """Find object literals in call arguments that could be payloads."""
        args = call_node.child_by_field_name('arguments')
        if not args:
            return None
            
        for arg in args.named_children:
            if arg.type not in ('ObjectExpression', 'object'):
                continue
            # Check if this object has a body/data property containing a nested object
            # (fetch options pattern: fetch(url, { body: JSON.stringify({...}) }))
            for prop in arg.named_children:
                if prop.type in ('Property', 'property'):
                    key = self._get_property_key(prop)
                    if key in ('body', 'data'):
                        value_node = prop.child_by_field_name('value')
                        if value_node and value_node.type in ('ObjectExpression', 'object'):
                            return self._parse_object_literal(value_node)
            # Fallback: treat the whole object as the payload
            # (axios pattern: axios.post(url, { price: ..., items: ... }))
            return self._parse_object_literal(arg)
        
        return None
    
    def _parse_object_literal(self, obj_node: ASTNode) -> Dict:
        """Parse an object literal into key-value structure."""
        obj_data = {'properties': {}, 'line': obj_node.start_point[0] + 1}
        
        for child in obj_node.named_children:
            if child.type in ('Property', 'property'):
                key = self._get_property_key(child)
                value = self._get_property_value(child)
                if key:
                    obj_data['properties'][key] = value
                    
        return obj_data
    
    def _get_property_key(self, prop_node: ASTNode) -> Optional[str]:
        """Extract property key from a property node."""
        key_node = prop_node.child_by_field_name('key')
        if key_node:
            return self._parser.get_node_text(key_node).strip('"\'')
        return None
    
    def _get_property_value(self, prop_node: ASTNode) -> Optional[str]:
        """Extract property value from a property node."""
        value_node = prop_node.child_by_field_name('value')
        if value_node:
            return self._parser.get_node_text(value_node)
        return None
        
    def _analyze_payment_payload(self, payload: Dict, ast: Any, source: str) -> List[Dict]:
        """Analyze payment payload with exploit-specific business reasoning."""
        issues = []
        properties = payload.get('properties', {})
        line = payload.get('line', 0)
        
        # =====================================================================
        # PATCH #3 — Business-meaning reasoning per field (v2)
        # =====================================================================
        _FIELD_EXPLOITS = {
            'items': {
                'check': '_has_validation_for_field',
                'title': 'Empty Items → Zero-Cost Checkout',
                'reason': 'Empty items array could allow zero-cost checkout — '
                          'server must verify items count > 0 and match DB prices',
            },
            'quantity': {
                'check': '_has_positive_value_check',
                'title': 'Quantity Manipulation',
                'reason': 'Zero or negative quantity could bypass stock checks and '
                          'create refund-abuse or free-item scenarios',
            },
            'qty': {
                'check': '_has_positive_value_check',
                'title': 'Quantity Manipulation',
                'reason': 'Zero or negative qty bypasses inventory limits',
            },
            'price': {
                'check': '_has_negative_value_check',
                'title': 'Negative Price → Refund Abuse',
                'reason': 'Negative price could convert a purchase into a refund credit; '
                          'server must enforce price >= 0 from authoritative catalog',
            },
            'amount': {
                'check': '_has_negative_value_check',
                'title': 'Negative Amount → Credit Injection',
                'reason': 'Attacker sets amount = -100 to receive store credit instead of paying',
            },
            'total': {
                'check': '_has_negative_value_check',
                'title': 'Total Manipulation',
                'reason': 'Client-computed total is never trustworthy — if not recomputed '
                          'server-side, attacker pays arbitrary amount',
            },
            'cost': {
                'check': '_has_negative_value_check',
                'title': 'Cost Tampering',
                'reason': 'Cost set client-side can be zeroed or negatived before send',
            },
            'discount': {
                'check': '_has_positive_value_check',
                'title': 'Discount > 100% → Negative Price',
                'reason': 'Uncapped discount percentage (e.g. 200%) turns payment into credit',
            },
            'coupon': {
                'check': '_has_validation_for_field',
                'title': 'Coupon Code Without Server Validation',
                'reason': 'Coupon applied client-side without round-trip lets attacker '
                          'fabricate coupon codes or replay expired ones',
            },
            'currency': {
                'check': '_has_validation_for_field',
                'title': 'Currency Confusion Attack',
                'reason': 'Changing currency code (e.g. USD→VND) while keeping numeric '
                          'amount exploits exchange-rate mismatches',
            },
        }

        for field_name, field_value in properties.items():
            field_lower = field_name.lower()
            for exploit_key, exploit_info in _FIELD_EXPLOITS.items():
                if exploit_key not in field_lower:
                    continue
                check_method = getattr(self, exploit_info['check'], None)
                if check_method and not check_method(field_name, line, ast, source):
                    issues.append({
                        'field': field_name,
                        'title': exploit_info['title'],
                        'description': exploit_info['reason'],
                        'exploit_type': exploit_key,
                    })
                break  # one match per property

        return issues

    # =====================================================================
    # PATCH #7 — AST-based validation checks (zero text heuristics)
    # =====================================================================

    def _ast_walk_range(self, ast, source: str, center_line: int, radius: int = 15):
        """Walk AST nodes within ±radius lines of center_line."""
        if ast is None:
            return
        root = ast if not hasattr(ast, 'node') else ast.node
        for node in self._parser.walk(root):
            n_line = node.start_point[0] + 1
            if abs(n_line - center_line) <= radius:
                yield node

    def _has_validation_for_field(self, field_name: str, line: int, ast: Any, source: str) -> bool:
        """AST check: is `field_name` guarded by length/null/Array.isArray?"""
        fl = field_name.lower()
        for node in self._ast_walk_range(ast, source, line, 20):
            # .length member access
            if node.type in ('MemberExpression', 'member_expression'):
                prop = node.child_by_field_name('property')
                obj = node.child_by_field_name('object')
                if prop and (self._parser.get_node_text(prop) or '').lower() == 'length':
                    if obj and fl in (self._parser.get_node_text(obj) or '').lower():
                        return True
            # Array.isArray(field), typeof field, !field
            if node.type in ('CallExpression', 'call_expression'):
                callee = (self._parser.get_callee_name(node) or '').lower()
                if callee in ('array.isarray', 'isnan', 'isfinite'):
                    args = node.child_by_field_name('arguments')
                    if args:
                        arg_text = (self._parser.get_node_text(args) or '').lower()
                        if fl in arg_text:
                            return True
            if node.type in ('UnaryExpression', 'unary_expression'):
                op = node.child_by_field_name('operator')
                if op and (op.text or '') in ('!', 'typeof'):
                    arg = node.child_by_field_name('argument')
                    if arg and fl in (self._parser.get_node_text(arg) or '').lower():
                        return True
            # Equality check  field === null / field === undefined
            if node.type in ('BinaryExpression', 'binary_expression'):
                left = node.child_by_field_name('left')
                right = node.child_by_field_name('right')
                if left and right:
                    lt = (self._parser.get_node_text(left) or '').lower()
                    rt = (self._parser.get_node_text(right) or '').lower()
                    if fl in lt and rt in ('null', 'undefined', '""', "''"):
                        return True
                    if fl in rt and lt in ('null', 'undefined', '""', "''"):
                        return True
        return False

    def _has_negative_value_check(self, field_name: str, line: int, ast: Any, source: str) -> bool:
        """AST-only version: check if field_name is compared with negative boundary."""
        for node in self._parser.walk(ast):
            if node.type == "BinaryExpression":
                left = self._parser.get_node_text(node.child_by_field_name("left"))
                operator = node.child_by_field_name("operator").text if node.child_by_field_name("operator") else ""

                if field_name in left and operator in ["<", "<=", ">"]:
                    return True
        return False

    def _has_positive_value_check(self, field_name: str, line: int, ast: Any, source: str) -> bool:
        """AST-only version: check if field_name is compared with positive boundary."""
        for node in self._parser.walk(ast):
            if node.type == "BinaryExpression":
                left = self._parser.get_node_text(node.child_by_field_name("left"))
                operator = node.child_by_field_name("operator").text if node.child_by_field_name("operator") else ""

                if field_name in left and operator in [">", ">="]:
                    return True
        return False
