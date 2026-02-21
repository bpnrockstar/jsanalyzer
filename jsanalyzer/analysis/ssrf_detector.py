"""
SSRF (Server-Side Request Forgery) Detector for JavaScript.
Detects URL construction from user input that could lead to SSRF.
Uses AST analysis instead of regex for accurate detection on minified code.
"""

import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.symbolic_executor import ExecutionState
from jsanalyzer.analysis.universal_sink_validator import UniversalSinkValidator
from jsanalyzer.analysis.ast_query_engine import ASTQueryEngine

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
class SSRFCandidate:
    """Represents a potential SSRF vulnerability."""
    pattern_type: str
    line: int
    code: str
    url_source: str
    has_validation: bool
    # Rich metadata for analysis-derived PoC generation
    url_param: str = 'unknown'        # actual parameter name (url, target, callback, etc.)
    fetch_function: str = 'unknown'   # actual callee (fetch, axios.get, http.request, etc.)
    validation_type: str = 'none'     # none | domain_check | scheme_check | ip_filter | allowlist


# User-controllable URL sources
URL_SOURCES = [
    'req.body', 'req.query', 'req.params', 'request.body', 'request.query',
    'params.', 'query.', 'body.', 'ctx.query', 'ctx.params', 'ctx.request',
    'event.body', 'event.queryStringParameters', 'args.', 'input.',
]

# Internal/dangerous targets
INTERNAL_TARGETS = [
    'localhost', '127.0.0.1', '0.0.0.0',
    '169.254.169.254', 'metadata.google.internal',
    '::1',
]

# SSRF pattern metadata (detection is AST-based, no regex)
SSRF_PATTERNS: Dict[str, Dict[str, str]] = {
    "fetch_user_input": {
        "severity": "HIGH",
        "description": "fetch() with user-controlled URL - potential SSRF"
    },
    "axios_user_input": {
        "severity": "HIGH",
        "description": "axios with user-controlled URL - potential SSRF"
    },
    "xhr_user_input": {
        "severity": "HIGH",
        "description": "XMLHttpRequest with user-controlled URL - potential SSRF"
    },
    "node_http": {
        "severity": "HIGH",
        "description": "Node.js http module with user input - potential SSRF"
    },
    "request_lib": {
        "severity": "HIGH",
        "description": "request library with user input - potential SSRF"
    },
    "got_lib": {
        "severity": "HIGH",
        "description": "got library with user input - potential SSRF"
    },
    "url_construction": {
        "severity": "MEDIUM",
        "description": "URL constructed from user input"
    },
    "resource_loading": {
        "severity": "MEDIUM",
        "description": "Resource loading with user-controlled URL"
    },
    "redirect_ssrf": {
        "severity": "MEDIUM",
        "description": "Redirect to user-controlled URL"
    },
    "headless_ssrf": {
        "severity": "CRITICAL",
        "description": "Headless browser navigating to user URL - high-impact SSRF"
    },
    "pdf_ssrf": {
        "severity": "HIGH",
        "description": "PDF generation with user URL - potential SSRF"
    },
}

# Map callee names -> pattern type for fast AST-based lookup
_CALLEE_TO_PATTERN: Dict[str, str] = {
    'fetch': 'fetch_user_input',
    'axios': 'axios_user_input',
    'axios.get': 'axios_user_input',
    'axios.post': 'axios_user_input',
    'axios.put': 'axios_user_input',
    'axios.delete': 'axios_user_input',
    'axios.patch': 'axios_user_input',
    'axios.request': 'axios_user_input',
    'axios.head': 'axios_user_input',
    'http.get': 'node_http',
    'http.request': 'node_http',
    'https.get': 'node_http',
    'https.request': 'node_http',
    'dns.resolve': 'node_http',
    'request': 'request_lib',
    'request.get': 'request_lib',
    'request.post': 'request_lib',
    'got': 'got_lib',
    'got.get': 'got_lib',
    'got.post': 'got_lib',
    'page.goto': 'headless_ssrf',
    'page.navigate': 'headless_ssrf',
    'res.redirect': 'redirect_ssrf',
    'response.redirect': 'redirect_ssrf',
    'pdf.create': 'pdf_ssrf',
}

# Sanitizer / validation indicators (text-based heuristic)
_VALIDATION_KEYWORDS = [
    'isvalidurl', 'validateurl', 'checkurl', 'urlvalidator',
    'whitelist', 'allowlist', 'alloweddomains', 'allowedhosts',
    '.startswith', '.includes',
]

# Client-side browser/React indicators (these are NOT server-side SSRF)
_CLIENT_SIDE_INDICATORS = [
    'React.createElement', 'o.default.createElement', 'createElement(',
    'document.', 'window.', 'navigator.', 'location.href',
    'ReactDOM.render', 'Vue.component', 'angular.module',
    'getElementById', 'querySelector', 'addEventListener',
    '__webpack', '__vite', 'exports.default', 'module.exports',
    'new Image', 'new Audio', 'new Video',  # Browser media APIs
    '.onload', '.onerror', '.width', '.height',  # Image/media properties
]

# Network functions that actually make requests (for URL construction validation)
_NETWORK_FUNCTIONS = [
    'fetch', 'axios', 'http.request', 'https.request',
    'XMLHttpRequest', 'request(', 'got(',
    'page.goto', 'page.navigate', 'pdf.create',
]


class SSRFDetector:
    """
    Detects SSRF vulnerabilities in JavaScript using AST analysis.

    Identifies:
    - fetch/axios/XMLHttpRequest with user input
    - Node.js http module with user URLs
    - Headless browser navigation (Puppeteer/Playwright)
    - PDF generation SSRF
    - URL construction from user input
    """

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._ast = None
        self._taint = None  # TaintValidator instance
        self._is_client_side = None  # Cache for client-side detection
        self._query_engine: Optional[ASTQueryEngine] = None

    def detect(self, parsed_file: Any, symbolic_state: Optional[ExecutionState] = None, context=None) -> List[Finding]:
        """Detect SSRF vulnerabilities.
        
        Args:
            parsed_file: ParsedFile object
            symbolic_state: Optional symbolic execution state for enhanced detection
            context: Optional analyzability context
        """
        findings: List[Finding] = []
        file_path = str(parsed_file.path) if hasattr(parsed_file, 'path') else "unknown"
        self.source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)

        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            self._ast = getattr(parsed_file, 'ast', None)
            file_path = getattr(parsed_file, 'file_path', 'unknown')
            if hasattr(parsed_file, 'url'):
                file_path = parsed_file.url
        else:
            self.source_code = str(parsed_file)
            self._ast = None
            file_path = "unknown"

        findings: List[Finding] = []

        # Skip test files
        if any(t in file_path.lower() for t in ['test', 'spec', 'mock', '.min.']):
            return findings

        # Quick check: does the file have HTTP-related code?
        if not self._has_http_code():
            return findings
        
        # Detect if this is client-side code (cache result)
        self._is_client_side = self._detect_client_side_context()

        # Initialize taint validator from pre-computed flows
        # FIX: Ensure taint flows exist (fallback if upstream detector didn't run)
        if not hasattr(parsed_file, '_taint_flows') or parsed_file._taint_flows is None:
            try:
                from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine
                logger.debug("Running InverseTaintEngine lazily for SSRFDetector")
                engine = InverseTaintEngine()
                parsed_file._taint_flows = engine.analyze(parsed_file, context=context)
            except Exception as e:
                logger.warning(f"Lazy taint analysis failed: {e}")
                parsed_file._taint_flows = []

        try:
            TV = _get_taint_validator()
            self._taint = TV(parsed_file)
        except Exception:
            self._taint = None
            
        # Initialize universal sink validator
        self._sink_validator = UniversalSinkValidator(parsed_file, context)

        # Initialize AST Query Engine for AST-pure checks
        ast_for_engine = self._ast if self._ast is not None else self.parser.parse(self.source_code, tolerant=True)
        if ast_for_engine:
            try:
                self._query_engine = ASTQueryEngine(ast_for_engine, self.source_code, self.parser)
            except Exception as e:
                logger.debug(f"ASTQueryEngine init failed for SSRF: {e}")
                self._query_engine = None
        else:
            self._query_engine = None

        # Extract internal endpoints from the code for PoC generation
        internal_endpoints = self._extract_internal_endpoints()

        candidates = self._find_ssrf_patterns()

        for candidate in candidates:
            finding = self._create_finding(candidate, file_path, internal_endpoints)
            findings.append(finding)
        
        # SYMBOLIC EXECUTION ENHANCEMENT
        if symbolic_state:
            symbolic_findings = self._detect_ssrf_symbolic(parsed_file, symbolic_state, file_path)
            findings.extend(symbolic_findings)
            logger.debug(f"Symbolic execution found {len(symbolic_findings)} SSRF issues")

        logger.debug(f"Found {len(findings)} potential SSRF issues")
        return findings

    def _has_http_code(self) -> bool:
        """Check if file has HTTP-related code."""
        http_indicators = [
            'fetch', 'axios', 'XMLHttpRequest', 'http.', 'https.',
            'request(', 'got(', '.goto(', 'redirect',
        ]
        return any(ind in self.source_code for ind in http_indicators)

    # ------------------------------------------------------------------
    # AST-based detection core
    # ------------------------------------------------------------------

    def _find_ssrf_patterns(self) -> List[SSRFCandidate]:
        """Find SSRF vulnerability patterns via AST walking."""
        candidates: List[SSRFCandidate] = []
        seen_lines: set = set()

        ast = self._ast if self._ast is not None else self.parser.parse(self.source_code, tolerant=True)
        if ast is None:
            return candidates

        lines = self.source_code.split('\n')

        for node in self.parser.walk(ast):
            if node.type not in ('CallExpression', 'NewExpression'):
                continue

            callee_name = self.parser.get_callee_name(node)
            if not callee_name:
                continue

            pattern_type = self._classify_call(node, callee_name)
            if pattern_type is None:
                continue

            line_num = node.line
            if line_num in seen_lines or line_num == 0:
                continue

            # AST-pure: check if sink is guarded by a URL validation call
            if self._has_url_validation_ast(node):
                continue

            seen_lines.add(line_num)

            start = max(0, line_num - 2)
            end = min(len(lines), line_num + 3)
            code = '\n'.join(lines[start:end])

            # UNIVERSAL VALIDATION: Check if URL is actually user-controlled
            if self._sink_validator:
                validation_result = self._sink_validator.is_sink_user_controlled(
                    line_number=line_num,
                    sink_name=callee_name,
                    variable_names=[self._extract_url_param(node, callee_name)],
                    code_context=code
                )
                
                # Use universal validation result
                if not validation_result.is_user_controlled:
                    # No evidence of user-controlled URL - skip this finding
                    continue
                    
                url_source = validation_result.user_input_source or validation_result.evidence_details
                validation_metadata = {
                    'validation_method': 'universal_sink_validator',
                    'evidence_type': validation_result.evidence_type,
                    'evidence_details': validation_result.evidence_details,
                    'user_input_source': validation_result.user_input_source,
                    'sanitization_found': validation_result.sanitization_found,
                    'validation_confidence': validation_result.confidence
                }
            else:
                # Fallback to legacy validation
                url_source = self._identify_url_source(node.text or '', line_num)
                
                # If taint engine ran and found NO flow to this line, lower confidence
                taint_confirmed = False
                if self._taint and self._taint.has_flows:
                    taint_confirmed = self._taint.has_user_input_flow(line_num, tolerance=3)
                    
                    if not taint_confirmed and url_source == "unknown":
                        # No taint flow AND no text evidence → skip
                        continue
                        
                validation_metadata = {'validation_method': 'legacy_pattern_matching'}

            # Store validation metadata for finding creation
            candidate_metadata = validation_metadata if 'validation_metadata' in locals() else {'validation_method': 'legacy_pattern_matching'}

            candidates.append(SSRFCandidate(
                pattern_type=pattern_type,
                line=line_num,
                code=code[:300],
                url_source=url_source,
                has_validation=False,
                url_param=self._extract_url_param(node, callee_name),
                fetch_function=callee_name,
                validation_type=self._classify_validation_ast(node),
            ))
            
            # Store metadata separately (since dataclass can't store it)
            candidates[-1]._validation_metadata = candidate_metadata

        return candidates

    def _classify_call(self, node: ASTNode, callee: str) -> Optional[str]:
        """Map a callee name to an SSRF pattern type."""
        # Direct lookup
        if callee in _CALLEE_TO_PATTERN:
            return _CALLEE_TO_PATTERN[callee]

        # XMLHttpRequest .open()
        if callee.endswith('.open'):
            # Check first arg is a string HTTP method
            args = self._get_call_arguments(node)
            if args:
                first_text = (args[0].text or '').strip('\'"')
                if first_text.upper() in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'):
                    return 'xhr_user_input'

        # new URL(...) construction - ONLY flag if in server context AND used for requests
        if callee == 'URL' and node.type == 'NewExpression':
            # Skip if this is client-side code (React, browser, etc.)
            if self._is_client_side:
                return None
            # Check if URL is followed by network usage
            if not self._is_url_used_for_network_request(node):
                return None
            return 'url_construction'
        if callee in ('url.parse', 'url.resolve'):
            # Node.js url module - only flag in server context
            if self._is_client_side:
                return None
            return 'url_construction'

        # new Image() → resource loading (CLIENT-SIDE ONLY)
        if callee == 'Image' and node.type == 'NewExpression':
            # Skip if this is client-side code (browser context)
            if self._is_client_side:
                return None
            # new Image in server-side context could be canvas manipulation (rare)
            # AST-pure: trace .src assignment's RHS to a user-input source
            if self._query_engine:
                # Look for .src assignment after this node within enclosing function
                func = self._query_engine.get_enclosing_function(node)
                scope = func if func else node
                # Find assignments to *.src in this scope
                for sub in self.parser.walk(scope):
                    if self._query_engine._node_type(sub) == 'AssignmentExpression':
                        left = self._query_engine._get_field(sub, 'left')
                        if left:
                            left_text = self._query_engine._get_text(left)
                            if left_text and '.src' in left_text:
                                # Trace the RHS to see if it's user-controlled
                                rhs = self._query_engine._get_field(sub, 'right')
                                if rhs:
                                    source = self._query_engine._resolve_to_source(rhs)
                                    if source:
                                        return 'resource_loading'
            return None

        # PDF-related libraries
        if 'wkhtmltopdf' in callee or 'html-pdf' in callee:
            return 'pdf_ssrf'
        if callee.endswith('.pdf') and 'puppeteer' in self.source_code[:2000].lower():
            return 'pdf_ssrf'

        return None

    def _get_call_arguments(self, node: ASTNode) -> List[ASTNode]:
        """Return the argument nodes of a CallExpression/NewExpression."""
        raw = node.node if isinstance(node, ASTNode) else node
        if hasattr(raw, 'child_by_field_name') and callable(raw.child_by_field_name):
            args_node = raw.child_by_field_name('arguments')
            if args_node and hasattr(args_node, 'children'):
                return [
                    ASTNode(c, parent=node) for c in args_node.children
                    if hasattr(c, 'type') and c.type not in ('(', ')', ',')
                ]
        if hasattr(raw, 'arguments') and isinstance(raw.arguments, list):
            return [ASTNode(a, parent=node) for a in raw.arguments]
        return []

    # ------------------------------------------------------------------
    # AST-pure context checks (replace text-proximity heuristics)
    # ------------------------------------------------------------------

    def _has_url_validation_ast(self, sink_node: ASTNode) -> bool:
        """AST-pure URL validation check.
        
        Replaces _has_url_validation() which joined ±15 lines and
        searched for keywords like 'isvalidurl'.
        
        Now checks: is this sink inside an IfStatement whose condition
        calls a URL validation function?
        """
        if not self._query_engine:
            return False
        
        URL_GUARD_NAMES = {
            'isValidUrl', 'validateUrl', 'checkUrl', 'urlValidator',
            'isAllowedDomain', 'checkDomain', 'isWhitelisted',
            'isAllowlisted', 'verifyUrl', 'isInternalIp', 'isPrivateIp',
            'startsWith',  # URL.startsWith('http') in if-condition
        }
        return self._query_engine.is_guarded_by_call(sink_node, URL_GUARD_NAMES)

    def _classify_validation_ast(self, sink_node: ASTNode) -> str:
        """AST-pure validation classification.
        
        Replaces _classify_validation() which joined ±20 lines and
        searched for keywords.
        
        Now inspects actual IfStatement guards from the AST.
        """
        if not self._query_engine:
            return 'none'
        
        guard = self._query_engine.get_guard_info(sink_node)
        if not guard:
            return 'none'
        
        test_lower = guard.test_text.lower()
        calls_lower = [c.lower() for c in guard.guard_calls]
        idents_lower = [i.lower() for i in guard.guard_identifiers]
        
        # Check for allowlist patterns (strongest)
        allowlist_terms = {'whitelist', 'allowlist', 'alloweddomains', 'allowedhosts', 'isallowed'}
        if any(t in test_lower for t in allowlist_terms) or \
           any(t in c for c in calls_lower for t in allowlist_terms):
            return 'allowlist'
        
        # Domain validation
        domain_terms = {'validateurl', 'isvalidurl', 'urlvalidator', 'checkdomain', 'hostname'}
        if any(t in test_lower for t in domain_terms) or \
           any(t in c for c in calls_lower for t in domain_terms):
            return 'domain_check'
        
        # Scheme validation
        if 'startswith' in test_lower and 'http' in test_lower:
            return 'scheme_check'
        if '.protocol' in test_lower:
            return 'scheme_check'
        
        # IP filtering
        ip_terms = {'isinternal', 'isprivate', 'blockedip', 'private_ip', '127.0.0.1', '169.254'}
        if any(t in test_lower for t in ip_terms):
            return 'ip_filter'
        
        return 'generic_check'

    def _extract_url_param(self, node: ASTNode, callee_name: str) -> str:
        """Extract the actual URL parameter name from the call arguments.
        
        For fetch(url), extracts the variable name 'url'.
        For axios.get(req.body.target), extracts 'target'.
        For http.request({url: userInput}), extracts 'url' from options object.
        """
        args = self._get_call_arguments(node)
        if not args:
            return 'unknown'

        first_arg = args[0]
        arg_text = (first_arg.text or '')
        if isinstance(arg_text, bytes):
            arg_text = arg_text.decode('utf-8', errors='replace')
        arg_text = arg_text.strip()

        # Case 1: Direct variable name → fetch(targetUrl)
        if first_arg.type in ('Identifier', 'identifier'):
            return arg_text

        # Case 2: Member expression → fetch(req.body.url)
        if first_arg.type in ('MemberExpression', 'member_expression'):
            # Extract the last property: req.body.url → 'url'
            parts = arg_text.split('.')
            if parts:
                return parts[-1]

        # Case 3: Template literal → fetch(`${baseUrl}/api`)
        if first_arg.type in ('TemplateLiteral', 'template_string'):
            # Look for embedded expressions
            import re
            vars_in_template = re.findall(r'\\$\{([^}]+)\}', arg_text)
            if vars_in_template:
                # Return the first variable (likely the URL part)
                return vars_in_template[0].split('.')[-1]

        # Case 4: Options object → http.request({url: input})
        if first_arg.type in ('ObjectExpression', 'object'):
            for child in (first_arg.node.children if hasattr(first_arg.node, 'children') else []):
                child_type = getattr(child, 'type', '')
                if child_type in ('Property', 'property', 'pair'):
                    key_node = child.child_by_field_name('key') if hasattr(child, 'child_by_field_name') else None
                    if key_node:
                        key_text = (key_node.text or b'').decode('utf-8', errors='replace') if isinstance(key_node.text, bytes) else str(key_node.text or '')
                        if key_text.lower() in ('url', 'uri', 'href', 'target', 'endpoint'):
                            return key_text

        # Case 5: Binary/concat expression → fetch(baseUrl + userPath)
        if first_arg.type in ('BinaryExpression', 'binary_expression'):
            # Likely URL concatenation, return the whole expression simplified
            return arg_text[:40] if len(arg_text) > 40 else arg_text

        # Fallback: return cleaned arg text
        clean = arg_text.strip('\'"\n ')
        return clean[:30] if len(clean) > 30 else clean if clean else 'unknown'

    def _identify_url_source(self, match_text: str, line_num: int = 0) -> str:
        """Identify the source of the URL — taint-first, text fallback."""
        # Priority 1: Check taint flows for confirmed user-input source
        if self._taint and line_num:
            source_types = self._taint.get_source_types_near_line(line_num, tolerance=3)
            if source_types:
                return f"taint-confirmed: {', '.join(source_types)}"

        # Priority 2: Text heuristic
        lower = match_text.lower()
        for source in URL_SOURCES:
            if source.lower() in lower:
                return source
        return "unknown"

    def _extract_internal_endpoints(self) -> List[str]:
        """Extract internal API endpoints and URLs found in the JavaScript code.
        
        These are prioritized in PoC generation as they're actual targets the app uses.
        """
        endpoints = []
        if not self.source_code:
            return endpoints

        import re
        # Pattern 1: String literals with API paths
        api_patterns = [
            r'["\']/(api|admin|internal|private|management|debug|status|health|metrics)[^"\'\']*["\']',
            r'["\']https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)[^"\'\']*["\']',
            r'["\']https?://[\w.-]+(?::(?:8080|3000|5000|9000|4000))[^"\'\']*["\']',  # non-standard ports
        ]
        
        for pattern in api_patterns:
            matches = re.findall(pattern, self.source_code, re.IGNORECASE)
            for m in matches:
                # Clean quotes
                endpoint = m.strip('"\'')
                if endpoint and endpoint not in endpoints:
                    endpoints.append(endpoint)
        
        # Limit to 5 most relevant
        return endpoints[:5]

    def _detect_client_side_context(self) -> bool:
        """AST-pure client-side detection.
        
        Replaces text-based line-length heuristics with proper AST analysis.
        Uses ASTQueryEngine.is_server_side_context() for per-function checks,
        and falls back to file-level import analysis.
        """
        if not self.source_code:
            return False
        
        # If we have the query engine, check for server-side imports
        if self._query_engine:
            # If the file imports server modules, it's server-side
            if self._query_engine._file_has_server_imports():
                return False  # Server-side → NOT client-side
        
        # Check for multiple client-side indicators (structural, not line-length)
        client_indicators_found = 0
        for indicator in _CLIENT_SIDE_INDICATORS:
            if indicator in self.source_code:
                client_indicators_found += 1
                if client_indicators_found >= 2:
                    logger.debug("Client-side context detected, skipping SSRF detection")
                    return True
        
        return False
    
    def _is_url_used_for_network_request(self, url_node: ASTNode) -> bool:
        """AST-pure: check if new URL(x) result is used in a network call.
        
        Replaced text search ±10 lines with AST scope query.
        Finds calls to fetch/axios/etc within the enclosing function.
        """
        if self._query_engine:
            # Find the enclosing function/scope
            func = self._query_engine.get_enclosing_function(url_node)
            scope = func if func else url_node
            
            NETWORK_CALLEES = {
                'fetch', 'axios', 'axios.get', 'axios.post', 'axios.put',
                'axios.delete', 'axios.patch', 'axios.request',
                'http.request', 'https.request', 'http.get', 'https.get',
                'request', 'got', 'got.get', 'got.post',
                'page.goto', 'page.navigate',
            }
            calls = self._query_engine.find_calls_in_scope(scope, NETWORK_CALLEES)
            if calls:
                return True
            
            # Also check if URL is passed as argument to another function
            if self._query_engine.is_return_value_used(url_node):
                return True
            
            return False
        
        # Fallback: no query engine available
        parent = url_node.parent
        return parent is not None and parent.type != 'ExpressionStatement'

    # ------------------------------------------------------------------
    # Finding creation + gates (unchanged logic)
    # ------------------------------------------------------------------

    def _create_finding(self, candidate: SSRFCandidate, file_path: str, internal_endpoints: List[str] = None) -> Finding:
        """Create finding from SSRF candidate."""
        config = SSRF_PATTERNS.get(candidate.pattern_type, {})

        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
        }

        title = f"SSRF: {candidate.pattern_type.replace('_', ' ').title()}"

        description = (
            f"{config.get('description', 'Potential SSRF')}\\n\\n"
            f"**URL Source:** `{candidate.url_source}`\\n\\n"
            "**Internal Targets to Test:**\\n"
            "- `http://localhost/admin`\\n"
            "- `http://127.0.0.1:8080`\\n"
            "- `http://169.254.169.254/latest/meta-data/` (AWS)\\n"
            "- `http://metadata.google.internal/` (GCP)\\n\\n"
            f"**Code:**\\n`javascript\\n{candidate.code}\\n`"
        )

        finding = Finding(
            vulnerability_type=VulnerabilityType.SSRF,
            title=title,
            description=description,
            severity=severity_map.get(config.get('severity', 'HIGH'), Severity.HIGH),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line + 5,
                code_snippet=candidate.code,
            ),
            metadata={
                "vuln_subtype": "ssrf",
                "pattern_type": candidate.pattern_type,
                "url_source": candidate.url_source,
                "url_param": candidate.url_param,
                "fetch_function": candidate.fetch_function,
                "validation_type": candidate.validation_type,
                "internal_endpoints": internal_endpoints or [],
                "bounty_tip": self._get_bounty_tip(candidate.pattern_type),
                **getattr(candidate, '_validation_metadata', {})  # Include validation details
            },
        )

        return self._apply_gates(finding, candidate)

    def _get_bounty_tip(self, pattern_type: str) -> str:
        """Get bug bounty tips for SSRF."""
        tips = {
            "fetch_user_input": "Try cloud metadata endpoints, internal services, and file:// protocol",
            "axios_user_input": "Test with DNS rebinding if direct internal IPs are blocked",
            "headless_ssrf": "High-impact! Can read internal pages, try javascript: URLs too",
            "pdf_ssrf": "Classic SSRF - test with external canary and internal URLs",
            "node_http": "Server-side SSRF - test AWS/GCP metadata endpoints",
        }
        return tips.get(pattern_type, "Test with internal IPs and cloud metadata endpoints")

    def _apply_gates(self, finding: Finding, candidate: SSRFCandidate) -> Finding:
        """Apply three-gate validation."""
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: AST Pattern Detection",
            passed=True,
            score=0.85,
            details=f"SSRF pattern matched: {candidate.pattern_type}",
            evidence={"pattern": candidate.pattern_type},
        ))

        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Context Validation (Input Source)",
            passed=True,
            score=0.85,
            details=f"User input source: {candidate.url_source}",
            evidence={"source": candidate.url_source},
        ))

        server_side = candidate.pattern_type in ('node_http', 'headless_ssrf', 'pdf_ssrf')
        
        # Lower confidence for url_construction pattern (often false positives)
        if candidate.pattern_type == 'url_construction':
            exploitability_score = 0.40  # Low confidence - needs manual review
            details = "URL construction - verify server-side usage and network request"
        elif server_side:
            exploitability_score = 0.90
            details = "Server-side SSRF - high confidence"
        else:
            exploitability_score = 0.75
            details = "Client/server context - verify execution environment"
        
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=exploitability_score,
            details=details,
            evidence={"server_side": server_side, "pattern_type": candidate.pattern_type},
        ))

        return finding
    
    def _detect_ssrf_symbolic(self, parsed_file, symbolic_state: ExecutionState, file_path: str) -> List[Finding]:
        """Detect SSRF using symbolic execution - tracks URL construction from user input."""
        findings = []
        
        # Check for URL-related variables that are tainted
        for var_name, abstract_value in symbolic_state.memory.items():
            var_lower = var_name.lower()
            
            # Check if it's a URL-related variable
            is_url_var = any(keyword in var_lower for keyword in [
                'url', 'uri', 'endpoint', 'host', 'domain', 'link', 'href', 'path'
            ])
            
            if is_url_var and abstract_value.is_tainted():
                # User can control URL - potential SSRF
                from jsanalyzer.core.finding import Finding, Location, Severity, VulnerabilityType
                findings.append(Finding(
                    title=f"SSRF via User-Controlled URL ({var_name})",
                    description=(
                        f"URL variable '{var_name}' is constructed from user input ({abstract_value.origin}). "
                        f"This could allow Server-Side Request Forgery attacks. "
                        f"Detected via symbolic execution."
                    ),
                    severity=Severity.HIGH,
                    location=Location(
                        file_path=file_path,
                        line_start=abstract_value.source_line,
                        line_end=abstract_value.source_line
                    ),
                    vulnerability_type=VulnerabilityType.SSRF,
                    ast_score=0.80,
                    context_score=0.70,
                    exploit_score=0.85,
                    metadata={
                        'variable': var_name,
                        'origin': abstract_value.origin,
                        'taint_path': abstract_value.taint_path
                    }
                ))
        
        return findings
