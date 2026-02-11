"""
URL & Subdomain Extractor.

Extracts URLs, subdomains, and API endpoints from JavaScript files.

PRIMARY: AST-based extraction — walks the parsed AST like an interpreter,
finding URLs in string literals, template literals, object properties,
array elements, function arguments, assignments, and return values.

FALLBACK: Regex supplementation for edge cases (comments, non-parseable code).

Handles:
- Direct URLs and paths (AST literals)
- String concatenation patterns via AST BinaryExpression / CallExpression
- Template literals via AST TemplateLiteral nodes
- Variable assignments: var baseUrl = "https://api.example.com"
- Function arguments: fetch("https://...")
- Object properties: { url: "https://..." }
- Scope filtering: Only keeps in-scope URLs, filters out third-party

Author: JSAnalyzer
"""

import logging
import re
import json
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


@dataclass
class ExtractedURL:
    """Represents an extracted URL or subdomain."""
    url: str
    url_type: str  # 'full_url', 'subdomain', 'endpoint', 'path'
    source_file: str
    line_number: int
    context: str  # Code snippet showing where it was found
    is_in_scope: bool = True
    confidence: float = 1.0
    extraction_method: str = ""  # 'direct', 'concat', 'template', 'reconstructed'


@dataclass
class ExtractionResult:
    """Result of URL extraction from a file or set of files."""
    urls: List[ExtractedURL] = field(default_factory=list)
    subdomains: Set[str] = field(default_factory=set)
    endpoints: List[str] = field(default_factory=list)
    out_of_scope: List[ExtractedURL] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "urls": [{"url": u.url, "type": u.url_type, "file": u.source_file, 
                     "line": u.line_number, "method": u.extraction_method} 
                    for u in self.urls],
            "subdomains": list(self.subdomains),
            "endpoints": self.endpoints,
            "out_of_scope_count": len(self.out_of_scope)
        }


class URLExtractor:
    """
    Comprehensive URL and subdomain extractor from JavaScript code.
    
    Features:
    - Extracts direct URLs and paths
    - Reconstructs concatenated strings
    - Parses template literals
    - Filters by scope (target domain)
    - Deduplicates results
    """
    
    # Common third-party domains to filter out
    THIRD_PARTY_DOMAINS = {
        # CDNs
        'cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'unpkg.com', 'cdn.bootcdn.net',
        'ajax.googleapis.com', 'fonts.googleapis.com', 'fonts.gstatic.com',
        'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com',
        
        # Analytics & Tracking
        'google-analytics.com', 'googletagmanager.com', 'analytics.google.com',
        'facebook.com', 'connect.facebook.net', 'facebook.net',
        'twitter.com', 'platform.twitter.com',
        'linkedin.com', 'snap.licdn.com',
        'hotjar.com', 'static.hotjar.com',
        'segment.com', 'cdn.segment.com',
        'mixpanel.com', 'heap-api.com',
        
        # Common services
        'sentry.io', 'browser.sentry-cdn.com',
        'stripe.com', 'js.stripe.com',
        'paypal.com', 'www.paypalobjects.com',
        'recaptcha.net', 'www.gstatic.com',
        'gravatar.com', 'secure.gravatar.com',
        'intercom.io', 'widget.intercom.io',
        'zendesk.com', 'static.zdassets.com',
        'crisp.chat', 'client.crisp.chat',
        'hubspot.com', 'js.hs-scripts.com',
        
        # Cloud providers (public endpoints)
        'amazonaws.com', 's3.amazonaws.com',
        'cloudfront.net', 'd1234567890.cloudfront.net',
        'blob.core.windows.net', 'azureedge.net',
        'storage.googleapis.com', 'firebaseapp.com',
        
        # Development (these are placeholders that should be ignored)
        'localhost', '127.0.0.1', '0.0.0.0',
        # Note: example.com/example.org/example.net are RFC 2606 reserved domains
        # They will be allowed if the user explicitly sets them as target
        'placeholder.com',
    }
    
    # Patterns for URL extraction
    PATTERNS = {
        # Full URLs (http/https/ws/wss)
        'full_url': re.compile(
            r'''(?:["'`])?((?:https?|wss?)://[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+(?::[0-9]+)?(?:/[^\s"'`<>)}\]]*)?)[)"'`]?''',
            re.IGNORECASE
        ),
        
        # Protocol-relative URLs
        'protocol_relative': re.compile(
            r'''["'`](//[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+(?:/[^\s"'`<>)}\]]*)?)[)"'`]''',
            re.IGNORECASE
        ),
        
        # API paths (starting with /)
        'api_path': re.compile(
            r'''["'`](/(?:api|v[0-9]+|graphql|rest|ws|wss|admin|internal|private|user|auth|login|logout|register|signup|dashboard|settings|config|webhook)[/a-zA-Z0-9_\-\.{}$]*)[)"'`]''',
            re.IGNORECASE
        ),
        
        # General paths that look like endpoints
        'endpoint_path': re.compile(
            r'''["'`](/[a-zA-Z0-9_\-]+(?:/[a-zA-Z0-9_\-{}$:]+){1,})[)"'`]''',
            re.IGNORECASE
        ),
        
        # Subdomain patterns in strings (stricter - must end with proper quote/delimiter)
        'subdomain_pattern': re.compile(
            r'''["'`]([a-zA-Z0-9][-a-zA-Z0-9]*\.[-a-zA-Z0-9]+\.[a-zA-Z]{2,})["'`]''',
            re.IGNORECASE
        ),
    }
    
    # Concatenation patterns
    CONCAT_PATTERNS = [
        # "string".concat("other")
        re.compile(r'''["'`]([^"'`]+)["'`]\s*\.\s*concat\s*\(\s*[^,)]+\s*,?\s*["'`]([^"'`]+)["'`]\s*\)''', re.IGNORECASE),
        # "string" + "other"
        re.compile(r'''["'`]([^"'`]+)["'`]\s*\+\s*["'`]([^"'`]+)["'`]''', re.IGNORECASE),
        # "string" + variable + "other"
        re.compile(r'''["'`]([^"'`]*https?://[^"'`]*)["'`]\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\+\s*["'`]([^"'`]+)["'`]''', re.IGNORECASE),
    ]
    
    # Template literal pattern
    TEMPLATE_LITERAL = re.compile(r'`([^`]*\$\{[^}]+\}[^`]*)`')
    
    def __init__(self, target_domain: Optional[str] = None):
        """
        Initialize the URL extractor.
        
        Args:
            target_domain: Target domain for scope filtering (e.g., 'example.com')
        """
        self.target_domain = target_domain
        self.target_patterns = self._build_target_patterns(target_domain) if target_domain else []
        self.seen_urls: Set[str] = set()
        self.seen_subdomains: Set[str] = set()
    
    def _build_target_patterns(self, domain: str) -> List[re.Pattern]:
        """Build regex patterns to match target domain and subdomains."""
        # Remove any protocol/path from domain
        domain = domain.replace('https://', '').replace('http://', '').split('/')[0]
        
        # Escape dots for regex
        escaped = re.escape(domain)
        
        return [
            # Exact domain
            re.compile(rf'^{escaped}$', re.IGNORECASE),
            # Any subdomain (one or more levels)
            re.compile(rf'^(?:[a-zA-Z0-9][-a-zA-Z0-9]*\.)+{escaped}$', re.IGNORECASE),
        ]
    
    def is_in_scope(self, url_or_domain: str) -> bool:
        """Check if a URL or domain is in scope."""
        if not self.target_domain:
            return True  # No scope restriction
        
        # Parse the URL to get the domain
        try:
            domain = ""
            if url_or_domain.startswith('//'):
                url_or_domain = 'https:' + url_or_domain
            
            # Handle http, https, ws, wss protocols
            if url_or_domain.startswith(('http://', 'https://', 'ws://', 'wss://')):
                parsed = urlparse(url_or_domain)
                domain = parsed.netloc or parsed.path.split('/')[0]
            else:
                # Might be just a domain
                domain = url_or_domain.split('/')[0]
            
            # Remove port
            domain = domain.split(':')[0].lower()
            
            if not domain:
                return False
            
            # Check against patterns
            for pattern in self.target_patterns:
                if pattern.match(domain):
                    return True
            
            return False
        except Exception:
            return False
    
    def is_third_party(self, domain: str) -> bool:
        """Check if domain is a known third-party service."""
        domain = domain.lower().split(':')[0]  # Remove port
        
        for third_party in self.THIRD_PARTY_DOMAINS:
            if domain == third_party or domain.endswith('.' + third_party):
                return True
        
        return False
    
    def extract_from_code(self, code: str, file_path: str = "unknown") -> ExtractionResult:
        """
        Extract URLs, subdomains, and endpoints from JavaScript code.
        
        Strategy: AST-first. Walk the parsed AST to find URLs semantically
        in literals, template strings, object properties, function arguments,
        assignments, and return values. Fall back to regex only for
        supplemental extraction from comments and unparseable regions.
        
        Args:
            code: JavaScript source code
            file_path: Path to the source file
            
        Returns:
            ExtractionResult with all extracted items
        """
        result = ExtractionResult()
        
        # ── PRIMARY: AST-based extraction ──────────────────────────────
        try:
            from jsanalyzer.analysis.ast_parser import ASTParser
            parser = ASTParser()
            ast = parser.parse(code, tolerant=True)
            if ast:
                self._extract_urls_from_ast(parser, ast, code, file_path, result)
                logger.debug(f"AST extraction: {len(result.urls)} URLs from {file_path}")
        except Exception as e:
            logger.debug(f"AST extraction failed ({e}), using regex fallback")
        
        # ── SUPPLEMENTAL: Regex for comments & non-parseable regions ───
        lines = code.split('\n')
        urls_before = len(result.urls)
        self._extract_direct_urls(lines, file_path, result)
        self._extract_concatenated_urls(lines, file_path, result)
        self._extract_template_urls(lines, file_path, result)
        self._extract_endpoints(lines, file_path, result)
        logger.debug(f"Regex supplemental: {len(result.urls) - urls_before} additional URLs")
        
        # ── POST-PROCESSING ────────────────────────────────────────────
        self._extract_subdomains(result)
        self._deduplicate(result)
        
        return result
    
    # =====================================================================
    # AST-based URL extraction (PRIMARY)
    # =====================================================================
    
    def _extract_urls_from_ast(self, parser, ast, source_code: str,
                                file_path: str, result: ExtractionResult) -> None:
        """
        Walk the entire AST and extract URLs from every node that holds
        a string value. This catches URLs in contexts that regex misses:
        object properties, function arguments, return values, array elements,
        conditional expressions, etc.
        """
        for node in parser.walk(ast):
            node_type = node.type
            
            # ── String / numeric literals ────────────────────────────
            if node_type == 'Literal':
                self._check_literal_for_url(node, file_path, result)
            
            # ── Template literals: `https://${host}/api` ─────────────
            elif node_type == 'TemplateLiteral':
                self._check_template_for_url(node, file_path, source_code, result)
            
            # ── String concatenation: "https://" + host ──────────────
            elif node_type == 'BinaryExpression':
                self._check_binary_expr_for_url(node, parser, file_path, result)
            
            # ── .concat() calls: "https://".concat(host) ────────────
            elif node_type == 'CallExpression':
                self._check_call_for_url(node, parser, file_path, result)
            
            # ── Assignments: const url = "https://..." ───────────────
            elif node_type in ('AssignmentExpression', 'VariableDeclarator'):
                self._check_assignment_for_url(node, parser, file_path, result)
    
    def _check_literal_for_url(self, node, file_path: str,
                                result: ExtractionResult) -> None:
        """Extract URL from a string literal AST node."""
        text = node.text
        if not text or not isinstance(text, str):
            # tree-sitter returns bytes
            raw = getattr(node.node, 'text', None)
            if isinstance(raw, bytes):
                text = raw.decode('utf-8', errors='replace')
            else:
                return
        
        # Strip surrounding quotes
        val = text.strip('"\'`')
        if not val:
            return
        
        url_type = self._classify_url_string(val)
        if url_type:
            self._add_url(val, url_type, file_path, node.line,
                         text[:120], 'ast_literal', result)
    
    def _check_template_for_url(self, node, file_path: str,
                                 source_code: str, result: ExtractionResult) -> None:
        """Extract URL pattern from a template literal AST node."""
        # Get the full text of the template from source
        raw = getattr(node.node, 'text', None)
        if isinstance(raw, bytes):
            template_text = raw.decode('utf-8', errors='replace')
        elif isinstance(raw, str):
            template_text = raw
        else:
            return
        
        # Strip backticks
        template_text = template_text.strip('`')
        
        # Replace ${...} with placeholder to see the URL skeleton
        skeleton = re.sub(r'\$\{[^}]*\}', '{{PARAM}}', template_text)
        
        url_type = self._classify_url_string(skeleton)
        if url_type:
            self._add_url(skeleton, url_type, file_path, node.line,
                         template_text[:120], 'ast_template', result)
    
    def _check_binary_expr_for_url(self, node, parser, file_path: str,
                                    result: ExtractionResult) -> None:
        """Reconstruct URLs from string concatenation (a + b + c)."""
        raw = node.node
        # Only handle '+' operator
        operator = None
        if hasattr(raw, 'child_by_field_name'):
            op_node = raw.child_by_field_name('operator')
            if op_node:
                op_text = getattr(op_node, 'text', None)
                if isinstance(op_text, bytes):
                    operator = op_text.decode('utf-8')
                elif isinstance(op_text, str):
                    operator = op_text
        if operator != '+':
            return
        
        # Collect all string parts from the concatenation chain
        parts = self._collect_concat_parts(node, parser)
        if not parts:
            return
        
        reconstructed = ''.join(parts)
        url_type = self._classify_url_string(reconstructed)
        if url_type:
            self._add_url(reconstructed, url_type, file_path, node.line,
                         reconstructed[:120], 'ast_concat', result)
    
    def _check_call_for_url(self, node, parser, file_path: str,
                             result: ExtractionResult) -> None:
        """
        Extract URLs from function call arguments:
        - fetch("https://...")
        - new URL("https://...")
        - "str".concat("other")
        - XMLHttpRequest.open("GET", "https://...")
        """
        callee_name = parser.get_callee_name(node) or ''
        
        # .concat() chain reconstruction
        if callee_name.endswith('.concat'):
            parts = self._collect_concat_call_parts(node, parser)
            if parts:
                reconstructed = ''.join(parts)
                url_type = self._classify_url_string(reconstructed)
                if url_type:
                    self._add_url(reconstructed, url_type, file_path, node.line,
                                 reconstructed[:120], 'ast_concat_call', result)
            return
        
        # URL-bearing function calls: fetch, URL, open, etc.
        url_functions = {
            'fetch', 'XMLHttpRequest.open', 'open', 'URL',
            'axios', 'axios.get', 'axios.post', 'axios.put', 'axios.delete',
            'axios.patch', 'axios.request',
            'http.get', 'http.request', 'https.get', 'https.request',
            'request', 'got', 'superagent',
            'window.open', 'location.assign', 'location.replace',
            'navigator.sendBeacon',
            'importScripts',
        }
        
        if callee_name in url_functions or any(callee_name.endswith(f'.{fn}') for fn in url_functions):
            # Check first argument (or second for .open)
            args = parser.get_call_arguments(node)
            target_idx = 1 if callee_name.endswith('.open') else 0
            
            if args and len(args) > target_idx:
                arg = args[target_idx]
                arg_text = getattr(arg, 'text', None)
                if isinstance(arg_text, bytes):
                    arg_text = arg_text.decode('utf-8', errors='replace')
                if isinstance(arg_text, str):
                    val = arg_text.strip('"\'`')
                    url_type = self._classify_url_string(val)
                    if url_type:
                        self._add_url(val, url_type, file_path, node.line,
                                     f"{callee_name}({val[:60]}...)", 'ast_call_arg', result)
    
    def _check_assignment_for_url(self, node, parser, file_path: str,
                                   result: ExtractionResult) -> None:
        """Extract URLs from assignment right-hand sides."""
        raw = node.node
        
        # Get the RHS value
        rhs = None
        if hasattr(raw, 'child_by_field_name'):
            rhs = raw.child_by_field_name('value') or raw.child_by_field_name('right')
        if not rhs:
            rhs = getattr(raw, 'init', None) or getattr(raw, 'right', None)
        if not rhs:
            return
        
        rhs_text = getattr(rhs, 'text', None)
        if isinstance(rhs_text, bytes):
            rhs_text = rhs_text.decode('utf-8', errors='replace')
        if isinstance(rhs_text, str):
            val = rhs_text.strip('"\'`')
            url_type = self._classify_url_string(val)
            if url_type:
                # Get variable name for context
                lhs_name = parser.get_identifier_name(node) or 'unknown'
                self._add_url(val, url_type, file_path, node.line,
                             f"{lhs_name} = {val[:80]}", 'ast_assignment', result)
    
    # ── AST helper methods ─────────────────────────────────────────────
    
    def _collect_concat_parts(self, node, parser, depth: int = 0) -> List[str]:
        """Recursively collect string literal parts from a + b + c chain."""
        if depth > 20:  # prevent infinite recursion
            return []
        
        raw = node.node if hasattr(node, 'node') else node
        
        # Base case: string literal
        node_type = getattr(raw, 'type', '')
        if node_type in ('string', 'string_fragment'):
            text = getattr(raw, 'text', None)
            if isinstance(text, bytes):
                text = text.decode('utf-8', errors='replace')
            if isinstance(text, str):
                return [text.strip('"\'`')]
            return []
        
        # If it's an identifier or non-string, use placeholder
        if node_type in ('identifier', 'property_identifier', 'number'):
            return ['{{VAR}}']
        
        # Recursive: binary_expression with '+'
        if node_type == 'binary_expression':
            left = None
            right = None
            if hasattr(raw, 'child_by_field_name'):
                left = raw.child_by_field_name('left')
                right = raw.child_by_field_name('right')
            if left and right:
                return self._collect_concat_parts(left, parser, depth + 1) + \
                       self._collect_concat_parts(right, parser, depth + 1)
        
        return []
    
    def _collect_concat_call_parts(self, node, parser) -> List[str]:
        """Collect parts from "str".concat(a).concat(b) chains."""
        parts = []
        raw = node.node if hasattr(node, 'node') else node
        
        # Get the receiver object (the string before .concat)
        obj = None
        if hasattr(raw, 'child_by_field_name'):
            fn_node = raw.child_by_field_name('function')
            if fn_node and hasattr(fn_node, 'child_by_field_name'):
                obj = fn_node.child_by_field_name('object')
        
        if obj:
            text = getattr(obj, 'text', None)
            if isinstance(text, bytes):
                text = text.decode('utf-8', errors='replace')
            if isinstance(text, str):
                parts.append(text.strip('"\'`'))
        
        # Get arguments
        args_node = None
        if hasattr(raw, 'child_by_field_name'):
            args_node = raw.child_by_field_name('arguments')
        if args_node:
            children = getattr(args_node, 'named_children', None) or getattr(args_node, 'children', [])
            for child in children:
                child_text = getattr(child, 'text', None)
                if isinstance(child_text, bytes):
                    child_text = child_text.decode('utf-8', errors='replace')
                if isinstance(child_text, str):
                    stripped = child_text.strip('"\'`')
                    if stripped:
                        parts.append(stripped)
        
        return parts
    
    @staticmethod
    def _classify_url_string(value: str) -> Optional[str]:
        """
        Semantically classify a string as a URL, endpoint, subdomain, or None.
        
        This is the replacement for regex-based detection. It understands:
        - https:// and http:// protocols
        - Protocol-relative //cdn.example.com
        - API paths /api/v1/users
        - Bare subdomains: api.example.com
        - WebSocket protocols ws:// wss://
        
        Returns url_type string or None if not a URL.
        """
        if not value or len(value) < 4:
            return None
        
        # Skip obvious non-URLs
        if any(c in value for c in ['{', '}', '(', ')', '&&', '||', '===', ';']):
            # But allow {{PARAM}} placeholders from template reconstruction
            if '{{PARAM}}' not in value and '{{VAR}}' not in value:
                return None
        
        # Full URL with protocol
        if value.startswith(('http://', 'https://', 'ws://', 'wss://')):
            return 'full_url'
        
        # Protocol-relative URL
        if value.startswith('//') and '.' in value[:30]:
            return 'full_url'
        
        # API paths
        if value.startswith('/'):
            # Must have at least one path segment
            if '/' in value[1:] or any(value[1:].startswith(p) for p in
                ['api', 'v1', 'v2', 'v3', 'graphql', 'rest', 'admin',
                 'auth', 'login', 'user', 'webhook', 'ws']):
                return 'endpoint'
            return None
        
        # Bare domain: must have dot, valid TLD, no spaces
        if '.' in value and ' ' not in value and '\n' not in value:
            parts = value.split('/')[0].split('.')
            if len(parts) >= 2:
                tld = parts[-1].lower()
                # Common TLDs
                if tld in ('com', 'net', 'org', 'io', 'dev', 'app', 'co',
                          'me', 'us', 'uk', 'de', 'fr', 'jp', 'cn', 'ru',
                          'in', 'au', 'ca', 'br', 'eu', 'xyz', 'info',
                          'biz', 'tech', 'cloud', 'ai', 'api', 'gg'):
                    return 'subdomain'
        
        return None
    
    def _extract_direct_urls(self, lines: List[str], file_path: str, result: ExtractionResult):
        """Extract directly written URLs."""
        for i, line in enumerate(lines):
            line_num = i + 1
            
            # Full URLs
            for match in self.PATTERNS['full_url'].finditer(line):
                url = match.group(1)
                self._add_url(url, 'full_url', file_path, line_num, line.strip(), 'direct', result)
            
            # Protocol-relative
            for match in self.PATTERNS['protocol_relative'].finditer(line):
                url = 'https:' + match.group(1)
                self._add_url(url, 'full_url', file_path, line_num, line.strip(), 'direct', result)
            
            # Subdomain patterns
            for match in self.PATTERNS['subdomain_pattern'].finditer(line):
                domain = match.group(1)
                if '.' in domain and not domain.startswith('.'):
                    self._add_url(domain, 'subdomain', file_path, line_num, line.strip(), 'direct', result)
    
    def _extract_concatenated_urls(self, lines: List[str], file_path: str, result: ExtractionResult):
        """Extract and reconstruct concatenated URLs."""
        full_code = '\n'.join(lines)
        
        for pattern in self.CONCAT_PATTERNS:
            for match in pattern.finditer(full_code):
                try:
                    parts = match.groups()
                    reconstructed = ''.join(parts)
                    
                    # Find line number
                    start_pos = match.start()
                    line_num = full_code[:start_pos].count('\n') + 1
                    context = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                    
                    # Clean up the reconstructed URL
                    reconstructed = self._clean_url(reconstructed)
                    
                    if reconstructed and ('.' in reconstructed or '/' in reconstructed):
                        # Determine type
                        if reconstructed.startswith('http'):
                            url_type = 'full_url'
                        elif reconstructed.startswith('/'):
                            url_type = 'endpoint'
                        else:
                            url_type = 'subdomain'
                        
                        self._add_url(reconstructed, url_type, file_path, line_num, 
                                     context, 'concat', result)
                except Exception:
                    continue
        
        # Also look for .concat() chains specifically
        concat_chain = re.compile(
            r'''["'`]([^"'`]*)["'`](?:\s*\.\s*concat\s*\(\s*(?:[^,)]+\s*,\s*)?["'`]([^"'`]*)["'`]\s*\))+''',
            re.IGNORECASE
        )
        
        for match in concat_chain.finditer(full_code):
            try:
                full_match = match.group(0)
                # Extract all string parts
                parts = re.findall(r'''["'`]([^"'`]+)["'`]''', full_match)
                if parts:
                    reconstructed = ''.join(parts)
                    reconstructed = self._clean_url(reconstructed)
                    
                    # Validate: must be a plausible URL (has protocol or valid domain)
                    if not reconstructed or len(reconstructed) < 5:
                        continue
                    
                    # Skip if it looks like code (has parentheses, operators, etc.)
                    if any(char in reconstructed for char in ['(', ')', '{', '}', '[', ']', '?', ' ?']):
                        continue
                    
                    # Must contain either http or a valid domain pattern
                    has_http = 'http' in reconstructed.lower()
                    has_domain = '.' in reconstructed and not reconstructed.startswith('.')
                    
                    if not (has_http or has_domain):
                        continue
                    
                    start_pos = match.start()
                    line_num = full_code[:start_pos].count('\n') + 1
                    
                    if has_http:
                        url_type = 'full_url'
                    elif has_domain:
                        # Validate it's a real domain, not code
                        domain_part = reconstructed.split('/')[0]
                        if not self._is_valid_domain(domain_part):
                            continue
                        url_type = 'subdomain'
                    else:
                        continue
                    
                    self._add_url(reconstructed, url_type, file_path, line_num,
                                 full_match[:100], 'concat_chain', result)
            except Exception:
                continue
    
    def _extract_template_urls(self, lines: List[str], file_path: str, result: ExtractionResult):
        """Extract URLs from template literals."""
        full_code = '\n'.join(lines)
        
        for match in self.TEMPLATE_LITERAL.finditer(full_code):
            template = match.group(1)
            
            # Replace ${...} with placeholder to get URL structure
            # Common patterns: ${subdomain}, ${domain}, ${path}, ${id}
            cleaned = re.sub(r'\$\{[^}]+\}', '{{PARAM}}', template)
            
            start_pos = match.start()
            line_num = full_code[:start_pos].count('\n') + 1
            
            if 'http' in cleaned or cleaned.startswith('/'):
                # Extract the base pattern
                if 'http' in cleaned:
                    url_type = 'full_url'
                else:
                    url_type = 'endpoint'
                
                self._add_url(cleaned, url_type, file_path, line_num,
                             template[:100], 'template', result)
    
    def _extract_endpoints(self, lines: List[str], file_path: str, result: ExtractionResult):
        """Extract API endpoints and paths."""
        for i, line in enumerate(lines):
            line_num = i + 1
            
            # API paths
            for match in self.PATTERNS['api_path'].finditer(line):
                path = match.group(1)
                self._add_url(path, 'endpoint', file_path, line_num, line.strip(), 'direct', result)
            
            # General endpoint paths
            for match in self.PATTERNS['endpoint_path'].finditer(line):
                path = match.group(1)
                # Filter out common false positives
                if not any(ext in path.lower() for ext in ['.js', '.css', '.png', '.jpg', '.svg', '.woff', '.ico']):
                    self._add_url(path, 'endpoint', file_path, line_num, line.strip(), 'direct', result)
    
    def _extract_subdomains(self, result: ExtractionResult):
        """Extract subdomains from found URLs."""
        for extracted in result.urls:
            if extracted.url_type == 'full_url':
                try:
                    parsed = urlparse(extracted.url)
                    domain = parsed.netloc.split(':')[0]
                    
                    if domain and '.' in domain:
                        # Validate domain before adding
                        if self._is_valid_domain(domain) and extracted.is_in_scope:
                            result.subdomains.add(domain)
                except Exception:
                    continue
            elif extracted.url_type == 'subdomain':
                # Validate domain before adding
                if self._is_valid_domain(extracted.url) and extracted.is_in_scope:
                    result.subdomains.add(extracted.url)
    
    def _add_url(self, url: str, url_type: str, file_path: str, line_num: int,
                 context: str, method: str, result: ExtractionResult):
        """Add a URL to the result, checking scope."""
        # Clean the URL
        url = self._clean_url(url)
        if not url or len(url) < 3:
            return
        
        # For domains/subdomains, validate strictly
        if url_type == 'subdomain':
            if not self._is_valid_domain(url):
                return
        elif url_type == 'full_url' and not url.startswith(('http://', 'https://', 'ws://', 'wss://')):
            # If marked as full_url but doesn't have protocol, validate as domain
            if not self._is_valid_domain(url.split('/')[0]):
                return
        
        # Skip already seen
        if url in self.seen_urls:
            return
        self.seen_urls.add(url)
        
        # Check scope
        is_in_scope = self.is_in_scope(url) if url_type in ('full_url', 'subdomain') else True
        
        # Check if third-party
        is_third_party = False
        if url_type in ('full_url', 'subdomain'):
            try:
                if url.startswith('http'):
                    domain = urlparse(url).netloc.split(':')[0]
                else:
                    domain = url.split('/')[0]
                is_third_party = self.is_third_party(domain)
            except Exception:
                pass
        
        extracted = ExtractedURL(
            url=url,
            url_type=url_type,
            source_file=file_path,
            line_number=line_num,
            context=context[:200],
            is_in_scope=is_in_scope and not is_third_party,
            confidence=0.9 if method == 'direct' else 0.7,
            extraction_method=method
        )
        
        if is_in_scope and not is_third_party:
            result.urls.append(extracted)
            if url_type == 'endpoint':
                result.endpoints.append(url)
        else:
            result.out_of_scope.append(extracted)
    
    def _is_valid_domain(self, domain: str) -> bool:
        """Validate that a string looks like a real domain, not code."""
        if not domain or len(domain) < 3:
            return False
        
        # Reject strings with code-like patterns
        invalid_chars = ['(', ')', '{', '}', '[', ']', '?', '!', '|', '&', 
                        '=', '<', '>', ';', ':', ',', '$', '@', '#', '%', 
                        '"', "'", '`', ' ', '\t', '\n']
        for char in invalid_chars:
            if char in domain:
                return False
        
        # Reject if it starts with a dot or ends with a dot
        if domain.startswith('.') or domain.endswith('.'):
            return False
        
        # Reject if it contains concat/function names (minified code artifacts)
        code_keywords = ['concat', 'default', 'apiPath', 'createElement', 
                        'window.', 'document.', 'Object.', 'Array.',
                        'function', 'return', 'typeof', 'undefined']
        domain_lower = domain.lower()
        for keyword in code_keywords:
            if keyword in domain_lower:
                return False
        
        # Must have at least one dot (subdomain.domain.tld)
        if '.' not in domain:
            return False
        
        # Check that it has valid TLD (ends with letters)
        parts = domain.split('.')
        if not parts:
            return False
        
        tld = parts[-1]
        # TLD should be 2+ letters, no numbers/special chars
        if not tld or len(tld) < 2 or not tld.isalpha():
            return False
        
        # Each part should be valid (alphanumeric and hyphens only)
        for part in parts:
            if not part:  # Empty part (double dots)
                return False
            # Allow alphanumeric and hyphens (but not starting/ending with hyphen)
            if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$', part):
                return False
        
        return True
    
    def _clean_url(self, url: str) -> str:
        """Clean up extracted URL."""
        if not url:
            return ""
        
        # Remove surrounding quotes and whitespace
        url = url.strip('"\'` \t\n\r')
        
        # Remove trailing punctuation
        url = url.rstrip('.,;:!?)}]>')
        
        # Remove leading dots/slashes from domains (but preserve path slashes)
        if not url.startswith('http') and not url.startswith('/'):
            url = url.lstrip('.')
        
        # Remove escape characters
        url = url.replace('\\/', '/').replace('\\', '')
        
        return url
    
    def _deduplicate(self, result: ExtractionResult):
        """Remove duplicate URLs."""
        seen = set()
        unique_urls = []
        
        for url in result.urls:
            if url.url not in seen:
                seen.add(url.url)
                unique_urls.append(url)
        
        result.urls = unique_urls
        result.endpoints = list(set(result.endpoints))
    
    def save_results(self, result: ExtractionResult, output_dir: str):
        """Save extraction results to files."""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        
        # Save all URLs as JSON
        urls_file = output_path / "extracted_urls.json"
        with open(urls_file, 'w') as f:
            json.dump(result.to_dict(), f, indent=2)
        logger.info(f"Saved {len(result.urls)} URLs to {urls_file}")
        
        # Save subdomains (one per line for easy use with other tools)
        if result.subdomains:
            subdomains_file = output_path / "subdomains.txt"
            with open(subdomains_file, 'w') as f:
                for subdomain in sorted(result.subdomains):
                    f.write(subdomain + '\n')
            logger.info(f"Saved {len(result.subdomains)} subdomains to {subdomains_file}")
        
        # Save endpoints (one per line)
        if result.endpoints:
            endpoints_file = output_path / "endpoints.txt"
            with open(endpoints_file, 'w') as f:
                for endpoint in sorted(set(result.endpoints)):
                    f.write(endpoint + '\n')
            logger.info(f"Saved {len(result.endpoints)} endpoints to {endpoints_file}")
        
        # Save full URLs (one per line)
        full_urls = [u.url for u in result.urls if u.url_type == 'full_url']
        if full_urls:
            urls_txt_file = output_path / "urls.txt"
            with open(urls_txt_file, 'w') as f:
                for url in sorted(set(full_urls)):
                    f.write(url + '\n')
            logger.info(f"Saved {len(full_urls)} full URLs to {urls_txt_file}")
        
        # Generate HTML visual report
        html_file = output_path / "extraction_report.html"
        self._generate_html_report(result, html_file, self.target_domain)
        logger.info(f"Saved HTML report to {html_file}")
        
        return {
            "urls_json": str(urls_file),
            "subdomains": str(output_path / "subdomains.txt") if result.subdomains else None,
            "endpoints": str(output_path / "endpoints.txt") if result.endpoints else None,
            "urls_txt": str(output_path / "urls.txt") if full_urls else None,
            "html_report": str(html_file)
        }
    
    def _generate_html_report(self, result: ExtractionResult, output_file: Path, target_domain: Optional[str] = None):
        """Generate an HTML visual report of all extracted data."""
        from datetime import datetime
        
        # Build HTML content
        html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>URL Extraction Report{f" - {target_domain}" if target_domain else ""}</title>
    <style>
        :root {{
            --bg-dark: #1a1a2e;
            --bg-card: #16213e;
            --bg-hover: #1f3460;
            --text-primary: #eee;
            --text-secondary: #aaa;
            --accent-blue: #4a9eff;
            --accent-green: #00d26a;
            --accent-orange: #ff9500;
            --accent-red: #ff4757;
            --accent-purple: #a855f7;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: var(--bg-dark);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 20px;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        .header {{
            text-align: center;
            padding: 30px;
            background: linear-gradient(135deg, var(--bg-card), #0f3460);
            border-radius: 15px;
            margin-bottom: 30px;
            border: 1px solid #2a4a7f;
        }}
        .header h1 {{ 
            font-size: 2.5em; 
            background: linear-gradient(90deg, var(--accent-blue), var(--accent-purple));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 10px;
        }}
        .header .target {{ color: var(--accent-green); font-size: 1.2em; }}
        .header .timestamp {{ color: var(--text-secondary); margin-top: 10px; }}
        
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: var(--bg-card);
            padding: 25px;
            border-radius: 12px;
            text-align: center;
            border: 1px solid #2a4a7f;
            transition: transform 0.2s, box-shadow 0.2s;
        }}
        .stat-card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 10px 30px rgba(74, 158, 255, 0.2);
        }}
        .stat-card .number {{
            font-size: 3em;
            font-weight: bold;
            margin-bottom: 5px;
        }}
        .stat-card .label {{ color: var(--text-secondary); text-transform: uppercase; font-size: 0.9em; }}
        .stat-card.subdomains .number {{ color: var(--accent-green); }}
        .stat-card.urls .number {{ color: var(--accent-blue); }}
        .stat-card.endpoints .number {{ color: var(--accent-orange); }}
        .stat-card.filtered .number {{ color: var(--accent-red); }}
        
        .section {{
            background: var(--bg-card);
            border-radius: 12px;
            margin-bottom: 25px;
            border: 1px solid #2a4a7f;
            overflow: hidden;
        }}
        .section-header {{
            padding: 20px;
            background: var(--bg-hover);
            border-bottom: 1px solid #2a4a7f;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
        }}
        .section-header h2 {{ display: flex; align-items: center; gap: 10px; }}
        .section-header .count {{
            background: var(--accent-blue);
            color: white;
            padding: 3px 12px;
            border-radius: 20px;
            font-size: 0.8em;
        }}
        .section-content {{ padding: 20px; max-height: 500px; overflow-y: auto; }}
        
        .item-list {{ list-style: none; }}
        .item-list li {{
            padding: 12px 15px;
            border-bottom: 1px solid #2a4a7f;
            display: flex;
            justify-content: space-between;
            align-items: center;
            transition: background 0.2s;
        }}
        .item-list li:hover {{ background: var(--bg-hover); }}
        .item-list li:last-child {{ border-bottom: none; }}
        
        .item-url {{
            font-family: 'Consolas', monospace;
            color: var(--accent-blue);
            word-break: break-all;
        }}
        .item-subdomain {{ color: var(--accent-green); font-weight: 500; }}
        .item-endpoint {{ color: var(--accent-orange); font-family: 'Consolas', monospace; }}
        
        .badge {{
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 0.75em;
            text-transform: uppercase;
        }}
        .badge-direct {{ background: #2d5a2d; color: #7dff7d; }}
        .badge-concat {{ background: #5a4a2d; color: #ffd700; }}
        .badge-template {{ background: #4a2d5a; color: #d8a8ff; }}
        .badge-full {{ background: #2d4a5a; color: #a8d8ff; }}
        .badge-endpoint {{ background: #5a3a2d; color: #ffb088; }}
        
        .copy-btn {{
            background: var(--bg-hover);
            border: 1px solid #3a5a8f;
            color: var(--text-secondary);
            padding: 8px 15px;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .copy-btn:hover {{ background: var(--accent-blue); color: white; border-color: var(--accent-blue); }}
        
        .search-box {{
            width: 100%;
            padding: 12px 20px;
            background: var(--bg-dark);
            border: 1px solid #2a4a7f;
            border-radius: 8px;
            color: var(--text-primary);
            font-size: 1em;
            margin-bottom: 15px;
        }}
        .search-box:focus {{ outline: none; border-color: var(--accent-blue); }}
        
        .file-info {{
            color: var(--text-secondary);
            font-size: 0.85em;
            margin-left: 10px;
        }}
        
        @media (max-width: 768px) {{
            .stats-grid {{ grid-template-columns: repeat(2, 1fr); }}
            .header h1 {{ font-size: 1.8em; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 URL Extraction Report</h1>
            {f'<div class="target">🎯 Target: {target_domain}</div>' if target_domain else ''}
            <div class="timestamp">Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
        </div>
        
        <div class="stats-grid">
            <div class="stat-card subdomains">
                <div class="number">{len(result.subdomains)}</div>
                <div class="label">🌐 Subdomains</div>
            </div>
            <div class="stat-card urls">
                <div class="number">{len([u for u in result.urls if u.url_type == 'full_url'])}</div>
                <div class="label">🔗 URLs</div>
            </div>
            <div class="stat-card endpoints">
                <div class="number">{len(set(result.endpoints))}</div>
                <div class="label">📡 Endpoints</div>
            </div>
            <div class="stat-card filtered">
                <div class="number">{len(result.out_of_scope)}</div>
                <div class="label">🚫 Filtered</div>
            </div>
        </div>
'''
        
        # Subdomains section
        if result.subdomains:
            html += f'''
        <div class="section">
            <div class="section-header" onclick="toggleSection(this)">
                <h2>🌐 Subdomains <span class="count">{len(result.subdomains)}</span></h2>
                <button class="copy-btn" onclick="copySection(event, 'subdomains-list')">📋 Copy All</button>
            </div>
            <div class="section-content">
                <input type="text" class="search-box" placeholder="🔍 Filter subdomains..." onkeyup="filterList(this, 'subdomains-list')">
                <ul class="item-list" id="subdomains-list">
'''
            for subdomain in sorted(result.subdomains):
                html += f'                    <li><span class="item-subdomain">{subdomain}</span></li>\n'
            html += '''                </ul>
            </div>
        </div>
'''
        
        # URLs section
        full_urls = [u for u in result.urls if u.url_type == 'full_url']
        if full_urls:
            html += f'''
        <div class="section">
            <div class="section-header" onclick="toggleSection(this)">
                <h2>🔗 Full URLs <span class="count">{len(full_urls)}</span></h2>
                <button class="copy-btn" onclick="copySection(event, 'urls-list')">📋 Copy All</button>
            </div>
            <div class="section-content">
                <input type="text" class="search-box" placeholder="🔍 Filter URLs..." onkeyup="filterList(this, 'urls-list')">
                <ul class="item-list" id="urls-list">
'''
            for url in full_urls:
                badge_class = f"badge-{url.extraction_method}" if url.extraction_method in ['direct', 'concat', 'template'] else 'badge-full'
                html += f'''                    <li>
                        <span class="item-url">{url.url}</span>
                        <span class="badge {badge_class}">{url.extraction_method}</span>
                    </li>
'''
            html += '''                </ul>
            </div>
        </div>
'''
        
        # Endpoints section
        unique_endpoints = sorted(set(result.endpoints))
        if unique_endpoints:
            html += f'''
        <div class="section">
            <div class="section-header" onclick="toggleSection(this)">
                <h2>📡 API Endpoints <span class="count">{len(unique_endpoints)}</span></h2>
                <button class="copy-btn" onclick="copySection(event, 'endpoints-list')">📋 Copy All</button>
            </div>
            <div class="section-content">
                <input type="text" class="search-box" placeholder="🔍 Filter endpoints..." onkeyup="filterList(this, 'endpoints-list')">
                <ul class="item-list" id="endpoints-list">
'''
            for endpoint in unique_endpoints:
                html += f'                    <li><span class="item-endpoint">{endpoint}</span></li>\n'
            html += '''                </ul>
            </div>
        </div>
'''
        
        # Out of scope section
        if result.out_of_scope:
            html += f'''
        <div class="section">
            <div class="section-header" onclick="toggleSection(this)">
                <h2>🚫 Out of Scope (Filtered) <span class="count">{len(result.out_of_scope)}</span></h2>
            </div>
            <div class="section-content">
                <input type="text" class="search-box" placeholder="🔍 Filter..." onkeyup="filterList(this, 'filtered-list')">
                <ul class="item-list" id="filtered-list">
'''
            for url in result.out_of_scope[:100]:  # Limit to 100
                html += f'                    <li><span class="item-url" style="color: var(--text-secondary);">{url.url}</span></li>\n'
            if len(result.out_of_scope) > 100:
                html += f'                    <li style="text-align: center; color: var(--text-secondary);">... and {len(result.out_of_scope) - 100} more</li>\n'
            html += '''                </ul>
            </div>
        </div>
'''
        
        # JavaScript for interactivity
        html += '''
    </div>
    
    <script>
        function toggleSection(header) {
            const content = header.nextElementSibling;
            content.style.display = content.style.display === 'none' ? 'block' : 'block';
        }
        
        function filterList(input, listId) {
            const filter = input.value.toLowerCase();
            const list = document.getElementById(listId);
            const items = list.getElementsByTagName('li');
            
            for (let item of items) {
                const text = item.textContent.toLowerCase();
                item.style.display = text.includes(filter) ? '' : 'none';
            }
        }
        
        function copySection(event, listId) {
            event.stopPropagation();
            const list = document.getElementById(listId);
            const items = list.getElementsByTagName('li');
            let text = '';
            
            for (let item of items) {
                if (item.style.display !== 'none') {
                    const span = item.querySelector('span');
                    if (span) text += span.textContent + '\\n';
                }
            }
            
            navigator.clipboard.writeText(text.trim()).then(() => {
                const btn = event.target;
                const original = btn.textContent;
                btn.textContent = '✅ Copied!';
                setTimeout(() => btn.textContent = original, 2000);
            });
        }
    </script>
</body>
</html>'''
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html)


def extract_urls_from_file(file_path: str, target_domain: Optional[str] = None) -> ExtractionResult:
    """
    Convenience function to extract URLs from a single file.
    
    Args:
        file_path: Path to JavaScript file
        target_domain: Optional target domain for scope filtering
        
    Returns:
        ExtractionResult
    """
    extractor = URLExtractor(target_domain)
    
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        code = f.read()
    
    return extractor.extract_from_code(code, file_path)


def extract_urls_from_files(file_paths: List[str], target_domain: Optional[str] = None) -> ExtractionResult:
    """
    Extract URLs from multiple files.
    
    Args:
        file_paths: List of JavaScript file paths
        target_domain: Optional target domain for scope filtering
        
    Returns:
        Combined ExtractionResult
    """
    extractor = URLExtractor(target_domain)
    combined = ExtractionResult()
    
    for file_path in file_paths:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                code = f.read()
            
            result = extractor.extract_from_code(code, file_path)
            combined.urls.extend(result.urls)
            combined.subdomains.update(result.subdomains)
            combined.endpoints.extend(result.endpoints)
            combined.out_of_scope.extend(result.out_of_scope)
        except Exception as e:
            logger.warning(f"Failed to extract from {file_path}: {e}")
    
    # Final dedup
    extractor._deduplicate(combined)
    
    return combined
