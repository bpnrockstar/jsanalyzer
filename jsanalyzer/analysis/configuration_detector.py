
import logging
from typing import List, Any, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

class ConfigurationDetector:
    """
    Detects security misconfigurations and logic flaws:
    1. CORS Misconfiguration (Wildcard Origin)
    2. Insecure Cookie Settings (Missing Secure/HttpOnly)
    3. Weak SSL Configuration (rejectUnauthorized: false)
    4. Client-side Admin Checks (Auth Bypass)
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        findings: List[Finding] = []
        
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = parsed_file.file_path
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        if not ast:
            return findings

        # Walk AST
        for node in self.parser.walk(ast):
            # 1. CORS Wildcard
            cors_finding = self._check_cors(node, file_path)
            if cors_finding: findings.append(cors_finding)
            
            # 2. Insecure Cookies
            cookie_finding = self._check_cookies(node, file_path)
            if cookie_finding: findings.append(cookie_finding)
            
            # 3. Weak SSL
            ssl_finding = self._check_ssl(node, file_path)
            if ssl_finding: findings.append(ssl_finding)
            
            # 4. Admin Checks
            admin_finding = self._check_admin_logic(node, file_path)
            if admin_finding: findings.append(admin_finding)

            # 5. Body Parser DoS
            dos_finding = self._check_body_parser(node, file_path)
            if dos_finding: findings.append(dos_finding)

            # 6. Directory Listing
            dir_finding = self._check_directory_listing(node, file_path)
            if dir_finding: findings.append(dir_finding)

            # 7. Verbose Errors
            err_finding = self._check_verbose_errors(node, file_path)
            if err_finding: findings.append(err_finding)

            # 8. Hardcoded Config
            conf_finding = self._check_hardcoded_config(node, file_path)
            if conf_finding: findings.append(conf_finding)

            # 7. Verbose Errors
            err_finding = self._check_verbose_errors(node, file_path)
            if err_finding: findings.append(err_finding)

            # 8. Hardcoded Temp Dir
            tmp_finding = self._check_hardcoded_tmp(node, file_path)
            if tmp_finding: findings.append(tmp_finding)
            
        return findings

    def _check_cors(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: res.header('Access-Control-Allow-Origin', '*') 
        # or app.use(cors({ origin: '*' })) - harder
        # Focus on property assignment or call args
        
        # Pattern: Property assignment to 'Access-Control-Allow-Origin' with value '*'
        # Or CallExpression with 'Access-Control-Allow-Origin', '*'
        
        if node.type in ('CallExpression', 'call_expression'):
            args = self._get_arguments(node)
            if len(args) >= 2:
                arg0_val = self._get_node_value(args[0])
                if arg0_val and isinstance(arg0_val, str) and 'Access-Control-Allow-Origin' in arg0_val:
                    arg1_val = self._get_node_value(args[1])
                    if arg1_val == '*':
                         return self._create_finding(
                            "CORS Misconfiguration",
                            VulnerabilityType.CORS_MISCONFIGURATION,
                            Severity.MEDIUM,
                            node.line,
                            file_path,
                            "Found wildcard '*' Access-Control-Allow-Origin. This allows any domain to access resources."
                        )
        return None

    def _check_cookies(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: res.cookie('session', val, { ... }) without secure/httpOnly
        if node.type in ('CallExpression', 'call_expression'):
            callee = self.parser.get_callee_name(node)
            if callee and 'cookie' in callee: # res.cookie, cookies.set
                args = self._get_arguments(node)
                # cookie(name, val, options)
                if len(args) >= 3:
                    options = args[2]
                    # Check if options object has secure: true, httpOnly: true
                    # Need to extract object properties. 
                    # Simplified check: get text of options node and checking strings?
                    # Or proper object traversal.
                    
                    # Heuristic: Check source text of options node for missing keys
                    opts_text = self._get_node_text(options)
                    if opts_text and '{' in opts_text:
                        missing = []
                        if 'secure' not in opts_text or 'secure: false' in opts_text: 
                            missing.append('Secure')
                        if 'httpOnly' not in opts_text or 'httpOnly: false' in opts_text:
                             # HttpOnly might be default in some frameworks, but usually manual
                             pass # Skip alerting heavily on HttpOnly if not sure, but Secure is critical for HTTPS
                        
                        if 'Secure' in missing:
                             return self._create_finding(
                                "Insecure Cookie",
                                VulnerabilityType.INSECURE_STORAGE,
                                Severity.MEDIUM,
                                node.line,
                                file_path,
                                "Cookie set without `secure: true` flag. It can be transmitted over HTTP."
                            )
        return None

    def _check_ssl(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: rejectUnauthorized: false in ObjectExpression
        # Tree-sitter: pair (key, value)
        # Esprima: Property (key, value)
        
        key = None
        val = None
        
        # Esprima Property
        if hasattr(node.node, 'key') and hasattr(node.node, 'value'):
             key = self._get_node_value(node.node.key)
             val = self._get_node_value(node.node.value)
        
        # Tree-sitter Pair
        elif hasattr(node.node, 'type') and node.node.type == 'pair':
            # Children: key, :, value
            children = node.node.children
            if len(children) >= 3:
                key_node = children[0]
                val_node = children[2]
                key = self._get_node_value_simple(key_node) # Simple extraction
                val = self._get_node_value_simple(val_node)

        if key == 'rejectUnauthorized' and val is False: # val might be boolean False
             return self._create_finding(
                "SSL Validation Disabled",
                VulnerabilityType.WEAK_CRYPTO,
                Severity.HIGH,
                node.line,
                file_path,
                "Found `rejectUnauthorized: false`. This disables SSL certificate verification, allowing MITM attacks."
            )
        return None

    def _check_admin_logic(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: if (user.role == 'admin') inside client side code check?
        # Actually this is hard to distinguish from server side, but JSAnalyzer scans backend too.
        # But '== "admin"' is suspicious for weak checks.
        
        # BinaryExpression
        if node.type in ('BinaryExpression', 'binary_expression'):
             # Check if right side is literal 'admin' or 'root'
             # And operator is == or ===
             val = None
             # Esprima
             if hasattr(node.node, 'right'):
                 val = self._get_node_value(node.node.right)
             # Tree-sitter
             elif hasattr(node.node, 'children') and len(node.node.children) >= 3:
                 val = self._get_node_value_simple(node.node.children[2])
                 
             if val in ('admin', 'root', 'superuser'):
                 return self._create_finding(
                    "Potential Insecure Admin Check",
                    VulnerabilityType.AUTH_BYPASS,
                    Severity.LOW,
                    node.line,
                    file_path,
                    f"Found comparison to '{val}'. specific role checks should be robust."
                )
        return None

    def _check_body_parser(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: bodyParser.json({ limit: '50gb' })
        if node.type in ('CallExpression', 'call_expression'):
            callee = self.parser.get_callee_name(node)
            if callee and ('bodyParser.json' in callee or 'express.json' in callee or 'bodyParser.urlencoded' in callee):
                args = self._get_arguments(node)
                if len(args) > 0:
                    # check first arg which is options object
                    options_text = self._get_node_text(args[0])
                    if 'limit' in options_text:
                         # check if limit is large
                         # heuristic: 'gb' or 'mb' with high number
                         if 'gb' in options_text.lower() or '50mb' in options_text.lower() or '100mb' in options_text.lower():
                             return self._create_finding(
                                "Denial of Service (Body Parser)",
                                VulnerabilityType.DOS,
                                Severity.MEDIUM,
                                node.line,
                                file_path,
                                "Body parser limit set unreasonably high (e.g. 50GB). This allows attackers to crash the server via large payloads."
                            )
        return None

    def _check_directory_listing(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: serveIndex(__dirname)
        if node.type in ('CallExpression', 'call_expression'):
            callee = self.parser.get_callee_name(node)
            if callee and 'serveIndex' in callee:
                return self._create_finding(
                    "Directory Listing Enabled",
                    VulnerabilityType.CONFIGURATION,
                    Severity.MEDIUM,
                    node.line,
                    file_path,
                    "Directory listing middleware `serve-index` detected. This exposes file structure to attackers."
                )
        return None

    def _check_verbose_errors(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: .send(err.stack) or .json(err.stack)
        if node.type in ('CallExpression', 'call_expression'):
            callee = self.parser.get_callee_name(node) # e.g. res.status(500).send
            if callee and ('.send' in callee or '.json' in callee or '.end' in callee):
                 args = self._get_arguments(node)
                 if len(args) > 0:
                     arg_text = self._get_node_text(args[0])
                     if self._arg_text_is_stack_trace(arg_text):
                          return self._create_finding(
                            "Verbose Error Messages",
                            VulnerabilityType.INFO_DISCLOSURE,
                            Severity.LOW,
                            node.line,
                            file_path,
                            "Stack trace leakage detected (`err.stack`). Do not expose stack traces in production."
                        )
        return None

    def _check_hardcoded_config(self, node: ASTNode, file_path: str) -> Finding:
        # Debug
        if node.type in ('VariableDeclarator', 'variable_declarator'):
             name = self.parser.get_identifier_name(node)
             # Removed DEBUG print to prevent I/O bottleneck on minified files
             if not name: return None
             
             # Check Port
             if 'port' in name.lower():
                 # Use get_source for reliable text extraction
                 val_text = node.get_source(self.source_code)
                 # print(f"DEBUG: Config Port Check: val_text='{val_text}'")
                 if any(p in val_text for p in ['8080', '3000', '5000', '8000']):
                      return self._create_finding(
                        "Hardcoded Port Configuration",
                        VulnerabilityType.CONFIGURATION,
                        Severity.LOW,
                        node.line,
                        file_path,
                        f"Found hardcoded port in variable `{name}`. Use environment variables instead."
                    )
             
             # Check Domain
             if 'domain' in name.lower() or 'url' in name.lower():
                 val_text = node.get_source(self.source_code)
                 if 'localhost' in val_text or '127.0.0.1' in val_text:
                      return self._create_finding(
                        "Hardcoded Dev Domain",
                        VulnerabilityType.CONFIGURATION,
                        Severity.LOW,
                        node.line,
                        file_path,
                        f"Found hardcoded development domain in variable `{name}`. Use environment variables for different environments."
                    )
        # Check Hardcoded Temp Dir (Moved from _check_hardcoded_tmp for consolidation if needed, but keeping separate)
        return self._check_hardcoded_tmp(node, file_path)

    def _check_hardcoded_tmp(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: const tmp = "/tmp/"
        if node.type in ('VariableDeclarator', 'variable_declarator'):
            val_text = self._get_node_text(node)
            if '"/tmp/' in val_text or "'/tmp/" in val_text:
                 return self._create_finding(
                    "Hardcoded Temporary Directory",
                    VulnerabilityType.CONFIGURATION,
                    Severity.LOW,
                    node.line,
                    file_path,
                    "Hardcoded temporary directory `/tmp/` detected. This causes portability issues (Windows vs Linux). Use `os.tmpdir()`."
                )
        return None

    def _check_hardcoded_tmp(self, node: ASTNode, file_path: str) -> Finding:
        # Detect: literal string "/tmp/..."
        val = self._get_node_value(node.node if hasattr(node, 'node') else node)
        if isinstance(val, str):
            if val.startswith('/tmp/') or (val.startswith('C:\\Windows\\Temp') and len(val) > 15):
                 return self._create_finding(
                    "Hardcoded Temporary Directory",
                    VulnerabilityType.CONFIGURATION,
                    Severity.LOW,
                    node.line,
                    file_path,
                    f"Hardcoded temporary path `{val}` detected. Use `os.tmpdir()` for portability and security."
                )
        return None
        
    def _arg_text_is_stack_trace(self, text: str) -> bool:
        if not text: return False
        return 'err.stack' in text or 'error.stack' in text or 'e.stack' in text

    def _get_arguments(self, node: ASTNode) -> List[Any]:
        if hasattr(node.node, 'arguments'): 
            return node.node.arguments
        elif hasattr(node.node, 'children'): 
             for child in node.node.children:
                if child.type == 'arguments':
                    return [c for c in child.children if c.type not in ('(', ')', ',')]
        return []

    def _get_node_value(self, node: Any) -> Optional[Any]:
        # Helper that handles simple scalars
        if not node: return None
        if hasattr(node, 'type'):
             if node.type == 'Literal': return node.value
             if node.type == 'string': return node.text.decode('utf-8').strip('"\'') if isinstance(node.text, bytes) else node.text.strip('"\'')
             if node.type == 'true': return True
             if node.type == 'false': return False
        return None
        
    def _get_node_value_simple(self, node: Any) -> Any:
         # For tree sitter simple nodes
         if not node: return None
         if node.type == 'property_identifier' or node.type == 'identifier':
             return node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
         if node.type == 'string':
             t = node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
             return t.strip('"\'')
         if node.type == 'false': return False
         if node.type == 'true': return True
         return None

    def _get_node_text(self, node: Any) -> str:
        # Get raw text of node for heuristics
        if hasattr(node, 'start_byte') and hasattr(node, 'end_byte'): # Tree-sitter
             return node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
        if hasattr(node, 'range'): # Esprima
             # Ensure range is iterable (list/tuple)
             if isinstance(node.range, (list, tuple)):
                 start, end = node.range
                 return self.source_code[start:end]
        return ""

    def _create_finding(self, title: str, vuln_type: VulnerabilityType, severity: Severity, line: int, file_path: str, description: str) -> Finding:
        lines = self.source_code.split('\n')
        start = max(0, line - 2)
        end = min(len(lines), line + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        return Finding(
            vulnerability_type=vuln_type,
            severity=severity,
            title=title,
            description=description,
            location=Location(
                file_path=file_path,
                line_start=line,
                line_end=line,
                code_snippet=code_snippet
            ),
            ast_score=0.8,
            context_score=0.8,
            exploit_score=0.7
        )
