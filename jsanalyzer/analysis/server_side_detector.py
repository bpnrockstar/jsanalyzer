import logging
import re
from typing import List, Any, Dict, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine

logger = logging.getLogger(__name__)

class ServerSideVulnerabilityDetector:
    """
    Unified detector for Server-Side vulnerabilities using InverseTaintEngine.
    
    Covers:
    1. SQL Injection
    2. NoSQL Injection
    3. Path Traversal
    4. HTTP Header Injection
    5. Insecure Deserialization
    6. XXE
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.taint_engine = InverseTaintEngine()
        self.source_code: str = ""
        
        self.category_map = {
            'sql_injection': {
                'title': 'SQL Injection',
                'severity': Severity.CRITICAL,
                'vuln_type': VulnerabilityType.SQL_INJECTION
            },
            'nosql_injection': {
                'title': 'NoSQL Injection',
                'severity': Severity.HIGH,
                'vuln_type': VulnerabilityType.NOSQL_INJECTION
            },
            'path_traversal': {
                'title': 'Path Traversal',
                'severity': Severity.HIGH,
                'vuln_type': VulnerabilityType.PATH_TRAVERSAL
            },
            'header_injection': {
                'title': 'HTTP Header Injection',
                'severity': Severity.MEDIUM,
                'vuln_type': VulnerabilityType.HEADER_INJECTION
            },
            'deserialization': {
                'title': 'Insecure Deserialization',
                'severity': Severity.CRITICAL,
                'vuln_type': VulnerabilityType.INSECURE_DESERIALIZATION
            },
            'xxe': {
                'title': 'XML External Entity (XXE)',
                'severity': Severity.CRITICAL,
                'vuln_type': VulnerabilityType.XXE
            },
            'ldap_injection': {
                'title': 'LDAP Injection',
                'severity': Severity.HIGH,
                'vuln_type': VulnerabilityType.LDAP_INJECTION
            },
            'xpath_injection': {
                'title': 'XPath Injection',
                'severity': Severity.HIGH,
                'vuln_type': VulnerabilityType.XPATH_INJECTION
            },
            'sandbox_escape': {
                'title': 'Sandbox Escape',
                'severity': Severity.CRITICAL,
                'vuln_type': VulnerabilityType.SANDBOX_ESCAPE
            },
            'command_injection': {
                'title': 'OS Command Injection',
                'severity': Severity.CRITICAL,
                'vuln_type': VulnerabilityType.COMMAND_INJECTION
            }
        }
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect server-side vulnerabilities using taint analysis."""
        self.source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', None) or getattr(parsed_file, 'url', 'unknown')
        findings: List[Finding] = []
        
        # Use simple check if AST is missing
        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        if not ast:
            return findings
            
        # Run taint analysis using shared AST (InverseTaintEngine)
        flows = self.taint_engine.analyze(parsed_file)
        
        # Target sink categories
        target_categories = list(self.category_map.keys())
        
        # Filter flows
        vuln_flows = [f for f in flows if f.sink.category in target_categories]
        
        # Filter flows
        vuln_flows = [f for f in flows if f.sink.category in target_categories]
        
        logger.debug(f"Found {len(vuln_flows)} potential server-side flows")
        
        for flow in vuln_flows:
            finding = self._create_finding_from_flow(flow, file_path)
            findings.append(finding)
        
        return findings

    def _create_finding_from_flow(self, flow: Any, file_path: str) -> Finding:
        """Create finding from taint flow."""
        lines = self.source_code.split('\n')
        line_no = flow.sink.line
        start = max(0, line_no - 2)
        end = min(len(lines), line_no + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        category = flow.sink.category
        sink_name = flow.sink.name
        source_name = flow.source.name
        desc = flow.sink.description
        
        metadata = self.category_map.get(category, {
            'title': 'Server-Side Vulnerability',
            'severity': Severity.HIGH,
            'vuln_type': VulnerabilityType.OTHER
        })
        
        title_prefix = metadata['title']
        severity = metadata['severity']
        vuln_type = metadata['vuln_type']
        
        description = f"""
**{title_prefix}** vulnerability detected.

**Sink:** `{sink_name}`
**Source:** `{source_name}` (User Input)
**Risk:** {desc}

User-controlled input flows into a sensitive server-side operation without validation.
        """.strip()
        
        finding = Finding(
            vulnerability_type=vuln_type,
            severity=severity,
            title=f"{title_prefix}: {source_name} → {sink_name}",
            description=description,
            location=Location(
                file_path=file_path,
                line_start=line_no,
                line_end=line_no,
                code_snippet=code_snippet
            ),
            ast_score=0.9,
            context_score=0.85,
            exploit_score=0.95,
            remediation=self._get_remediation(category, sink_name)
        )
        
        finding.add_gate_result(GateResult(
            gate_name="Taint Analysis",
            passed=True,
            score=0.95,
            details=f"Verified flow from {source_name} to {sink_name}"
        ))
        
        return finding

    def _get_remediation(self, category: str, sink: str) -> str:
        """Get specific remediation advice."""
        if category == 'sql_injection':
            return """
**Remediation:**
1. **Use Parameterized Queries**: Never concatenate user input into SQL strings.
   ```javascript
   // Safe
   db.query('SELECT * FROM users WHERE id = ?', [id]);
   ```
2. **Use ORM Features**: Use built-in protection from Sequelize/TypeORM.
3. **Validate Input**: Ensure input matches expected types (e.g. integer).
            """.strip()
        elif category == 'nosql_injection':
            return """
**Remediation:**
1. **Sanitize Input**: Use `mongo-sanitize` to remove `$` operators.
2. **Validate Input Types**: Ensure input is a string, not an object.
3. **Use Explicit Queries**: Avoid passing `req.body` directly to `find()`.
            """.strip()
        elif category == 'path_traversal':
            return """
**Remediation:**
1. **Validate Paths**: Ensure resolved path starts with expected directory.
2. **Sanitize Filenames**: Remove `..`, `/`, and `\` characters.
3. **Use Safe IDs**: Map indirect IDs (DB keys) to filenames instead of using user input.
            """.strip()
        elif category in ('deserialization', 'xxe'):
            return """
**Remediation:**
1. **Avoid Unsafe Serialization**: Use `JSON.parse` instead of `node-serialize`.
2. **Disable External Entities**: Use `noent: false` for XML parsers.
3. **Validate Input**: Check input against strict schema before processing.
            """.strip()
        elif category == 'command_injection':
            return """
**Remediation:**
1. **Avoid exec()**: Use `child_process.execFile` or `spawn` which do not spawn a shell by default.
2. **Input Validation**: Strictly validate arguments against an allowlist (e.g. `^[a-zA-Z0-9]+$`).
3. **Use APIs**: Use language-specific APIs (e.g. `fs.mkdir`) instead of `exec('mkdir')`.
            """.strip()
            
        return "**Remediation**: Validate and sanitize all user input before passing to sensitive functions."
