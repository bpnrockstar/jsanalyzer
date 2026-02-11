"""
Server-Side JavaScript Injection Detector.
Detects code injection in Node.js server environments.
"""

import logging
import re
from typing import List, Any, Dict, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine

logger = logging.getLogger(__name__)


# Extremely dangerous - direct code execution
CRITICAL_SINKS = [
    'eval',                    # Direct JavaScript execution
    'Function',                # Function constructor
    'vm.runInContext',         # Node.js VM
    'vm.runInNewContext',      # Node.js VM (sandboxed)
    'vm.runInThisContext',     # Node.js VM (current context)
    'vm.compileFunction',      # Compile and execute
    'child_process.exec',      # Shell command execution
    'child_process.execSync',
    'child_process.spawn',
    'child_process.spawnSync',
    'child_process.execFile',
    'execSync', 'exec', 'spawn', 'spawnSync',  # Destructured
    'require("child_process")',
]

# Template engines with code execution
TEMPLATE_SINKS = [
    'ejs.render',
    'pug.render', 'pug.renderFile',
    'jade.render', 'jade.renderFile',
    'handlebars.compile',
    'nunjucks.renderString',
    'mustache.render',
    'lodash.template', '_.template',
    'doT.template',
    'underscore.template',
]

# Dynamic require/import
DYNAMIC_LOAD_SINKS = [
    'require(',
    'import(',
    'require.resolve',
    '__non_webpack_require__',
]

# User input sources (server-side)
SERVER_INPUT_SOURCES = [
    'req.body', 'req.query', 'req.params', 'req.headers',
    'request.body', 'request.query', 'request.params',
    'ctx.request.body', 'ctx.query', 'ctx.params',
    'event.body', 'event.queryStringParameters',
    'args.', 'input.', 'payload.',  # GraphQL
]


@dataclass 
class SSJIPattern:
    """Server-Side JavaScript Injection pattern."""
    sink: str
    line: int
    source: Optional[str]
    severity: Severity
    sink_category: str


class ServerSideJSInjectionDetector:
    """
    Detects Server-Side JavaScript Injection (SSJI) vulnerabilities.
    
    Categories:
    1. Direct code execution (eval, Function, vm)
    2. Command injection (child_process)
    3. Template injection (EJS, Pug, etc.)
    4. Dynamic module loading (require with user input)
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.taint_engine = InverseTaintEngine()
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect SSJI vulnerabilities using taint analysis."""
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
        target_categories = [
            'command_injection',
            'code_execution',
            'template_injection',
            'module_loading'
        ]
        
        # Filter flows
        ssji_flows = [f for f in flows if f.sink.category in target_categories]
        
        logger.debug(f"Found {len(ssji_flows)} potential SSJI flows")
        
        for flow in ssji_flows:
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
        
        # Determine Severity and Title based on category
        severity = Severity.CRITICAL
        title_prefix = "Server-Side Injection"
        remediation_cat = "Code Execution"
        
        if category == 'command_injection':
            title_prefix = "OS Command Injection"
            remediation_cat = "Command Injection"
        elif category == 'code_execution':
            title_prefix = "Remote Code Execution"
            remediation_cat = "Code Execution"
        elif category == 'template_injection':
            title_prefix = "Server-Side Template Injection"
            remediation_cat = "SSTI"
            severity = Severity.HIGH
        elif category == 'module_loading':
            title_prefix = "Dynamic Module Loading"
            remediation_cat = "Dynamic Loading"
            severity = Severity.HIGH
            
        description = f"""
**{remediation_cat}** vulnerability detected.

**Sink:** `{sink_name}`
**Source:** `{source_name}` (User Input)
**Risk:** {desc}

User-controlled input flows into a sensitive server-side function, allowing potential Remote Code Execution (RCE).
        """.strip()
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.COMMAND_INJECTION,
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
            remediation=f"""
**Remediation:**

1. **Avoid using `{sink_name}` with user input.**
2. **Use safe alternatives:**
   - Instead of `exec()`, use `spawn()` with argument arrays.
   - Instead of `eval()`, use `JSON.parse()` or sandbox.
   - Using static imports instead of dynamic require.
3. **Validate and sanitize all inputs** against a strict allowlist.
            """.strip()
        )
        
        finding.add_gate_result(GateResult(
            gate_name="Taint Analysis",
            passed=True,
            score=0.95,
            details=f"Verified flow from {source_name} to {sink_name}"
        ))
        
        return finding
