
import logging
from typing import List, Any, Dict, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine

logger = logging.getLogger(__name__)

class TemplateInjectionDetector:
    """
    Detects Template Injection (SSTI) and Client-Side Template Injection (CSTI).
    Also detects framework-specific XSS sinks (React/Angular/Vue).
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.taint_engine = InverseTaintEngine()
        self.source_code: str = ""
        
        # Categories to flag
        self.target_categories = {
            'template_injection',    # EJS, Pug, Lodash
            'sanitizer_bypass',      # Angular bypassSecurityTrust*
            'xss'                    # React dangerouslySetInnerHTML, Vue v-html
        }
        
        # Sinks specific to this detector (to avoid overlap with Generic DOM XSS if desired, 
        # but overlap is acceptable as long as we catch it)
        # We will filter for framework sinks specifically in the reporting phase
        self.framework_sinks = {
            'dangerouslySetInnerHTML',
            'bypassSecurityTrustHtml',
            'bypassSecurityTrustScript',
            'v-html',
            'render', 
            'compile'
        }

    def detect(self, parsed_file: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect template injection vulnerabilities."""
        # Handle ParsedFile or content string
        ast = None
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            if hasattr(parsed_file, 'file_path'):
                file_path = parsed_file.file_path
            # Reuse parsed object
            if hasattr(parsed_file, 'ast') and parsed_file.ast:
                ast = parsed_file.ast
            else:
                ast = self.parser.parse(self.source_code)
        else:
            self.source_code = str(parsed_file)
            ast = self.parser.parse(self.source_code)
        
        findings: List[Finding] = []
        
        # 1. Run taint analysis
        # (This handles implicit flows if taint engine supports it)
        try:
            flows = self.taint_engine.analyze(parsed_file)
            for flow in flows:
                if flow.sink.category in self.target_categories:
                    # Check if it's a template/framework sink
                    is_framework = any(s in flow.sink.name for s in self.framework_sinks)
                    is_template_cat = flow.sink.category == 'template_injection'
                    
                    if is_framework or is_template_cat:
                        finding = self._create_finding(flow, file_path)
                        findings.append(finding)
        except Exception as e:
            # Fallback if taint check fails
            pass
            
        # 2. Manual AST check for Direct Calls (Dead code / Simple usage)
        if ast:
            candidates = self._find_direct_template_calls(ast)
            for candidate in candidates:
                # Deduplicate: check if we already have this line
                if not any(f.location and f.location.line_start == candidate['line'] for f in findings):
                    findings.append(self._create_direct_finding(candidate, file_path))
        
        return findings

    def _find_direct_template_calls(self, ast: Any) -> List[Dict]:
        """Find direct calls to template engines like _.template()."""
        candidates = []
        
        if hasattr(ast, 'root_node'):
            ast = ast.root_node
            
        def visitor(node):
            if not node: return
            
            node_type = None
            if hasattr(node, 'type'):
                val = node.type
                node_type = val() if callable(val) else val
            elif isinstance(node, dict) and 'type' in node:
                node_type = node['type']
                
            if node_type == 'call_expression' or node_type == 'CallExpression':
                self._check_call_expression(node, candidates)
                
            children = []
            if hasattr(node, 'children'):
                val = node.children
                children = val() if callable(val) else val
            elif isinstance(node, list):
                children = node
            elif isinstance(node, dict):
                for k,v in node.items():
                    if isinstance(v, (list, dict)): children.append(v)
            
            if isinstance(children, list):
                for child in children:
                    visitor(child)
            elif isinstance(children, dict):
                visitor(children)
                
        visitor(ast)
        return candidates

    def _check_call_expression(self, node: Any, candidates: List[Dict]):
        text = self._get_source(node)
        if not text: return
        
        # Check specific template sinks
        sinks = [
            '_.template(', 'ejs.render(', 'Handlebars.compile(', 
            'Mustache.render(', 'pug.render(', 'jade.render('
        ]
        
        if any(sink in text for sink in sinks):
             candidates.append({
                 'line': getattr(node, 'start_point', (0,0))[0] + 1,
                 'code': text,
                 'sink': text.split('(')[0]
             })

    def _get_source(self, node: Any) -> str:
        if hasattr(node, 'text'):
            val = node.text
            if callable(val): val = val()
            if isinstance(val, bytes): return val.decode('utf-8', errors='replace')
            return str(val)
        if hasattr(node, 'start_byte') and hasattr(node, 'end_byte') and self.source_code:
            try: return self.source_code[node.start_byte:node.end_byte]
            except: pass
        if isinstance(node, dict) and 'range' in node and self.source_code:
            start, end = node['range']
            return self.source_code[start:end]
        return ""
        
    def _create_direct_finding(self, candidate, file_path):
        return Finding(
            vulnerability_type=VulnerabilityType.TEMPLATE_INJECTION,
            title=f"Template Injection: {candidate['sink']}",
            description=f"Direct call to template engine detected: `{candidate['sink']}`.\n\nCode:\n```javascript\n{candidate['code']}\n```",
            severity=Severity.HIGH,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate['line'],
                line_end=candidate['line'],
                code_snippet=candidate['code']
            ),
            remediation="Ensure template inputs are sanitized.",
            ast_score=0.8,
            context_score=0.8
        )

    def _create_finding(self, flow: Any, file_path: str) -> Finding:
        """Create finding from taint flow."""
        lines = self.source_code.split('\n')
        line_no = flow.sink.line
        start = max(0, line_no - 2)
        end = min(len(lines), line_no + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        sink_name = flow.sink.name
        source_name = flow.source.name
        
        title = f"Template Injection: {source_name} → {sink_name}"
        vuln_type = VulnerabilityType.TEMPLATE_INJECTION
        
        # Adjust title/type for specific frameworks
        if 'dangerouslySetInnerHTML' in sink_name:
            title = f"React XSS: {source_name} → dangerouslySetInnerHTML"
            vuln_type = VulnerabilityType.DOM_XSS
        elif 'bypassSecurityTrust' in sink_name:
            title = f"Angular XSS: {source_name} → {sink_name}"
            vuln_type = VulnerabilityType.DOM_XSS
        elif 'v-html' in sink_name:
            title = f"Vue XSS: {source_name} → v-html"
            vuln_type = VulnerabilityType.DOM_XSS
            
        description = f"""
**{title}** detected.

**Source:** `{source_name}`
**Sink:** `{sink_name}`

User input flows into a template engine or framework sink without validation.
This can lead to Cross-Site Scripting (XSS) or Remote Code Execution (RCE).
        """.strip()
        
        finding = Finding(
            vulnerability_type=vuln_type,
            severity=Severity.HIGH,
            title=title,
            description=description,
            location=Location(
                file_path=file_path,
                line_start=line_no,
                line_end=line_no,
                code_snippet=code_snippet
            ),
            ast_score=0.9,
            context_score=0.9,
            exploit_score=0.9,
            remediation="Ensure user input is sanitized or use safe-by-default binding methods (e.g. {var} in React, {{var}} in Vue/Angular)."
        )
        
        finding.add_gate_result(GateResult(
            gate_name="Taint Analysis",
            passed=True,
            score=0.95,
            details=f"Flow verified to {sink_name}"
        ))
        
        return finding
