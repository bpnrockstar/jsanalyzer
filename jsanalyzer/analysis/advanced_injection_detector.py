
import logging
from typing import List, Any
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine
from jsanalyzer.core.parsed_file import ParsedFile

logger = logging.getLogger(__name__)

class AdvancedInjectionDetector:
    """
    Detects advanced injection vulnerabilities:
    1. Template Injection (Lodash, EJS)
    2. LDAP Injection
    3. XPath Injection
    4. Sandbox Escape (VM2)
    """
    
    def __init__(self):
        self.taint_engine = InverseTaintEngine()
        
    def detect(self, parsed_file: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect advanced injection vulnerabilities."""
        # Handle parsed_file or content string (though engine handles parsed_file best)
        # FIXED: Handle both ParsedFile and string input properly
        if not hasattr(parsed_file, 'ast'):
            # If passed string instead of ParsedFile, create proper ParsedFile
            from jsanalyzer.analysis.ast_parser import ASTParser
            parser = ASTParser()
            parsed_file = parser.parse(parsed_file)
        
        # Use taint engine to find flows
        flows = self.taint_engine.analyze(parsed_file)
        
        findings: List[Finding] = []
        for flow in flows:
            vtype = None
            title = flow.sink.description
            
            # Map sink category to VulnerabilityType
            if flow.sink.category == 'template_injection':
                vtype = VulnerabilityType.TEMPLATE_INJECTION
            elif flow.sink.category == 'ldap_injection':
                vtype = VulnerabilityType.LDAP_INJECTION
            elif flow.sink.category == 'xpath_injection':
                vtype = VulnerabilityType.XPATH_INJECTION
            elif flow.sink.category == 'sandbox_escape':
                vtype = VulnerabilityType.SANDBOX_ESCAPE
            
            if vtype:
                start_line = flow.sink.line
                code_snippet = ""
                if hasattr(parsed_file, 'content') and parsed_file.content:
                     lines = parsed_file.content.split('\n')
                     s = max(0, start_line - 2)
                     e = min(len(lines), start_line + 3)
                     code_snippet = '\n'.join(lines[s:e])
                
                findings.append(Finding(
                    vulnerability_type=vtype,
                    severity=Severity.HIGH,
                    title=title,
                    description=f"Found {title}. User input from `{flow.source.name}` flows into `{flow.sink.name}`.",
                    location=Location(
                        file_path=file_path,
                        line_start=start_line,
                        line_end=start_line,
                        code_snippet=code_snippet
                    ),
                    ast_score=0.9,
                    context_score=0.9,
                    exploit_score=0.9
                ))
                
        # Check for Sandbox Escape sinks (VM2) directly - usage is dangerous
        for sink in self.taint_engine.sinks:
            if sink.category == 'sandbox_escape':
                 start_line = sink.line
                 code_snippet = ""
                 if hasattr(parsed_file, 'content') and parsed_file.content:
                     lines = parsed_file.content.split('\n')
                     s = max(0, start_line - 2)
                     e = min(len(lines), start_line + 3)
                     code_snippet = '\n'.join(lines[s:e])
                     
                 findings.append(Finding(
                    vulnerability_type=VulnerabilityType.SANDBOX_ESCAPE,
                    severity=Severity.HIGH,
                    title=sink.description,
                    description=f"Found usage of dangerous sandbox `{sink.name}`. VM2 is known to be insecure.",
                    location=Location(
                        file_path=file_path,
                        line_start=start_line,
                        line_end=start_line,
                        code_snippet=code_snippet
                    ),
                    ast_score=0.9,
                    context_score=0.9,
                    exploit_score=0.9
                ))

        return findings
