
import logging
from typing import List, Any
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine
from jsanalyzer.analysis.taint_engine import TaintType
from jsanalyzer.analysis.ast_parser import ASTParser
from jsanalyzer.core.parsed_file import ParsedFile

logger = logging.getLogger(__name__)

class ZipSlipDetector:
    """
    Detects Zip Slip vulnerabilities (Arbitrary File Write via Archive Extraction).
    
    Pattern:
    - Source: Archive entry path (entry.path, zipEntry.name)
    - Sink: File System Write (fs.createWriteStream, fs.writeFile)
    - Missing Sanitization: Path traversal checks
    """
    
    def __init__(self):
        self.taint_engine = InverseTaintEngine()
        
    def detect(self, parsed_file: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect Zip Slip vulnerabilities."""
        # Handle parsed_file wrapping
        if not hasattr(parsed_file, 'ast'):
             # If passed string instead of ParsedFile, wrap it (caller responsibility usually)
             pass
        
        # Use taint engine to find flows
        flows = self.taint_engine.analyze(parsed_file)
        
        findings: List[Finding] = []
        
        # 1. Taint Analysis Findings
        for flow in flows:
            # Check if source is a Zip Entry and Sink is File System
            if flow.source.taint_type == TaintType.ZIP_ENTRY:
                # Sinks like fs.writeFile, fs.createWriteStream are 'path_traversal'
                if flow.sink.category == 'path_traversal':
                    
                    start_line = flow.sink.line
                    code_snippet = ""
                    if hasattr(parsed_file, 'content') and parsed_file.content:
                         lines = parsed_file.content.split('\n')
                         s = max(0, start_line - 2)
                         e = min(len(lines), start_line + 3)
                         code_snippet = '\n'.join(lines[s:e])
                    
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.ZIP_SLIP,
                        severity=Severity.HIGH,
                        title="Potential Zip Slip Vulnerability",
                        description=f"Found usage of archive entry path `{flow.source.name}` in file write operation `{flow.sink.name}`. "
                                    f"Ensure the path is validated to prevent directory traversal exploitation.",
                        location=Location(
                            file_path=file_path,
                            line_start=start_line,
                            line_end=start_line,
                            code_snippet=code_snippet
                        ),
                        ast_score=0.9,
                        context_score=0.9,
                        exploit_score=0.8
                    ))

        # 2. Manual AST Pattern (Direct Library Usage)
        # Detect: .pipe(unzip.Extract({ path: '.' }))
        if hasattr(parsed_file, 'ast') and parsed_file.ast:
             # Use generic parser logic or simple walk if available on ParsedFile
             ast_parser = ASTParser()
             for node in ast_parser.walk(parsed_file.ast):
                 if node.type in ('CallExpression', 'call_expression', 'NewExpression', 'new_expression'):
                     callee = ast_parser.get_callee_name(node)
                     # unzip.Extract, or Extract, or unzipper.Extract
                     if callee and any(x in callee for x in ['unzip.Extract', 'tar.extract', 'unzipper.Extract', 'Extract']):
                         # Check for insecure config? Usually just usage is risk 
                         # But specifically looking for extracts to '.' without visible sanitization
                         findings.append(Finding(
                             vulnerability_type=VulnerabilityType.ZIP_SLIP,
                             severity=Severity.MEDIUM,
                             title="Potential Zip Slip Vulnerability",
                             description="Found usage of `unzip.Extract` or similar. Ensure target paths are validated against Zip Slip attacks.",
                             location=Location(
                                 file_path=file_path,
                                 line_start=node.line,
                                 line_end=node.line,
                                 code_snippet="Extraction call detected"
                             ),
                             ast_score=0.8,
                             context_score=0.7,
                             exploit_score=0.7
                         ))

        return findings
