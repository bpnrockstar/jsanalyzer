
import logging
import re
from typing import List, Any
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)

@dataclass
class HighRecallCandidate:
    pattern_type: str
    line: int
    code: str
    variable_name: str
    severity: str

class HighRecallServerSideDetector:
    """
    Regex-based detector for Server-Side vulnerabilities to ensure HIGH RECALL.
    Bypasses Taint Analysis to catch all potentially dangerous sink usage.
    """
    
    PATTERNS = {
        # Command Injection
        'command_injection': {
            'patterns': [
                r'(?:child_process\.)?exec\s*\(\s*[^"\']',
                r'(?:child_process\.)?execSync\s*\(\s*[^"\']',
                r'(?:child_process\.)?spawn\s*\(\s*[^"\']',
                r'(?:child_process\.)?execFile\s*\(\s*[^"\']',
                r'docker\.run\s*\(',
                r'kubectl\.apply\s*\(',
                r'ansible\.run\s*\(',
                r'system\s*\(\s*[^"\']',
            ],
            'vuln_type': VulnerabilityType.COMMAND_INJECTION,
            'title': 'Potential Command Injection',
            'severity': Severity.HIGH
        },
        
        # Path Traversal
        'path_traversal': {
            'patterns': [
                r'(?:fs\.)?readFile(?:Sync)?\s*\(\s*[^"\']',
                r'(?:fs\.)?createReadStream\s*\(\s*[^"\']',
                r'(?:fs\.)?writeFile(?:Sync)?\s*\(\s*[^"\']',
                r'res\.sendFile\s*\(\s*[^"\']',
                r'path\.join\s*\([^)]*,',
                r'zip\.extractAllTo\s*\(',
                r'tar\.extract\s*\(',
            ],
            'vuln_type': VulnerabilityType.PATH_TRAVERSAL,
            'title': 'Potential Path Traversal',
            'severity': Severity.HIGH
        },
        
        # Insecure Deserialization
        'deserialization': {
            'patterns': [
                r'JSON\.parse\s*\(\s*[^"\']',
                r'yaml\.load\s*\(\s*[^"\']',
                r'serialize-javascript',
                r'msgpack\.decode\s*\(',
                r'protobuf\.load\s*\(',
                r'deserialize\s*\(',
                r'Buffer\.from\s*\([^,]+,\s*["\']base64["\']\)',
            ],
            'vuln_type': VulnerabilityType.INSECURE_DESERIALIZATION,
            'title': 'Potential Insecure Deserialization',
            'severity': Severity.MEDIUM
        }
    }

    def __init__(self):
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        self.source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', 'unknown') or getattr(parsed_file, 'url', 'unknown')
        
        findings = []
        
        # Skip minified/test files logic can be loose here for maximum recall
        
        lines = self.source_code.split('\n')
        seen_lines = set()
        
        for category, config in self.PATTERNS.items():
            for pattern in config['patterns']:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    
                    if line_num in seen_lines:
                        continue
                    seen_lines.add(line_num)
                    
                    # Context check: ignore if it looks like a literal (simple check)
                    match_str = match.group(0)
                    rest_of_line = self.source_code[match.end():match.end()+50]
                    full_match = match_str + rest_of_line
                    
                    # Very basic check: if immediately followed by quote, skip (literal)
                    # The regex [^"\'] handles most, but let's be safe
                    
                    finding = Finding(
                        vulnerability_type=config['vuln_type'],
                        title=f"{config['title']} (Regex Match)",
                        description=f"Potential {category} detected via regex pattern match.\nPattern: `{pattern}`",
                        severity=config['severity'],
                        source_url=file_path,
                        location=Location(file_path, line_num, line_num, match_str),
                        metadata={'detection_method': 'regex_high_recall'}
                    )
                    findings.append(finding)
        
        return findings
