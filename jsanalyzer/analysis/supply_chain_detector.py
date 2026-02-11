
import logging
import re
from typing import List, Any
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)

class SupplyChainDetector:
    """
    Detects Supply Chain risks and Dependency Confusion vulnerabilities.
    """
    
    PATTERNS = {
        'unsafe_install': {
            'patterns': [
                r'npm\.install\s*\(',
                r'yarn\.add\s*\(',
                r'child_process\.exec.*npm install',
                r'child_process\.exec.*yarn add',
            ],
            'title': 'Unsafe Package Installation',
            'severity': Severity.HIGH,
            'description': 'Execution of package installation commands with potentially user-controlled inputs.'
        },
        'suspicious_require': {
            'patterns': [
                r'require\s*\(\s*[\'"]left-pad[\'"]\s*\)', # Example of potentially hijacked/removed pkg
                r'require\s*\(\s*[\'"]event-stream[\'"]\s*\)', # Known compromised pkg history
                r'require\s*\(\s*[\'"]\./vendor/[a-zA-Z0-9_\-\.]+\.js[\'"]\s*\)', # Unknown vendor script
            ],
            'title': 'Suspicious Dependency Usage',
            'severity': Severity.MEDIUM,
            'description': 'Usage of known-compromised or suspicious legacy packages.'
        },
        'security_disabling': {
            'patterns': [
                r'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\'"]?0[\'"]?',
                r'strictSSL\s*:\s*false',
            ],
            'title': 'Security Controls Disabled',
            'severity': Severity.CRITICAL,
            'description': 'Disabling TLS/SSL verification allows Man-in-the-Middle attacks.'
        }
    }

    def detect(self, parsed_file: Any) -> List[Finding]:
        source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        file_path = getattr(parsed_file, 'file_path', 'unknown') or getattr(parsed_file, 'url', 'unknown')
        
        findings = []
        
        for category, config in self.PATTERNS.items():
            for pattern in config['patterns']:
                for match in re.finditer(pattern, source_code, re.IGNORECASE):
                    line_num = source_code[:match.start()].count('\n') + 1
                    
                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.CONFIGURATION,
                        title=config['title'],
                        description=config['description'] + f"\nPattern: `{pattern}`",
                        severity=config['severity'],
                        source_url=file_path,
                        location=Location(file_path, line_num, line_num, match.group(0))
                    ))
        
        return findings
