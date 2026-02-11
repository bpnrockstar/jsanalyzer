"""Vulnerability detector using pattern matching and AST analysis."""

import logging
from typing import List, Dict, Any
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.patterns import VulnerabilityPatterns

logger = logging.getLogger(__name__)


class Analyzer:
    """Analyzes JavaScript for vulnerabilities using patterns and AST."""
    
    SEVERITY_MAP = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
    VULN_TYPE_MAP = {
        "dom_xss": VulnerabilityType.DOM_XSS, "secrets": VulnerabilityType.HARDCODED_SECRET,
        "prototype_pollution": VulnerabilityType.PROTOTYPE_POLLUTION, "open_redirect": VulnerabilityType.OPEN_REDIRECT,
        "ssrf": VulnerabilityType.SSRF, "postmessage": VulnerabilityType.INSECURE_POSTMESSAGE
    }
    
    def __init__(self):
        self.patterns = VulnerabilityPatterns.get_all_patterns()
    
    def analyze(self, parsed_file: Any) -> List[Finding]:
        """
        Analyze a JavaScript file for vulnerabilities.
        
        Args:
            parsed_file: ParsedFile object containing content and AST
        """
        findings = []
        content = parsed_file.content
        url = parsed_file.url
        
        if not content:
            return findings
        
        lines = parsed_file.lines
        
        for pattern in self.patterns:
            for match in pattern.compiled.finditer(content):
                line_num = content[:match.start()].count('\n') + 1
                line_content = lines[line_num - 1] if line_num <= len(lines) else ""
                
                finding = Finding(
                    vulnerability_type=self.VULN_TYPE_MAP.get(pattern.category, VulnerabilityType.OTHER),
                    title=f"{pattern.name} detected",
                    description=pattern.description,
                    severity=self.SEVERITY_MAP.get(pattern.severity, Severity.MEDIUM),
                    source_url=url,
                    location=Location(
                        file_path=url, line_start=line_num, line_end=line_num,
                        column_start=match.start() - content.rfind('\n', 0, match.start()) - 1,
                        code_snippet=line_content[:200]
                    ),
                    ast_score=0.8,  # Pattern matched
                    metadata={"pattern_name": pattern.name, "match": match.group()}
                )
                findings.append(finding)
        
        logger.debug(f"Found {len(findings)} potential vulnerabilities in {url}")
        return findings
