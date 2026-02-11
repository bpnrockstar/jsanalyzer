"""
Endpoint Detector.
Discovers API endpoints and developer comments.
"""

import logging
import re
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

class EndpointDetector:
    """
    Detects API endpoints and interesting comments.
    """
    
    # Regex for potential API paths
    # Matches strings starting with / and containing alphanumeric/dashes
    # Heuristic: must have at least one slash and reasonable chars
    PATH_REGEX = re.compile(r"['\"](\/(?:api\/|v[0-9]\/|user\/|admin\/|[a-z0-9_\-]+\/)[a-zA-Z0-9_\-\.\/]+)['\"]", re.IGNORECASE)
    
    # Comments regex
    COMMENT_REGEX = re.compile(r"(\/\/|\#|\/\*+)\s*(TODO|FIXME|HACK|XXX|NOTE|BUG)(:.+)?", re.IGNORECASE)

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            ast = source_code.ast
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
            ast = self.parser.parse(self.source_code)

        findings = []
        
        # 1. Regex Scan for Endpoints (faster/broader than AST for literals)
        # We can also walk AST Literals if we want context, but Regex is good for "Discovery"
        endpoints = self._find_endpoints_regex()
        
        for ep, line in endpoints:
            findings.append(Finding(
                vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                title=f"Discovered Endpoint: {ep}",
                description=f"Potential API endpoint found: `{ep}`",
                severity=Severity.INFO,
                source_url=file_path,
                location=Location(file_path=file_path, line_start=line, line_end=line, code_snippet=ep),
                metadata={"type": "endpoint", "path": ep}
            ))

        # 2. Comment Scan
        comments = self._find_comments_regex()
        for cmt, tag, content, line in comments:
            findings.append(Finding(
                vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                title=f"Developer Comment: {tag}",
                description=f"Interesting comment found: `{cmt}`",
                severity=Severity.INFO,
                source_url=file_path,
                location=Location(file_path=file_path, line_start=line, line_end=line, code_snippet=cmt),
                metadata={"type": "comment", "tag": tag, "content": content}
            ))
            
        return findings

    def _find_endpoints_regex(self) -> List[tuple]:
        """Find potential API paths via regex."""
        results = []
        lines = self.source_code.split('\n')
        for i, line in enumerate(lines):
            matches = self.PATH_REGEX.findall(line)
            for m in matches:
                # Filter out likely false positives (common files, css, etc unless looked interesting)
                if any(ext in m.lower() for ext in ['.png', '.jpg', '.css', '.svg', '.woff']):
                    continue
                results.append((m, i+1))
        return results

    def _find_comments_regex(self) -> List[tuple]:
        """Find TODO/FIXME comments."""
        results = []
        lines = self.source_code.split('\n')
        for i, line in enumerate(lines):
            match = self.COMMENT_REGEX.search(line)
            if match:
                full_match = match.group(0)
                tag = match.group(2)
                content = match.group(3) if match.lastindex >= 3 else ""
                results.append((full_match.strip(), tag, content.strip(), i+1))
        return results
