"""Vulnerability detector using pattern matching and AST analysis."""

import logging
from typing import List, Dict, Any
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.patterns import VulnerabilityPatterns

logger = logging.getLogger(__name__)


import bisect
import re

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
        self.compiled_batches = []
        self._compile_patterns()
        
    def _compile_patterns(self):
        """Compile patterns into batched regexes for performance."""
        # Batch size to avoid regex group limits (safe limit ~50-80 depending on complexity)
        # Batching disabled as it proved slower than individual execution
        BATCH_SIZE = 1
        
        for i in range(0, len(self.patterns), BATCH_SIZE):
            batch = self.patterns[i:i + BATCH_SIZE]
            
            # Optimization for BATCH_SIZE=1: Compile directly without wrapper group
            # This prevents issues with backreferences (\1) in the original pattern
            # and avoids the overhead of named groups.
            if len(batch) == 1:
                pattern = batch[0]
                try:
                    compiled = re.compile(pattern.regex, re.IGNORECASE | re.MULTILINE | re.DOTALL)
                    self.compiled_batches.append((compiled, batch))
                except re.error as e:
                    logger.error(f"Failed to compile pattern '{pattern.name}': {e}")
                continue

            # Logic for BATCH_SIZE > 1 (if ever re-enabled)
            regex_parts = []
            
            for j, pattern in enumerate(batch):
                regex_parts.append(f"(?P<P{j}>{pattern.regex})")
            
            full_regex = "|".join(regex_parts)
            try:
                compiled = re.compile(full_regex, re.IGNORECASE | re.MULTILINE | re.DOTALL)
                self.compiled_batches.append((compiled, batch))
            except re.error as e:
                logger.error(f"Failed to compile regex batch {i//BATCH_SIZE}: {e}")
                # Fallback: compile individually
                for pattern in batch:
                    try:
                        self.compiled_batches.append((
                            re.compile(pattern.regex, re.IGNORECASE | re.MULTILINE | re.DOTALL),
                            [pattern]
                        ))
                    except re.error:
                        pass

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
        lines_count = len(lines)
        
        # Optimization: Precompute line offsets for O(log n) lookups
        # Only needed if line count > 1
        line_offsets = []
        if lines_count > 1:
            line_offsets = [0] + [m.start() + 1 for m in re.finditer(r'\n', content)]
            
        for compiled_re, batch_patterns in self.compiled_batches:
            for match in compiled_re.finditer(content):
                # Identify which pattern matched
                if len(batch_patterns) == 1:
                    pattern = batch_patterns[0]
                else:
                    group_name = match.lastgroup
                    if not group_name:
                        continue
                    pattern_idx = int(group_name[1:]) # P0 -> 0
                    pattern = batch_patterns[pattern_idx]
                
                # Optimized line number lookup
                start_idx = match.start()
                if lines_count <= 1:
                    line_num = 1
                else:
                    # Binary search
                    line_num = bisect.bisect_right(line_offsets, start_idx)
                
                # Validation
                line_content = lines[line_num - 1] if 0 < line_num <= lines_count else ""
                
                finding = Finding(
                    vulnerability_type=self.VULN_TYPE_MAP.get(pattern.category, VulnerabilityType.OTHER),
                    title=f"{pattern.name} detected",
                    description=pattern.description,
                    severity=self.SEVERITY_MAP.get(pattern.severity, Severity.MEDIUM),
                    source_url=url,
                    location=Location(
                        file_path=url, line_start=line_num, line_end=line_num,
                        column_start=start_idx - (line_offsets[line_num-1] if lines_count > 1 else 0),
                        code_snippet=line_content[:200]
                    ),
                    ast_score=0.8,  # Pattern matched
                    metadata={"pattern_name": pattern.name, "match": match.group()}
                )
                findings.append(finding)
        
        logger.debug(f"Found {len(findings)} potential vulnerabilities in {url}")
        return findings
