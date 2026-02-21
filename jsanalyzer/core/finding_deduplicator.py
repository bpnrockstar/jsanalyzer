"""
Finding deduplication using content-hash fingerprinting.
Prevents duplicate findings across multiple scans.
"""

import hashlib
import json
import logging
from typing import List, Dict, Set, Optional
from dataclasses import dataclass, asdict
from pathlib import Path

from jsanalyzer.core.finding import Finding

logger = logging.getLogger(__name__)


@dataclass
class FindingFingerprint:
    """Fingerprint for finding deduplication."""
    hash: str
    finding_id: str
    vulnerability_type: str
    file_path: str
    line_start: int
    
    def to_dict(self) -> Dict:
        return asdict(self)


class FindingDeduplicator:
    """
    Deduplicates findings using content-based fingerprinting.
    
    Fingerprint algorithm:
    - hash(vulnerability_type + normalized_code_snippet + sink_pattern)
    - Ignores line numbers, variable names (for minified code)
    - Focuses on structural vulnerability pattern
    
    Features:
    - In-memory deduplication for current scan
    - Persistent storage for cross-scan deduplication
    - Similarity detection for near-duplicates
    """
    
    def __init__(self, persistence_file: Optional[Path] = None):
        """
        Initialize deduplicator.
        
        Args:
            persistence_file: File to store fingerprints across scans
        """
        self.persistence_file = persistence_file
        
        # In-memory cache
        self.seen_fingerprints: Set[str] = set()
        self.fingerprint_map: Dict[str, FindingFingerprint] = {}
        
        # Load persisted fingerprints
        if persistence_file and persistence_file.exists():
            self._load_fingerprints()
    
    def _normalize_code(self, code: str) -> str:
        """
        Normalize code snippet for fingerprinting.
        Removes variable names, whitespace variations.
        """
        import re
        
        # Remove all whitespace
        normalized = re.sub(r'\s+', ' ', code)
        
        # Replace single-letter variable names (minified code)
        normalized = re.sub(r'\b[a-z]\b', 'VAR', normalized)
        
        # Replace numeric literals
        normalized = re.sub(r'\b\d+\b', 'NUM', normalized)
        
        # Replace string literals
        normalized = re.sub(r'"[^"]*"', 'STR', normalized)
        normalized = re.sub(r"'[^']*'", 'STR', normalized)
        
        return normalized.strip()
    
    def _generate_fingerprint(self, finding: Finding) -> str:
        """
        Generate content-based fingerprint for finding.
        
        Fingerprint components:
        1. Vulnerability type
        2. Normalized code snippet
        3. Sink/source patterns (if available)
        4. File basename (not full path for minified files)
        """
        components = []
        
        # Component 1: Vulnerability type
        components.append(finding.vulnerability_type.value)
        
        # Component 2: Normalized code
        if finding.location and finding.location.code_snippet:
            normalized_code = self._normalize_code(finding.location.code_snippet)
            components.append(normalized_code)
        
        # Component 3: Sink pattern from metadata
        if finding.metadata:
            sink = finding.metadata.get('sink_name', '')
            source = finding.metadata.get('source_name', '')
            if sink:
                components.append(sink)
            if source:
                components.append(source)
        
        # Component 4: File basename
        if finding.location and finding.location.file_path:
            file_base = Path(finding.location.file_path).name
            components.append(file_base)
        
        # Generate hash
        fingerprint_string = '|'.join(components)
        hash_value = hashlib.sha256(fingerprint_string.encode()).hexdigest()
        
        return hash_value
    
    def deduplicate(
        self,
        findings: List[Finding],
        mark_duplicates: bool = True
    ) -> List[Finding]:
        """
        Deduplicate findings based on content fingerprint.
        
        Args:
            findings: List of findings to deduplicate
            mark_duplicates: If True, mark duplicates in metadata instead of removing
            
        Returns:
            Deduplicated findings list
        """
        unique_findings = []
        duplicate_count = 0
        
        for finding in findings:
            fingerprint = self._generate_fingerprint(finding)
            
            if fingerprint in self.seen_fingerprints:
                # Duplicate found
                duplicate_count += 1
                
                if mark_duplicates:
                    # Keep but mark as duplicate
                    finding.metadata['is_duplicate'] = True
                    finding.metadata['duplicate_of'] = self.fingerprint_map[fingerprint].finding_id
                    unique_findings.append(finding)
                # else: skip entirely
            else:
                # New finding
                self.seen_fingerprints.add(fingerprint)
                self.fingerprint_map[fingerprint] = FindingFingerprint(
                    hash=fingerprint,
                    finding_id=finding.id,
                    vulnerability_type=finding.vulnerability_type.value,
                    file_path=finding.location.file_path if finding.location else "",
                    line_start=finding.location.line_start if finding.location else 0
                )
                unique_findings.append(finding)
        
        logger.info(
            f"Deduplication: {len(unique_findings)}/{len(findings)} unique "
            f"({duplicate_count} duplicates {'marked' if mark_duplicates else 'removed'})"
        )
        
        return unique_findings
    
    def is_duplicate(self, finding: Finding) -> bool:
        """Check if finding is a duplicate."""
        fingerprint = self._generate_fingerprint(finding)
        return fingerprint in self.seen_fingerprints
    
    def get_similar_findings(
        self,
        finding: Finding,
        findings_list: List[Finding],
        similarity_threshold: float = 0.85
    ) -> List[Finding]:
        """
        Find similar findings using fuzzy matching.
        Uses Jaccard similarity on normalized tokens.
        
        Args:
            finding: Finding to compare
            findings_list: List of findings to search
            similarity_threshold: Minimum similarity (0.0 - 1.0)
            
        Returns:
            List of similar findings
        """
        similar = []
        
        # Get tokens from finding
        if not finding.location or not finding.location.code_snippet:
            return similar
        
        tokens_a = set(self._normalize_code(finding.location.code_snippet).split())
        
        for other in findings_list:
            if not other.location or not other.location.code_snippet:
                continue
            
            # Skip if different vulnerability type
            if finding.vulnerability_type != other.vulnerability_type:
                continue
            
            # Calculate Jaccard similarity
            tokens_b = set(self._normalize_code(other.location.code_snippet).split())
            
            intersection = len(tokens_a & tokens_b)
            union = len(tokens_a | tokens_b)
            
            if union == 0:
                continue
            
            similarity = intersection / union
            
            if similarity >= similarity_threshold:
                similar.append(other)
        
        return similar
    
    def _load_fingerprints(self):
        """Load fingerprints from persistence file."""
        try:
            with open(self.persistence_file, 'r') as f:
                data = json.load(f)
            
            for fp_data in data:
                fp = FindingFingerprint(**fp_data)
                self.seen_fingerprints.add(fp.hash)
                self.fingerprint_map[fp.hash] = fp
            
            logger.info(f"Loaded {len(self.seen_fingerprints)} fingerprints from {self.persistence_file}")
        
        except Exception as e:
            logger.warning(f"Failed to load fingerprints: {e}")
    
    def save_fingerprints(self):
        """Save fingerprints to persistence file."""
        if not self.persistence_file:
            return
        
        try:
            # Convert to list of dicts
            data = [fp.to_dict() for fp in self.fingerprint_map.values()]
            
            # Save as JSON
            with open(self.persistence_file, 'w') as f:
                json.dump(data, f, indent=2)
            
            logger.info(f"Saved {len(data)} fingerprints to {self.persistence_file}")
        
        except Exception as e:
            logger.error(f"Failed to save fingerprints: {e}")
    
    def clear(self):
        """Clear all fingerprints."""
        self.seen_fingerprints.clear()
        self.fingerprint_map.clear()
        logger.info("Cleared fingerprint cache")
    
    def stats(self) -> Dict[str, int]:
        """Get deduplication statistics."""
        vuln_types: Dict[str, int] = {}
        
        for fp in self.fingerprint_map.values():
            vuln_types[fp.vulnerability_type] = vuln_types.get(fp.vulnerability_type, 0) + 1
        
        return {
            'total_fingerprints': len(self.seen_fingerprints),
            'by_vulnerability_type': vuln_types
        }


class CrossScanDeduplicator:
    """
    Deduplicates findings across multiple scans.
    Useful for CI/CD to only report new findings.
    """
    
    def __init__(self, baseline_file: Path):
        """
        Initialize cross-scan deduplicator.
        
        Args:
            baseline_file: Baseline findings file (JSON)
        """
        self.baseline_file = baseline_file
        self.baseline_fingerprints: Set[str] = set()
        self.deduplicator = FindingDeduplicator()
        
        # Load baseline
        if baseline_file.exists():
            self._load_baseline()
    
    def _load_baseline(self):
        """Load baseline findings."""
        try:
            with open(self.baseline_file, 'r') as f:
                baseline_data = json.load(f)
            
            # Generate fingerprints for baseline findings
            for finding_data in baseline_data:
                # Recreate Finding object (simplified)
                finding = Finding.from_dict(finding_data)
                fingerprint = self.deduplicator._generate_fingerprint(finding)
                self.baseline_fingerprints.add(fingerprint)
            
            logger.info(f"Loaded {len(self.baseline_fingerprints)} baseline fingerprints")
        
        except Exception as e:
            logger.warning(f"Failed to load baseline: {e}")
    
    def get_new_findings(self, findings: List[Finding]) -> List[Finding]:
        """
        Filter to only new findings not in baseline.
        
        Args:
            findings: Current scan findings
            
        Returns:
            Only new findings
        """
        new_findings = []
        
        for finding in findings:
            fingerprint = self.deduplicator._generate_fingerprint(finding)
            
            if fingerprint not in self.baseline_fingerprints:
                new_findings.append(finding)
            else:
                finding.metadata['in_baseline'] = True
        
        logger.info(f"New findings: {len(new_findings)}/{len(findings)}")
        return new_findings
    
    def save_as_baseline(self, findings: List[Finding]):
        """Save current findings as new baseline."""
        try:
            data = [finding.to_dict() for finding in findings]
            
            with open(self.baseline_file, 'w') as f:
                json.dump(data, f, indent=2)
            
            logger.info(f"Saved {len(findings)} findings as baseline")
        
        except Exception as e:
            logger.error(f"Failed to save baseline: {e}")
