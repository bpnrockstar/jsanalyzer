"""
Finding Deduplication Engine.
Eliminates duplicate/near-duplicate findings to produce a clean report.

Strategy:
1. Exact dedup: same vuln type + same line range → keep highest confidence
2. Overlap dedup: same vuln type + overlapping line ranges → merge 
3. Semantic dedup: same sink + same source → keep highest confidence
"""

import logging
from typing import List, Dict, Tuple, Optional
from jsanalyzer.core.finding import Finding

logger = logging.getLogger(__name__)


class FindingDeduplicator:
    """
    Removes duplicate findings from scan results.
    
    Deduplication is critical because multiple detectors may flag
    the same vulnerability from different angles (e.g., DOM XSS 
    detected by both DOMXSSDetector and TaintEngine).
    """
    
    __slots__ = ('_seen_keys',)
    
    def __init__(self):
        self._seen_keys: Dict[str, Finding] = {}
    
    def deduplicate(self, findings: List[Finding]) -> List[Finding]:
        """
        Deduplicate a list of findings.
        
        Returns a new list with duplicates removed, keeping the 
        highest-confidence finding for each unique vulnerability.
        """
        if not findings:
            return findings
        
        original_count = len(findings)
        
        # Phase 1: Exact dedup (same type + same file + same line)
        deduped = self._exact_dedup(findings)
        
        # Phase 2: Overlap dedup (same type + overlapping lines)
        deduped = self._overlap_dedup(deduped)
        
        # Phase 3: Semantic dedup (same sink identifier in description)
        deduped = self._semantic_dedup(deduped)
        
        removed = original_count - len(deduped)
        if removed > 0:
            logger.info(f"Deduplication: {original_count} → {len(deduped)} findings ({removed} duplicates removed)")
        
        return deduped
    
    def _exact_dedup(self, findings: List[Finding]) -> List[Finding]:
        """Remove exact duplicates (same type + file + line)."""
        seen: Dict[str, Finding] = {}
        
        for f in findings:
            key = self._exact_key(f)
            existing = seen.get(key)
            
            if existing is None:
                seen[key] = f
            else:
                # Keep the finding with higher confidence
                if f.calculate_confidence() > existing.calculate_confidence():
                    seen[key] = f
        
        return list(seen.values())
    
    def _overlap_dedup(self, findings: List[Finding]) -> List[Finding]:
        """Remove findings with overlapping line ranges of the same type."""
        if len(findings) <= 1:
            return findings
        
        # Group by (vulnerability_type, file_path)
        groups: Dict[Tuple[str, str], List[Finding]] = {}
        for f in findings:
            file_path = f.location.file_path if f.location else ""
            key = (f.vulnerability_type.value, file_path)
            if key not in groups:
                groups[key] = []
            groups[key].append(f)
        
        result: List[Finding] = []
        for key, group in groups.items():
            if len(group) <= 1:
                result.extend(group)
                continue
            
            # Sort by line_start
            group.sort(key=lambda f: f.location.line_start if f.location else 0)
            
            merged: List[Finding] = [group[0]]
            for f in group[1:]:
                prev = merged[-1]
                
                # Check for overlap
                prev_end = prev.location.line_end if prev.location else 0
                curr_start = f.location.line_start if f.location else 0
                
                if curr_start <= prev_end + 2:  # Allow 2-line gap
                    # Overlapping — keep higher confidence
                    if f.calculate_confidence() > prev.calculate_confidence():
                        merged[-1] = f
                else:
                    merged.append(f)
            
            result.extend(merged)
        
        return result
    
    def _semantic_dedup(self, findings: List[Finding]) -> List[Finding]:
        """Remove semantically duplicate findings (same vulnerability, different detectors)."""
        if len(findings) <= 1:
            return findings
        
        seen_semantics: Dict[str, Finding] = {}
        result: List[Finding] = []
        
        for f in findings:
            sem_key = self._semantic_key(f)
            if sem_key is None:
                result.append(f)
                continue
            
            existing = seen_semantics.get(sem_key)
            if existing is None:
                seen_semantics[sem_key] = f
            else:
                # Keep higher confidence
                if f.calculate_confidence() > existing.calculate_confidence():
                    seen_semantics[sem_key] = f
        
        result.extend(seen_semantics.values())
        return result
    
    def _exact_key(self, f: Finding) -> str:
        """Generate a key for exact deduplication."""
        file_path = f.location.file_path if f.location else ""
        line_start = f.location.line_start if f.location else 0
        return f"{f.vulnerability_type.value}:{file_path}:{line_start}"
    
    def _semantic_key(self, f: Finding) -> Optional[str]:
        """Generate a semantic key based on the vulnerability's core identity."""
        metadata = f.metadata or {}
        
        # Use vuln_subtype + identifying detail if available
        subtype = metadata.get('vuln_subtype', '')
        sink = metadata.get('sink', '')
        source = metadata.get('source', '')
        
        if subtype:
            file_path = f.location.file_path if f.location else ""
            return f"{f.vulnerability_type.value}:{subtype}:{sink}:{source}:{file_path}"
        
        return None
