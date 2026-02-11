"""
Finding Deduplicator for JSAnalyzer.
Tracks findings across multiple scans to identify new vs. previously seen vulnerabilities.
"""

import hashlib
import json
import logging
from typing import List, Dict, Optional
from pathlib import Path
from datetime import datetime

from jsanalyzer.core.finding import Finding

logger = logging.getLogger(__name__)


class FindingDeduplicator:
    """Deduplicates findings across multiple scan runs."""

    def __init__(self, db_path: str = ".jsanalyzer/findings.db"):
        """
        Initialize deduplicator.

        Args:
            db_path: Path to findings database file
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.seen_findings: Dict[str, Dict] = {}
        self._load_db()

    def _load_db(self):
        """Load finding database from disk."""
        if self.db_path.exists():
            try:
                with open(self.db_path, 'r', encoding='utf-8') as f:
                    self.seen_findings = json.load(f)
                logger.debug(f"Loaded {len(self.seen_findings)} findings from database")
            except Exception as e:
                logger.warning(f"Failed to load findings database: {e}")
                self.seen_findings = {}
        else:
            self.seen_findings = {}
            logger.debug("Creating new findings database")

    def _save_db(self):
        """Persist finding database to disk."""
        try:
            with open(self.db_path, 'w', encoding='utf-8') as f:
                json.dump(self.seen_findings, f, indent=2)
            logger.debug(f"Saved {len(self.seen_findings)} findings to database")
        except Exception as e:
            logger.error(f"Failed to save findings database: {e}")

    def deduplicate(self, findings: List[Finding]) -> List[Finding]:
        """
        Remove duplicates and mark findings as seen/new.

        Args:
            findings: List of findings to deduplicate

        Returns:
            List of findings with deduplication metadata added
        """
        deduplicated_findings = []
        new_count = 0
        duplicate_count = 0

        for finding in findings:
            key = self._generate_key(finding)

            if key not in self.seen_findings:
                # NEW finding
                finding.metadata['is_duplicate'] = False
                finding.metadata['first_seen'] = finding.detected_at.isoformat() if finding.detected_at else datetime.now().isoformat()
                finding.metadata['seen_count'] = 1
                deduplicated_findings.append(finding)
                new_count += 1

                # Record it in database
                self.seen_findings[key] = {
                    'first_seen': finding.metadata['first_seen'],
                    'count': 1,
                    'last_seen': finding.metadata['first_seen'],
                    'vulnerability_type': finding.vulnerability_type.value,
                    'severity': finding.severity.value,
                    'file_path': finding.location.file_path if finding.location else 'unknown',
                    'line': finding.location.line_start if finding.location else 0
                }
            else:
                # DUPLICATE - update counter
                self.seen_findings[key]['count'] += 1
                self.seen_findings[key]['last_seen'] = finding.detected_at.isoformat() if finding.detected_at else datetime.now().isoformat()

                finding.metadata['is_duplicate'] = True
                finding.metadata['first_seen'] = self.seen_findings[key]['first_seen']
                finding.metadata['seen_count'] = self.seen_findings[key]['count']
                duplicate_count += 1

                # Still include it but mark it
                deduplicated_findings.append(finding)

        # Save updated database
        self._save_db()

        logger.info(f"Deduplication: {new_count} new, {duplicate_count} duplicates")

        return deduplicated_findings

    def _generate_key(self, finding: Finding) -> str:
        """
        Generate unique fingerprint for finding using VALUE-BASED deduplication.

        Strategy:
        - Secrets: hash by actual secret value (not line number)
        - Taint flows: hash by source->sink pair (not position)
        - Fallback: cluster by line proximity (100-line buckets)

        Args:
            finding: Finding to generate key for

        Returns:
            16-character hex string fingerprint
        """
        vuln_type = finding.vulnerability_type.value
        file_path = finding.location.file_path if finding.location else "unknown"

        # For secrets: hash by actual secret value (try multiple possible keys)
        if vuln_type == 'hardcoded_secret':
            secret_value = (
                finding.metadata.get('secret_value', '') or
                finding.metadata.get('masked_value', '') or
                finding.metadata.get('value', '') or
                finding.metadata.get('match', '')
            )
            if secret_value:
                raw = f"{vuln_type}|{file_path}|{secret_value}"
                return hashlib.sha256(raw.encode()).hexdigest()[:16]
            # Fallback: use key_name + secret_type as proxy for uniqueness
            key_name = finding.metadata.get('key_name', '')
            secret_type = finding.metadata.get('secret_type', '')
            if key_name or secret_type:
                raw = f"{vuln_type}|{file_path}|{key_name}|{secret_type}"
                return hashlib.sha256(raw.encode()).hexdigest()[:16]

        # For taint flows: hash by source->sink pair (not line)
        source = finding.metadata.get('source', '')
        sink = finding.metadata.get('sink', '')
        if source and sink:
            raw = f"{vuln_type}|{file_path}|{source}|{sink}"
            return hashlib.sha256(raw.encode()).hexdigest()[:16]

        # Fallback: cluster by line proximity (within 100-line window)
        line = finding.location.line_start if finding.location else 0
        line_bucket = line // 100  # Group by 100-line buckets
        snippet = (finding.location.code_snippet or "")[:50]
        raw = f"{vuln_type}|{file_path}|{line_bucket}|{snippet}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def deduplicate_within_scan(self, findings: List[Finding]) -> List[Finding]:
        """
        Deduplicate findings within a single scan (no database persistence).

        Groups findings by their value-based key and keeps the one with the
        highest confidence from each group.

        Args:
            findings: List of findings from the current scan

        Returns:
            Deduplicated list (highest confidence per group)
        """
        groups: Dict[str, List[Finding]] = {}

        for finding in findings:
            key = self._generate_key(finding)
            if key not in groups:
                groups[key] = []
            groups[key].append(finding)

        result = []
        for key, group in groups.items():
            # Pick the finding with highest confidence
            best = max(group, key=lambda f: getattr(f, 'confidence', 0) or (f.calculate_confidence() if hasattr(f, 'calculate_confidence') else 0))
            if len(group) > 1:
                best.metadata['dedup_count'] = len(group)
            result.append(best)

        logger.debug(f"Within-scan dedup: {len(findings)} -> {len(result)} findings")
        return result

    def get_stats(self) -> Dict:
        """
        Get deduplication statistics.

        Returns:
            Dictionary with statistics
        """
        total_seen = len(self.seen_findings)
        duplicates = sum(1 for v in self.seen_findings.values() if v['count'] > 1)

        # Group by vulnerability type
        by_type = {}
        for key, data in self.seen_findings.items():
            vuln_type = data.get('vulnerability_type', 'unknown')
            by_type[vuln_type] = by_type.get(vuln_type, 0) + 1

        # Group by severity
        by_severity = {}
        for key, data in self.seen_findings.items():
            severity = data.get('severity', 'unknown')
            by_severity[severity] = by_severity.get(severity, 0) + 1

        return {
            "total_unique_findings": total_seen,
            "findings_with_duplicates": duplicates,
            "unique_findings": total_seen - duplicates,
            "by_vulnerability_type": by_type,
            "by_severity": by_severity
        }

    def get_finding_history(self, finding: Finding) -> Optional[Dict]:
        """
        Get historical data for a specific finding.

        Args:
            finding: Finding to look up

        Returns:
            Historical data or None if not found
        """
        key = self._generate_key(finding)
        return self.seen_findings.get(key)

    def clear_database(self):
        """Reset finding database (delete all history)."""
        self.seen_findings = {}
        self._save_db()
        logger.info("Findings database cleared")

    def export_database(self, output_path: str):
        """
        Export findings database to JSON file.

        Args:
            output_path: Path to export file
        """
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(self.seen_findings, f, indent=2)
            logger.info(f"Exported findings database to {output_path}")
        except Exception as e:
            logger.error(f"Failed to export database: {e}")

    def import_database(self, input_path: str):
        """
        Import findings database from JSON file.

        Args:
            input_path: Path to import file
        """
        try:
            with open(input_path, 'r', encoding='utf-8') as f:
                imported = json.load(f)

            # Merge with existing findings
            self.seen_findings.update(imported)
            self._save_db()
            logger.info(f"Imported {len(imported)} findings from {input_path}")
        except Exception as e:
            logger.error(f"Failed to import database: {e}")
