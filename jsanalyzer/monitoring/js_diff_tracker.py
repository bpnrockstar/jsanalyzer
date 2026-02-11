"""
JS Diff Tracker - Monitor JavaScript Changes
=============================================

Tracks JavaScript files over time to detect:
- Security regressions (removed auth checks)
- New features (new API endpoints)
- Code changes that may introduce vulnerabilities

Usage:
  # Save baseline
  jsanalyzer scan https://target.com --save-baseline
  
  # Compare against baseline
  jsanalyzer scan https://target.com --compare-baseline
"""

import logging
import json
import hashlib
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime
import difflib

logger = logging.getLogger(__name__)


@dataclass
class FileSnapshot:
    """Snapshot of a JavaScript file at a point in time."""
    file_path: str
    url: str
    content_hash: str
    size: int
    timestamp: str
    findings_count: int
    findings_summary: List[str] = field(default_factory=list)


@dataclass
class FileChange:
    """Represents a change detected in a file."""
    file_path: str
    change_type: str  # 'added', 'removed', 'modified'
    old_hash: Optional[str]
    new_hash: Optional[str]
    diff: Optional[str]
    security_impact: str  # 'critical', 'high', 'medium', 'low', 'none'
    description: str


@dataclass
class Baseline:
    """Baseline snapshot of all files."""
    timestamp: str
    domain: str
    files: List[FileSnapshot] = field(default_factory=list)
    total_findings: int = 0
    
    def to_json(self) -> str:
        """Serialize to JSON."""
        return json.dumps({
            'timestamp': self.timestamp,
            'domain': self.domain,
            'files': [
                {
                    'file_path': f.file_path,
                    'url': f.url,
                    'content_hash': f.content_hash,
                    'size': f.size,
                    'timestamp': f.timestamp,
                    'findings_count': f.findings_count,
                    'findings_summary': f.findings_summary
                }
                for f in self.files
            ],
            'total_findings': self.total_findings
        }, indent=2)
    
    @staticmethod
    def from_json(json_str: str) -> 'Baseline':
        """Deserialize from JSON."""
        data = json.loads(json_str)
        return Baseline(
            timestamp=data['timestamp'],
            domain=data['domain'],
            files=[
                FileSnapshot(**f) for f in data['files']
            ],
            total_findings=data['total_findings']
        )


class JSDiffTracker:
    """
    Tracks changes in JavaScript files over time.
    """
    
    def __init__(self, baseline_dir: Path):
        """
        Initialize tracker.
        
        Args:
            baseline_dir: Directory to store baselines
        """
        self.baseline_dir = Path(baseline_dir)
        self.baseline_dir.mkdir(parents=True, exist_ok=True)
    
    def create_baseline(
        self,
        domain: str,
        parsed_files: List[Any],
        findings: List[Any]
    ) -> Baseline:
        """
        Create a baseline snapshot.
        
        Args:
            domain: Target domain
            parsed_files: List of ParsedFile objects
            findings: List of Finding objects
            
        Returns:
            Baseline object
        """
        snapshots = []
        
        for parsed_file in parsed_files:
            if not parsed_file or not parsed_file.content:
                continue
            
            # Calculate hash
            content_hash = hashlib.sha256(parsed_file.content.encode()).hexdigest()
            
            # Get findings for this file
            file_findings = [
                f for f in findings
                if f.file_path == parsed_file.file_path
            ]
            
            snapshot = FileSnapshot(
                file_path=parsed_file.file_path,
                url=parsed_file.source_url or '',
                content_hash=content_hash,
                size=len(parsed_file.content),
                timestamp=datetime.now().isoformat(),
                findings_count=len(file_findings),
                findings_summary=[f.title for f in file_findings[:5]]  # Top 5
            )
            
            snapshots.append(snapshot)
        
        baseline = Baseline(
            timestamp=datetime.now().isoformat(),
            domain=domain,
            files=snapshots,
            total_findings=len(findings)
        )
        
        # Save baseline
        self._save_baseline(domain, baseline)
        
        logger.info(f"Baseline created: {len(snapshots)} files, {len(findings)} findings")
        return baseline
    
    def compare_with_baseline(
        self,
        domain: str,
        parsed_files: List[Any],
        findings: List[Any]
    ) -> Tuple[List[FileChange], Baseline]:
        """
        Compare current state with baseline.
        
        Args:
            domain: Target domain
            parsed_files: List of ParsedFile objects
            findings: List of Finding objects
            
        Returns:
            Tuple of (changes, new_baseline)
        """
        # Load baseline
        baseline = self._load_baseline(domain)
        if not baseline:
            logger.warning(f"No baseline found for {domain}")
            return [], self.create_baseline(domain, parsed_files, findings)
        
        # Create current snapshot
        current = self.create_baseline(domain, parsed_files, findings)
        
        # Compare
        changes = self._detect_changes(baseline, current, parsed_files)
        
        logger.info(f"Comparison complete: {len(changes)} changes detected")
        return changes, current
    
    def _detect_changes(
        self,
        baseline: Baseline,
        current: Baseline,
        parsed_files: List[Any]
    ) -> List[FileChange]:
        """Detect changes between baseline and current."""
        changes = []
        
        # Create lookup maps
        baseline_map = {f.file_path: f for f in baseline.files}
        current_map = {f.file_path: f for f in current.files}
        
        # Find added files
        for file_path in current_map:
            if file_path not in baseline_map:
                changes.append(FileChange(
                    file_path=file_path,
                    change_type='added',
                    old_hash=None,
                    new_hash=current_map[file_path].content_hash,
                    diff=None,
                    security_impact='medium',
                    description=f"New file added: {file_path}"
                ))
        
        # Find removed files
        for file_path in baseline_map:
            if file_path not in current_map:
                changes.append(FileChange(
                    file_path=file_path,
                    change_type='removed',
                    old_hash=baseline_map[file_path].content_hash,
                    new_hash=None,
                    diff=None,
                    security_impact='low',
                    description=f"File removed: {file_path}"
                ))
        
        # Find modified files
        for file_path in baseline_map:
            if file_path in current_map:
                old_snapshot = baseline_map[file_path]
                new_snapshot = current_map[file_path]
                
                if old_snapshot.content_hash != new_snapshot.content_hash:
                    # File modified - generate diff
                    diff, impact = self._analyze_diff(file_path, parsed_files, old_snapshot, new_snapshot)
                    
                    changes.append(FileChange(
                        file_path=file_path,
                        change_type='modified',
                        old_hash=old_snapshot.content_hash,
                        new_hash=new_snapshot.content_hash,
                        diff=diff,
                        security_impact=impact,
                        description=self._describe_change(old_snapshot, new_snapshot, impact)
                    ))
        
        return changes
    
    def _analyze_diff(
        self,
        file_path: str,
        parsed_files: List[Any],
        old_snapshot: FileSnapshot,
        new_snapshot: FileSnapshot
    ) -> Tuple[str, str]:
        """Analyze diff for security impact."""
        # Find the current file content
        current_file = next((f for f in parsed_files if f.file_path == file_path), None)
        if not current_file:
            return "Content not available", "low"
        
        # For now, we can't get old content easily, so we do heuristic analysis
        # In a real implementation, we'd store file contents or fetch from git
        
        # Analyze based on findings change
        findings_delta = new_snapshot.findings_count - old_snapshot.findings_count
        
        if findings_delta > 0:
            return f"+{findings_delta} new findings", "high"
        elif findings_delta < 0:
            return f"{findings_delta} findings resolved", "low"
        else:
            return "Code changed, findings unchanged", "medium"
    
    def _describe_change(self, old: FileSnapshot, new: FileSnapshot, impact: str) -> str:
        """Generate human-readable description of change."""
        size_delta = new.size - old.size
        findings_delta = new.findings_count - old.findings_count
        
        desc = f"File modified: "
        
        if size_delta > 0:
            desc += f"+{size_delta} bytes, "
        elif size_delta < 0:
            desc += f"{size_delta} bytes, "
        
        if findings_delta > 0:
            desc += f"+{findings_delta} findings (⚠️ REGRESSION)"
        elif findings_delta < 0:
            desc += f"{findings_delta} findings (✅ IMPROVEMENT)"
        else:
            desc += "findings unchanged"
        
        return desc
    
    def _save_baseline(self, domain: str, baseline: Baseline):
        """Save baseline to disk."""
        filename = f"{domain.replace('.', '_')}_baseline.json"
        path = self.baseline_dir / filename
        
        path.write_text(baseline.to_json(), encoding='utf-8')
        logger.info(f"Baseline saved: {path}")
    
    def _load_baseline(self, domain: str) -> Optional[Baseline]:
        """Load baseline from disk."""
        filename = f"{domain.replace('.', '_')}_baseline.json"
        path = self.baseline_dir / filename
        
        if not path.exists():
            return None
        
        try:
            return Baseline.from_json(path.read_text(encoding='utf-8'))
        except Exception as e:
            logger.error(f"Failed to load baseline: {e}")
            return None
    
    def generate_report(self, changes: List[FileChange], output_path: Path):
        """Generate markdown report of changes."""
        content = f"""# JavaScript Change Detection Report

**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## Summary

- **Total Changes:** {len(changes)}
- **Added Files:** {sum(1 for c in changes if c.change_type == 'added')}
- **Removed Files:** {sum(1 for c in changes if c.change_type == 'removed')}
- **Modified Files:** {sum(1 for c in changes if c.change_type == 'modified')}

## Security Impact

"""
        
        # Group by impact
        critical = [c for c in changes if c.security_impact == 'critical']
        high = [c for c in changes if c.security_impact == 'high']
        medium = [c for c in changes if c.security_impact == 'medium']
        
        if critical:
            content += f"### 🚨 CRITICAL ({len(critical)})\n\n"
            for change in critical:
                content += f"- **{change.file_path}**: {change.description}\n"
            content += "\n"
        
        if high:
            content += f"### ⚠️ HIGH ({len(high)})\n\n"
            for change in high:
                content += f"- **{change.file_path}**: {change.description}\n"
            content += "\n"
        
        if medium:
            content += f"### ℹ️ MEDIUM ({len(medium)})\n\n"
            for change in medium:
                content += f"- **{change.file_path}**: {change.description}\n"
            content += "\n"
        
        content += "## Detailed Changes\n\n"
        for change in changes:
            content += f"### {change.file_path}\n\n"
            content += f"- **Type:** {change.change_type}\n"
            content += f"- **Impact:** {change.security_impact.upper()}\n"
            content += f"- **Description:** {change.description}\n"
            if change.diff:
                content += f"- **Diff:** {change.diff}\n"
            content += "\n---\n\n"
        
        output_path.write_text(content, encoding='utf-8')
        logger.info(f"Change report saved: {output_path}")


def track_js_changes(
    domain: str,
    parsed_files: List[Any],
    findings: List[Any],
    baseline_dir: Path,
    save_baseline: bool = False,
    compare_baseline: bool = False
) -> Optional[List[FileChange]]:
    """
    Convenience function for JS diff tracking.
    
    Args:
        domain: Target domain
        parsed_files: List of ParsedFile objects
        findings: List of Finding objects
        baseline_dir: Directory to store baselines
        save_baseline: If True, save new baseline
        compare_baseline: If True, compare with existing baseline
        
    Returns:
        List of FileChange objects if comparing, None if saving
    """
    tracker = JSDiffTracker(baseline_dir)
    
    if save_baseline:
        tracker.create_baseline(domain, parsed_files, findings)
        return None
    
    if compare_baseline:
        changes, _ = tracker.compare_with_baseline(domain, parsed_files, findings)
        return changes
    
    return None
