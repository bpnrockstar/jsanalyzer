"""
Historical Diff Analysis - 9.5/10 Upgrade
==========================================

Track security improvements and regressions over time.

Use Cases:
1. **Regression Detection**: Did a new commit introduce vulnerabilities?
2. **Fix Verification**: Did the security fix actually work?
3. **Trend Analysis**: Is security improving or declining?
4. **Risk Scoring**: New vulns = high priority, old vulns = lower priority

Example:
```
Commit A: 5 XSS vulnerabilities
Commit B: 3 XSS vulnerabilities (2 fixed!) ✅
Commit C: 4 XSS vulnerabilities (1 new regression!) ⚠️
```

Architecture:
```
Git Repository
    ↓
Extract commits
    ↓
For each commit:
    Checkout → Scan → Store results
    ↓
Compare results
    ↓
[Fixed vulns, New vulns, Persistent vulns]
    ↓
Generate trend report
```

Integration with Git:
- git log --oneline --since="1 month ago"
- git show COMMIT:path/to/file.js
- git diff COMMIT1 COMMIT2
"""

import logging
import subprocess
import json
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime
import hashlib

logger = logging.getLogger(__name__)


# =====================================================================
# Data Structures
# =====================================================================

@dataclass
class VulnerabilityRecord:
    """A vulnerability at a specific point in time."""
    id: str                              # Unique ID (hash of file + line + type)
    file_path: str
    line: int
    vulnerability_type: str              # xss, eval, etc.
    severity: str                        # low, medium, high, critical
    description: str
    first_seen: str                      # Commit hash or date
    last_seen: str                       # Commit hash or date
    fixed_in: Optional[str] = None       # Commit hash where it was fixed
    status: str = "active"               # active, fixed, regressed


@dataclass
class Commit:
    """A git commit."""
    hash: str
    author: str
    date: str
    message: str
    files_changed: List[str] = field(default_factory=list)


@dataclass
class ScanResult:
    """Scan result for a specific commit."""
    commit: Commit
    vulnerabilities: List[VulnerabilityRecord] = field(default_factory=list)
    total_vulns: int = 0
    by_severity: Dict[str, int] = field(default_factory=dict)
    by_type: Dict[str, int] = field(default_factory=dict)


@dataclass
class DiffResult:
    """Diff between two scan results."""
    old_commit: str
    new_commit: str
    fixed_vulns: List[VulnerabilityRecord] = field(default_factory=list)
    new_vulns: List[VulnerabilityRecord] = field(default_factory=list)
    persistent_vulns: List[VulnerabilityRecord] = field(default_factory=list)
    security_score_delta: float = 0.0    # Positive = improvement


@dataclass
class TrendData:
    """Security trend over time."""
    commits: List[str] = field(default_factory=list)
    dates: List[str] = field(default_factory=list)
    total_vulns: List[int] = field(default_factory=list)
    critical_vulns: List[int] = field(default_factory=list)
    high_vulns: List[int] = field(default_factory=list)
    security_scores: List[float] = field(default_factory=list)


# =====================================================================
# Historical Diff Analyzer
# =====================================================================

class HistoricalDiffAnalyzer:
    """
    Analyze security changes over git history.
    
    Features:
    1. Scan historical commits
    2. Track vulnerability lifecycle
    3. Detect regressions
    4. Generate trend reports
    """
    
    def __init__(self, repo_path: str, scanner_callback=None):
        """
        Initialize analyzer.
        
        Args:
            repo_path: Path to git repository
            scanner_callback: Function to scan code (code -> vulnerabilities)
        """
        self.repo_path = Path(repo_path)
        self.scanner_callback = scanner_callback
        
        # Storage
        self.scan_results: Dict[str, ScanResult] = {}
        self.vulnerability_db: Dict[str, VulnerabilityRecord] = {}
        
        # Cache directory
        self.cache_dir = self.repo_path / ".jsanalyzer_cache"
        self.cache_dir.mkdir(exist_ok=True)
    
    # ─────────────────────────────────────────────────────────────────
    # Git Operations
    # ─────────────────────────────────────────────────────────────────
    
    def get_commits(
        self,
        since: Optional[str] = None,
        until: Optional[str] = None,
        max_count: int = 100
    ) -> List[Commit]:
        """
        Get list of commits.
        
        Args:
            since: Start date (e.g., "1 month ago", "2024-01-01")
            until: End date
            max_count: Maximum number of commits
        
        Returns: List of Commit objects
        """
        cmd = ["git", "-C", str(self.repo_path), "log", "--oneline", f"--max-count={max_count}"]
        
        if since:
            cmd.append(f"--since={since}")
        if until:
            cmd.append(f"--until={until}")
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            commits = []
            
            for line in result.stdout.strip().split("\n"):
                if line:
                    parts = line.split(" ", 1)
                    if len(parts) >= 2:
                        commit_hash = parts[0]
                        message = parts[1]
                        
                        # Get detailed info
                        commit_info = self._get_commit_info(commit_hash)
                        commits.append(commit_info)
            
            return commits
        
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to get commits: {e}")
            return []
    
    def _get_commit_info(self, commit_hash: str) -> Commit:
        """Get detailed commit information."""
        cmd = ["git", "-C", str(self.repo_path), "show", 
               "--no-patch", "--format=%H%n%an%n%ai%n%s", commit_hash]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            lines = result.stdout.strip().split("\n")
            
            if len(lines) >= 4:
                return Commit(
                    hash=lines[0],
                    author=lines[1],
                    date=lines[2],
                    message=lines[3]
                )
            else:
                return Commit(hash=commit_hash, author="unknown", date="", message="")
        
        except subprocess.CalledProcessError:
            return Commit(hash=commit_hash, author="unknown", date="", message="")
    
    def get_file_at_commit(self, commit_hash: str, file_path: str) -> Optional[str]:
        """Get file content at specific commit."""
        cmd = ["git", "-C", str(self.repo_path), "show", f"{commit_hash}:{file_path}"]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError:
            return None
    
    def get_changed_files(self, commit_hash: str) -> List[str]:
        """Get list of files changed in commit."""
        cmd = ["git", "-C", str(self.repo_path), "diff-tree", 
               "--no-commit-id", "--name-only", "-r", commit_hash]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            files = [f for f in result.stdout.strip().split("\n") if f.endswith(".js")]
            return files
        except subprocess.CalledProcessError:
            return []
    
    # ─────────────────────────────────────────────────────────────────
    # Scanning
    # ─────────────────────────────────────────────────────────────────
    
    def scan_commit(self, commit: Commit) -> ScanResult:
        """
        Scan a specific commit for vulnerabilities.
        
        Returns: ScanResult with all vulnerabilities found
        """
        logger.info(f"Scanning commit {commit.hash[:8]} - {commit.message}")
        
        # Check cache
        cached_result = self._load_from_cache(commit.hash)
        if cached_result:
            logger.info(f"  Loaded from cache")
            return cached_result
        
        # Get changed files
        files = self.get_changed_files(commit.hash)
        logger.info(f"  Changed files: {len(files)}")
        
        # Scan each file
        all_vulns = []
        
        for file_path in files:
            code = self.get_file_at_commit(commit.hash, file_path)
            if code and self.scanner_callback:
                try:
                    vulns = self.scanner_callback(code, file_path)
                    
                    # Convert to VulnerabilityRecord
                    for vuln in vulns:
                        vuln_record = self._vuln_to_record(vuln, file_path, commit.hash)
                        all_vulns.append(vuln_record)
                        
                        # Store in database
                        self.vulnerability_db[vuln_record.id] = vuln_record
                
                except Exception as e:
                    logger.error(f"  Failed to scan {file_path}: {e}")
        
        # Create scan result
        result = ScanResult(
            commit=commit,
            vulnerabilities=all_vulns,
            total_vulns=len(all_vulns)
        )
        
        # Calculate stats
        result.by_severity = self._count_by_severity(all_vulns)
        result.by_type = self._count_by_type(all_vulns)
        
        # Cache result
        self._save_to_cache(commit.hash, result)
        
        # Store
        self.scan_results[commit.hash] = result
        
        logger.info(f"  Found {len(all_vulns)} vulnerabilities")
        
        return result
    
    def scan_history(
        self,
        since: Optional[str] = "1 month ago",
        max_commits: int = 50
    ) -> List[ScanResult]:
        """
        Scan commit history.
        
        Returns: List of ScanResult objects, newest first
        """
        commits = self.get_commits(since=since, max_count=max_commits)
        logger.info(f"Found {len(commits)} commits to scan")
        
        results = []
        for commit in commits:
            result = self.scan_commit(commit)
            results.append(result)
        
        return results
    
    # ─────────────────────────────────────────────────────────────────
    # Diff Analysis
    # ─────────────────────────────────────────────────────────────────
    
    def compare_commits(self, old_commit: str, new_commit: str) -> DiffResult:
        """
        Compare two commits and identify changes.
        
        Returns: DiffResult with fixed, new, and persistent vulnerabilities
        """
        # Get scan results
        old_result = self.scan_results.get(old_commit)
        new_result = self.scan_results.get(new_commit)
        
        if not old_result or not new_result:
            logger.error("Commits not scanned yet")
            return DiffResult(old_commit=old_commit, new_commit=new_commit)
        
        # Build ID sets
        old_ids = {v.id for v in old_result.vulnerabilities}
        new_ids = {v.id for v in new_result.vulnerabilities}
        
        # Calculate changes
        fixed_ids = old_ids - new_ids
        new_ids_only = new_ids - old_ids
        persistent_ids = old_ids & new_ids
        
        # Build lists
        fixed_vulns = [v for v in old_result.vulnerabilities if v.id in fixed_ids]
        new_vulns = [v for v in new_result.vulnerabilities if v.id in new_ids_only]
        persistent_vulns = [v for v in new_result.vulnerabilities if v.id in persistent_ids]
        
        # Update status
        for vuln in fixed_vulns:
            vuln.status = "fixed"
            vuln.fixed_in = new_commit
        
        for vuln in new_vulns:
            vuln.first_seen = new_commit
        
        # Calculate security score delta
        score_delta = self._calculate_score_delta(fixed_vulns, new_vulns)
        
        diff = DiffResult(
            old_commit=old_commit,
            new_commit=new_commit,
            fixed_vulns=fixed_vulns,
            new_vulns=new_vulns,
            persistent_vulns=persistent_vulns,
            security_score_delta=score_delta
        )
        
        return diff
    
    def _calculate_score_delta(
        self,
        fixed_vulns: List[VulnerabilityRecord],
        new_vulns: List[VulnerabilityRecord]
    ) -> float:
        """
        Calculate security score change.
        
        Positive = improvement, Negative = regression
        """
        severity_weights = {
            "critical": 10,
            "high": 5,
            "medium": 2,
            "low": 1
        }
        
        fixed_score = sum(severity_weights.get(v.severity, 1) for v in fixed_vulns)
        new_score = sum(severity_weights.get(v.severity, 1) for v in new_vulns)
        
        return fixed_score - new_score
    
    # ─────────────────────────────────────────────────────────────────
    # Trend Analysis
    # ─────────────────────────────────────────────────────────────────
    
    def generate_trend(self, scan_results: List[ScanResult]) -> TrendData:
        """Generate security trend data from scan results."""
        trend = TrendData()
        
        for result in sorted(scan_results, key=lambda r: r.commit.date):
            trend.commits.append(result.commit.hash[:8])
            trend.dates.append(result.commit.date)
            trend.total_vulns.append(result.total_vulns)
            trend.critical_vulns.append(result.by_severity.get("critical", 0))
            trend.high_vulns.append(result.by_severity.get("high", 0))
            
            # Calculate security score (lower is better)
            score = self._calculate_security_score(result)
            trend.security_scores.append(score)
        
        return trend
    
    def _calculate_security_score(self, result: ScanResult) -> float:
        """
        Calculate overall security score for a scan result.
        
        Lower is better. 0 = no vulnerabilities.
        """
        weights = {"critical": 10, "high": 5, "medium": 2, "low": 1}
        score = sum(
            result.by_severity.get(sev, 0) * weight
            for sev, weight in weights.items()
        )
        return float(score)
    
    # ─────────────────────────────────────────────────────────────────
    # Reporting
    # ─────────────────────────────────────────────────────────────────
    
    def generate_diff_report(self, diff: DiffResult) -> str:
        """Generate human-readable diff report."""
        lines = []
        lines.append("=" * 60)
        lines.append(f"SECURITY DIFF: {diff.old_commit[:8]} → {diff.new_commit[:8]}")
        lines.append("=" * 60)
        lines.append("")
        
        # Summary
        lines.append(f"✅ Fixed: {len(diff.fixed_vulns)}")
        lines.append(f"⚠️  New: {len(diff.new_vulns)}")
        lines.append(f"🔄 Persistent: {len(diff.persistent_vulns)}")
        lines.append(f"📊 Score Delta: {diff.security_score_delta:+.1f} "
                    f"({'✅ Improvement' if diff.security_score_delta > 0 else '⚠️  Regression'})")
        lines.append("")
        
        # Fixed vulnerabilities
        if diff.fixed_vulns:
            lines.append("✅ FIXED VULNERABILITIES:")
            for v in diff.fixed_vulns:
                lines.append(f"  • {v.file_path}:{v.line} - {v.vulnerability_type} ({v.severity})")
                lines.append(f"    {v.description}")
            lines.append("")
        
        # New vulnerabilities (REGRESSIONS!)
        if diff.new_vulns:
            lines.append("⚠️  NEW VULNERABILITIES (REGRESSIONS!):")
            for v in diff.new_vulns:
                lines.append(f"  • {v.file_path}:{v.line} - {v.vulnerability_type} ({v.severity})")
                lines.append(f"    {v.description}")
            lines.append("")
        
        return "\n".join(lines)
    
    def generate_trend_report(self, trend: TrendData) -> str:
        """Generate trend report."""
        lines = []
        lines.append("=" * 60)
        lines.append("SECURITY TREND ANALYSIS")
        lines.append("=" * 60)
        lines.append("")
        
        if not trend.commits:
            lines.append("No data")
            return "\n".join(lines)
        
        # Summary
        first_score = trend.security_scores[0] if trend.security_scores else 0
        last_score = trend.security_scores[-1] if trend.security_scores else 0
        delta = last_score - first_score
        
        lines.append(f"Commits analyzed: {len(trend.commits)}")
        lines.append(f"Date range: {trend.dates[0]} → {trend.dates[-1]}")
        lines.append(f"Security score: {first_score:.1f} → {last_score:.1f} "
                    f"({delta:+.1f} {'✅ Better' if delta < 0 else '⚠️  Worse'})")
        lines.append("")
        
        # Timeline
        lines.append("TIMELINE:")
        for i, commit in enumerate(trend.commits):
            lines.append(f"  {commit} | Vulns: {trend.total_vulns[i]:2d} | "
                        f"Critical: {trend.critical_vulns[i]:2d} | "
                        f"Score: {trend.security_scores[i]:5.1f}")
        
        return "\n".join(lines)
    
    # ─────────────────────────────────────────────────────────────────
    # Caching
    # ─────────────────────────────────────────────────────────────────
    
    def _load_from_cache(self, commit_hash: str) -> Optional[ScanResult]:
        """Load scan result from cache."""
        cache_file = self.cache_dir / f"{commit_hash}.json"
        if cache_file.exists():
            try:
                with open(cache_file, "r") as f:
                    data = json.load(f)
                # TODO: Deserialize properly
                return None  # For now
            except:
                return None
        return None
    
    def _save_to_cache(self, commit_hash: str, result: ScanResult):
        """Save scan result to cache."""
        cache_file = self.cache_dir / f"{commit_hash}.json"
        try:
            # TODO: Serialize properly
            pass
        except:
            pass
    
    # ─────────────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────────────
    
    def _vuln_to_record(
        self,
        vuln: Dict[str, Any],
        file_path: str,
        commit_hash: str
    ) -> VulnerabilityRecord:
        """Convert vulnerability dict to VulnerabilityRecord."""
        # Generate unique ID
        id_str = f"{file_path}:{vuln.get('line', 0)}:{vuln.get('type', 'unknown')}"
        vuln_id = hashlib.md5(id_str.encode()).hexdigest()[:16]
        
        return VulnerabilityRecord(
            id=vuln_id,
            file_path=file_path,
            line=vuln.get("line", 0),
            vulnerability_type=vuln.get("category", vuln.get("type", "unknown")),
            severity=vuln.get("severity", "medium"),
            description=vuln.get("description", ""),
            first_seen=commit_hash,
            last_seen=commit_hash
        )
    
    def _count_by_severity(self, vulns: List[VulnerabilityRecord]) -> Dict[str, int]:
        """Count vulnerabilities by severity."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for vuln in vulns:
            counts[vuln.severity] = counts.get(vuln.severity, 0) + 1
        return counts
    
    def _count_by_type(self, vulns: List[VulnerabilityRecord]) -> Dict[str, int]:
        """Count vulnerabilities by type."""
        counts = {}
        for vuln in vulns:
            counts[vuln.vulnerability_type] = counts.get(vuln.vulnerability_type, 0) + 1
        return counts


# =====================================================================
# Example Usage
# =====================================================================

def demo_historical_diff():
    """Demo historical diff analysis."""
    
    # Mock scanner
    def mock_scanner(code: str, file_path: str) -> List[Dict]:
        vulns = []
        if "eval(" in code:
            vulns.append({
                "line": code.find("eval("),
                "category": "eval",
                "severity": "critical",
                "description": "Dangerous use of eval()"
            })
        if "innerHTML" in code:
            vulns.append({
                "line": code.find("innerHTML"),
                "category": "xss",
                "severity": "high",
                "description": "Potential XSS via innerHTML"
            })
        return vulns
    
    print("=" * 60)
    print("HISTORICAL DIFF ANALYSIS DEMO")
    print("=" * 60)
    print()
    print("This feature requires a git repository.")
    print("Run in a real git repo to see full functionality.")
    print()
    print("Features:")
    print("  • Track vulnerabilities over time")
    print("  • Detect regressions")
    print("  • Measure security improvements")
    print("  • Generate trend reports")


if __name__ == "__main__":
    demo_historical_diff()
