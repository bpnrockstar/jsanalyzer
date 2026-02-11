"""
Historical JavaScript Diff Analyzer with SQLite Backend.

Compares JavaScript versions to find newly introduced vulnerabilities.
Critical for continuous monitoring and catching regressions.

PERFORMANCE OPTIMIZATION:
- Uses SQLite database at ~/.jsanalyzer/scan_state.db for persistent caching
- Skips analysis of unchanged files (hash-based detection)
- Returns only new/modified findings in DiffReport
- Dramatically speeds up repeat scans

Use case: Monitor targets for new JS that introduces vulnerabilities.
"""

import logging
import hashlib
import sqlite3
import json
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


# =============================================================================
# SQLite Database Schema
# =============================================================================

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS js_files (
    file_url TEXT PRIMARY KEY,
    content_hash TEXT NOT NULL,
    last_scan_date TEXT NOT NULL,
    cached_findings TEXT,
    file_size INTEGER DEFAULT 0,
    scan_count INTEGER DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_content_hash ON js_files(content_hash);
CREATE INDEX IF NOT EXISTS idx_last_scan ON js_files(last_scan_date);
"""


# =============================================================================
# Data Classes
# =============================================================================

@dataclass
class DiffReport:
    """
    Report containing only new/changed findings from a diff scan.
    
    This is the hunter-optimized output - you only see what's NEW,
    not what you've already analyzed.
    """
    new_files: List[str] = field(default_factory=list)
    modified_files: List[str] = field(default_factory=list)
    unchanged_files: List[str] = field(default_factory=list)
    deleted_files: List[str] = field(default_factory=list)
    
    new_findings: List[Dict[str, Any]] = field(default_factory=list)
    modified_findings: List[Dict[str, Any]] = field(default_factory=list)
    
    skipped_count: int = 0
    analyzed_count: int = 0
    cache_hit_rate: float = 0.0
    
    stats: Dict[str, Any] = field(default_factory=dict)
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary statistics."""
        return {
            'new_files': len(self.new_files),
            'modified_files': len(self.modified_files),
            'unchanged_files': len(self.unchanged_files),
            'deleted_files': len(self.deleted_files),
            'new_findings': len(self.new_findings),
            'modified_findings': len(self.modified_findings),
            'skipped_count': self.skipped_count,
            'analyzed_count': self.analyzed_count,
            'cache_hit_rate': f"{self.cache_hit_rate:.1%}",
            **self.stats
        }


@dataclass
class CachedFileInfo:
    """Information about a cached JavaScript file."""
    file_url: str
    content_hash: str
    last_scan_date: datetime
    cached_findings: Optional[List[Dict]] = None
    file_size: int = 0
    scan_count: int = 1
    
    @classmethod
    def from_db_row(cls, row: Tuple) -> 'CachedFileInfo':
        """Create from database row."""
        return cls(
            file_url=row[0],
            content_hash=row[1],
            last_scan_date=datetime.fromisoformat(row[2]),
            cached_findings=json.loads(row[3]) if row[3] else None,
            file_size=row[4] if len(row) > 4 else 0,
            scan_count=row[5] if len(row) > 5 else 1
        )


# =============================================================================
# SQLite-Based Diff Scanner
# =============================================================================

class SQLiteDiffScanner:
    """
    SQLite-backed diff scanner for JavaScript files.
    
    Stores file hashes and findings in ~/.jsanalyzer/scan_state.db
    to enable incremental scanning - only analyze new/changed files.
    
    Usage:
        scanner = SQLiteDiffScanner()
        
        # Check if file needs analysis
        if scanner.needs_analysis(url, content):
            findings = analyze_file(content)
            scanner.update_cache(url, content, findings)
        else:
            findings = scanner.get_cached_findings(url)
    """
    
    def __init__(self, db_path: Optional[str] = None):
        """
        Initialize the diff scanner.
        
        Args:
            db_path: Path to SQLite database. Defaults to ~/.jsanalyzer/scan_state.db
        """
        if db_path is None:
            # Use global location as requested
            home = Path.home()
            jsanalyzer_dir = home / '.jsanalyzer'
            jsanalyzer_dir.mkdir(exist_ok=True)
            db_path = str(jsanalyzer_dir / 'scan_state.db')
        
        self.db_path = db_path
        self.conn: Optional[sqlite3.Connection] = None
        self._init_database()
    
    def _init_database(self) -> None:
        """Initialize the SQLite database with schema."""
        try:
            self.conn = sqlite3.connect(self.db_path)
            self.conn.executescript(DB_SCHEMA)
            self.conn.commit()
            logger.info(f"Initialized diff scanner database at {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            raise
    
    def _compute_hash(self, content: str) -> str:
        """Compute SHA256 hash of file content."""
        return hashlib.sha256(content.encode('utf-8')).hexdigest()
    
    def get_cached_info(self, file_url: str) -> Optional[CachedFileInfo]:
        """
        Get cached information for a file.
        
        Args:
            file_url: URL or path of the JavaScript file
            
        Returns:
            CachedFileInfo if file is in cache, None otherwise
        """
        if not self.conn:
            return None
        
        try:
            cursor = self.conn.execute(
                "SELECT file_url, content_hash, last_scan_date, cached_findings, file_size, scan_count "
                "FROM js_files WHERE file_url = ?",
                (file_url,)
            )
            row = cursor.fetchone()
            
            if row:
                return CachedFileInfo.from_db_row(row)
            return None
            
        except Exception as e:
            logger.debug(f"Error fetching cached info for {file_url}: {e}")
            return None
    
    def needs_analysis(self, file_url: str, content: str) -> bool:
        """
        Check if a file needs analysis (new or modified).
        
        Args:
            file_url: URL or path of the JavaScript file
            content: File content
            
        Returns:
            True if file needs analysis, False if unchanged
        """
        cached = self.get_cached_info(file_url)
        
        if cached is None:
            return True  # New file
        
        current_hash = self._compute_hash(content)
        return current_hash != cached.content_hash  # Modified if hash differs
    
    def get_cached_findings(self, file_url: str) -> Optional[List[Dict]]:
        """
        Get cached findings for a file.
        
        Args:
            file_url: URL or path of the JavaScript file
            
        Returns:
            List of cached findings, or None if not cached
        """
        cached = self.get_cached_info(file_url)
        return cached.cached_findings if cached else None
    
    def update_cache(
        self,
        file_url: str,
        content: str,
        findings: List[Dict[str, Any]]
    ) -> None:
        """
        Update cache with new scan results.
        
        Args:
            file_url: URL or path of the JavaScript file
            content: File content
            findings: Analysis findings to cache
        """
        if not self.conn:
            return
        
        try:
            content_hash = self._compute_hash(content)
            last_scan_date = datetime.now().isoformat()
            cached_findings_json = json.dumps(findings)
            file_size = len(content)
            
            # Check if file exists
            existing = self.get_cached_info(file_url)
            
            if existing:
                # Update existing entry
                self.conn.execute(
                    """
                    UPDATE js_files 
                    SET content_hash = ?, last_scan_date = ?, cached_findings = ?, 
                        file_size = ?, scan_count = scan_count + 1
                    WHERE file_url = ?
                    """,
                    (content_hash, last_scan_date, cached_findings_json, file_size, file_url)
                )
            else:
                # Insert new entry
                self.conn.execute(
                    """
                    INSERT INTO js_files (file_url, content_hash, last_scan_date, cached_findings, file_size, scan_count)
                    VALUES (?, ?, ?, ?, ?, 1)
                    """,
                    (file_url, content_hash, last_scan_date, cached_findings_json, file_size)
                )
            
            self.conn.commit()
            logger.debug(f"Updated cache for {file_url}")
            
        except Exception as e:
            logger.error(f"Failed to update cache for {file_url}: {e}")
            if self.conn:
                self.conn.rollback()
    
    def remove_from_cache(self, file_url: str) -> None:
        """Remove a file from the cache."""
        if not self.conn:
            return
        
        try:
            self.conn.execute("DELETE FROM js_files WHERE file_url = ?", (file_url,))
            self.conn.commit()
            logger.debug(f"Removed {file_url} from cache")
        except Exception as e:
            logger.error(f"Failed to remove {file_url} from cache: {e}")
    
    def get_all_cached_urls(self) -> Set[str]:
        """Get all URLs currently in the cache."""
        if not self.conn:
            return set()
        
        try:
            cursor = self.conn.execute("SELECT file_url FROM js_files")
            return {row[0] for row in cursor.fetchall()}
        except Exception as e:
            logger.error(f"Failed to get cached URLs: {e}")
            return set()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get database statistics."""
        if not self.conn:
            return {}
        
        try:
            cursor = self.conn.execute("""
                SELECT 
                    COUNT(*) as total_files,
                    SUM(file_size) as total_size,
                    AVG(scan_count) as avg_scans,
                    MAX(last_scan_date) as last_scan
                FROM js_files
            """)
            row = cursor.fetchone()
            
            return {
                'total_files': row[0] or 0,
                'total_size_bytes': row[1] or 0,
                'avg_scans_per_file': round(row[2] or 0, 2),
                'last_scan_date': row[3] or 'Never',
                'db_path': self.db_path
            }
        except Exception as e:
            logger.error(f"Failed to get stats: {e}")
            return {}
    
    def cleanup_old_entries(self, days: int = 30) -> int:
        """
        Remove entries older than specified days.
        
        Args:
            days: Remove entries not scanned in this many days
            
        Returns:
            Number of entries removed
        """
        if not self.conn:
            return 0
        
        try:
            cutoff_date = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
            cutoff_date = cutoff_date.replace(day=cutoff_date.day - days)
            cutoff_str = cutoff_date.isoformat()
            
            cursor = self.conn.execute(
                "DELETE FROM js_files WHERE last_scan_date < ?",
                (cutoff_str,)
            )
            self.conn.commit()
            
            removed = cursor.rowcount
            logger.info(f"Cleaned up {removed} old cache entries")
            return removed
            
        except Exception as e:
            logger.error(f"Failed to cleanup old entries: {e}")
            return 0
    
    def close(self) -> None:
        """Close the database connection."""
        if self.conn:
            self.conn.close()
            self.conn = None
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, *args):
        """Context manager exit."""
        self.close()


# =============================================================================
# High-Level Diff Analysis
# =============================================================================

class HistoricalDiffAnalyzer:
    """
    High-level diff analyzer that integrates with the analysis pipeline.
    
    Usage:
        analyzer = HistoricalDiffAnalyzer()
        
        # Analyze a batch of files
        report = analyzer.analyze_batch(
            files={'url1': 'content1', 'url2': 'content2'},
            analysis_func=lambda url, content: run_analysis(content)
        )
        
        print(f"Skipped {report.skipped_count} unchanged files")
        print(f"Found {len(report.new_findings)} new findings")
    """
    
    def __init__(self, db_path: Optional[str] = None):
        """
        Initialize the diff analyzer.
        
        Args:
            db_path: Path to SQLite database (default: ~/.jsanalyzer/scan_state.db)
        """
        self.scanner = SQLiteDiffScanner(db_path)
    
    def analyze_batch(
        self,
        files: Dict[str, str],
        analysis_func: callable,
        force_reanalyze: bool = False
    ) -> DiffReport:
        """
        Analyze a batch of files with diff optimization.
        
        Args:
            files: Dict mapping file_url -> file_content
            analysis_func: Function(url, content) -> List[findings]
            force_reanalyze: If True, ignore cache and reanalyze everything
            
        Returns:
            DiffReport with only new/modified findings
        """
        report = DiffReport()
        
        current_urls = set(files.keys())
        cached_urls = self.scanner.get_all_cached_urls()
        
        # Detect deleted files
        report.deleted_files = list(cached_urls - current_urls)
        
        for file_url, content in files.items():
            try:
                # Check if file needs analysis
                if force_reanalyze or self.scanner.needs_analysis(file_url, content):
                    # Analyze the file
                    findings = analysis_func(file_url, content)
                    
                    # Update cache
                    self.scanner.update_cache(file_url, content, findings)
                    
                    # Categorize
                    if file_url not in cached_urls:
                        report.new_files.append(file_url)
                        report.new_findings.extend(findings)
                    else:
                        report.modified_files.append(file_url)
                        report.modified_findings.extend(findings)
                    
                    report.analyzed_count += 1
                else:
                    # File unchanged, use cached findings
                    cached_findings = self.scanner.get_cached_findings(file_url)
                    report.unchanged_files.append(file_url)
                    report.skipped_count += 1
                    
                    # Note: We don't add cached findings to the report
                    # because the user only wants to see NEW findings
                    
            except Exception as e:
                logger.error(f"Error analyzing {file_url}: {e}")
        
        # Calculate cache hit rate
        total = len(files)
        if total > 0:
            report.cache_hit_rate = report.skipped_count / total
        
        # Add stats
        report.stats = self.scanner.get_stats()
        
        logger.info(f"Diff scan complete: {report.skipped_count}/{total} files skipped (cache hit rate: {report.cache_hit_rate:.1%})")
        
        return report
    
    def close(self) -> None:
        """Close the database connection."""
        self.scanner.close()
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, *args):
        """Context manager exit."""
        self.close()
