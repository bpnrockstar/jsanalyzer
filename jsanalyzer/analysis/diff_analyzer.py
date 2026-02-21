"""
Differential Analysis Engine.

Scans only changed code between two commits or file versions,
dramatically speeding up CI/CD pipeline integration.

Supports:
- Git diff integration (compare HEAD vs base branch)
- File-level change detection (only scan modified .js files)
- Line-level change detection (only flag findings in changed lines)
"""

import os
import re
import logging
import subprocess
from pathlib import Path
from typing import List, Dict, Set, Tuple, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class FileChange:
    """A changed file with its modified line ranges."""
    path: str
    status: str  # 'added', 'modified', 'deleted'
    changed_lines: Set[int] = field(default_factory=set)
    
    @property
    def is_js(self) -> bool:
        return self.path.endswith(('.js', '.mjs', '.jsx', '.ts', '.tsx'))


@dataclass 
class DiffResult:
    """Result of differential analysis."""
    changed_files: List[FileChange]
    total_changed_lines: int
    scan_scope: str  # description of what was compared


class DifferentialAnalyzer:
    """
    Analyzes only changed code for CI/CD integration.
    
    Usage:
        diff = DifferentialAnalyzer(repo_path="/path/to/repo")
        changes = diff.get_changes(base="main", head="HEAD")
        
        scanner = JSAnalyzer()
        for file_change in changes.changed_files:
            if file_change.is_js:
                findings = scanner.scan_file(Path(file_change.path))
                # Filter to only flag findings on changed lines
                relevant = diff.filter_to_changed_lines(findings, file_change)
    """
    
    def __init__(self, repo_path: str = "."):
        self.repo_path = Path(repo_path).resolve()
    
    def get_changes(
        self,
        base: str = "main",
        head: str = "HEAD",
    ) -> DiffResult:
        """
        Get changed files between two git refs.
        
        Args:
            base: Base branch/commit to compare against
            head: Head branch/commit (default: current HEAD)
            
        Returns:
            DiffResult with all changed JS files and their line ranges
        """
        changed_files: List[FileChange] = []
        
        try:
            # Get list of changed files
            result = subprocess.run(
                ["git", "diff", "--name-status", f"{base}...{head}"],
                capture_output=True, text=True,
                cwd=str(self.repo_path),
                timeout=30,
            )
            
            if result.returncode != 0:
                logger.warning(f"Git diff failed: {result.stderr}")
                return DiffResult([], 0, f"git diff failed: {result.stderr}")
            
            for line in result.stdout.strip().split('\n'):
                if not line.strip():
                    continue
                parts = line.split('\t')
                if len(parts) < 2:
                    continue
                
                status_code = parts[0][0]  # M, A, D, R
                file_path = parts[-1]
                
                status_map = {'M': 'modified', 'A': 'added', 'D': 'deleted', 'R': 'modified'}
                status = status_map.get(status_code, 'modified')
                
                fc = FileChange(path=file_path, status=status)
                
                # Get changed line numbers for modified files
                if status == 'modified' and fc.is_js:
                    fc.changed_lines = self._get_changed_lines(base, head, file_path)
                elif status == 'added':
                    # All lines are "changed" in new files
                    full_path = self.repo_path / file_path
                    if full_path.exists():
                        with open(full_path, 'r', errors='ignore') as f:
                            fc.changed_lines = set(range(1, len(f.readlines()) + 1))
                
                changed_files.append(fc)
            
        except FileNotFoundError:
            logger.warning("Git not found. Differential analysis requires git.")
            return DiffResult([], 0, "git not available")
        except subprocess.TimeoutExpired:
            logger.warning("Git diff timed out")
            return DiffResult([], 0, "git diff timed out")
        except Exception as e:
            logger.error(f"Differential analysis error: {e}")
            return DiffResult([], 0, f"error: {e}")
        
        total_lines = sum(len(fc.changed_lines) for fc in changed_files)
        js_files = [fc for fc in changed_files if fc.is_js]
        
        logger.info(
            f"Diff {base}..{head}: {len(js_files)} JS files changed, "
            f"{total_lines} lines modified"
        )
        
        return DiffResult(
            changed_files=changed_files,
            total_changed_lines=total_lines,
            scan_scope=f"{base}..{head}",
        )
    
    def _get_changed_lines(self, base: str, head: str, file_path: str) -> Set[int]:
        """Get specific changed line numbers for a file."""
        changed: Set[int] = set()
        
        try:
            result = subprocess.run(
                ["git", "diff", "-U0", f"{base}...{head}", "--", file_path],
                capture_output=True, text=True,
                cwd=str(self.repo_path),
                timeout=15,
            )
            
            # Parse unified diff hunk headers: @@ -old,count +new,count @@
            for m in re.finditer(r'@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@', result.stdout):
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) else 1
                for line_num in range(start, start + count):
                    changed.add(line_num)
                    
        except Exception as e:
            logger.debug(f"Failed to get changed lines for {file_path}: {e}")
        
        return changed
    
    def filter_to_changed_lines(self, findings: list, file_change: FileChange) -> list:
        """
        Filter findings to only include those on changed lines.
        
        Args:
            findings: List of Finding objects from scan
            file_change: The FileChange with modified line ranges
            
        Returns:
            Filtered list with only findings touching changed code
        """
        if not file_change.changed_lines:
            return findings  # No line info → keep all
        
        filtered = []
        for f in findings:
            if not hasattr(f, 'location') or not f.location:
                filtered.append(f)
                continue
            
            # Check if finding's line range overlaps with changed lines
            finding_lines = set(range(f.location.line_start, f.location.line_end + 1))
            if finding_lines & file_change.changed_lines:
                filtered.append(f)
        
        logger.debug(
            f"Diff filter: {len(findings)} → {len(filtered)} findings "
            f"(on changed lines)"
        )
        return filtered
    
    def get_scan_files(self, changes: DiffResult) -> List[Path]:
        """Get list of JS files that need scanning from a diff result."""
        files = []
        for fc in changes.changed_files:
            if fc.is_js and fc.status != 'deleted':
                full_path = self.repo_path / fc.path
                if full_path.exists():
                    files.append(full_path)
        return files
