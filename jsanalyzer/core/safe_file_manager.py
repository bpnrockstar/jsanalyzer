"""
Secure file operations with path traversal prevention.
All file I/O goes through sandboxed validation.
"""

import os
import hashlib
import tempfile
import shutil
from pathlib import Path
from typing import Optional, Union
from urllib.parse import urlparse, unquote
import re
import logging

logger = logging.getLogger(__name__)


class FileSecurityError(Exception):
    """Raised when file operation violates security policy."""
    pass


class SafeFileManager:
    """
    Secure file manager with:
    - Path traversal prevention
    - Sandbox enforcement (all ops within allowlist directories)
    - Filename sanitization
    - Size limits
    - Atomic writes
    - Automatic cleanup
    """
    
    # Dangerous path components
    DANGEROUS_PATTERNS = [
        '..',           # Parent directory
        '~',            # Home directory expansion
        '${',           # Environment variable expansion
        '%00',          # Null byte  
        '\x00',         # Null byte injection
        '<', '>', '|', # Command injection via filenames
    ]
    
    # Max file sizes
    MAX_JS_SIZE = 50 * 1024 * 1024  # 50MB
    MAX_SOURCE_MAP_SIZE = 100 * 1024 * 1024  # 100MB
    
    def __init__(self, workspace_root: Optional[Path] = None):
        """
        Initialize secure file manager.
        
        Args:
            workspace_root: Root directory for all file operations.
                          If None, uses temp directory.
        """
        if workspace_root is None:
            self.workspace_root = Path(tempfile.mkdtemp(prefix='jsanalyzer_'))
            self._temp_workspace = True
            logger.info(f"Created temporary workspace: {self.workspace_root}")
        else:
            self.workspace_root = Path(workspace_root).resolve()
            self._temp_workspace = False
        
        # Ensure workspace exists
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        
        # Create standard subdirectories
        self.downloads_dir = self.workspace_root / 'downloads'
        self.poc_dir = self.workspace_root / 'pocs'
        self.reports_dir = self.workspace_root / 'reports'
        self.cache_dir = self.workspace_root / 'cache'
        
        for directory in [self.downloads_dir, self.poc_dir, self.reports_dir, self.cache_dir]:
            directory.mkdir(exist_ok=True)
    
    def sanitize_filename(self, filename: str, max_length: int = 200) -> str:
        """
        Sanitize filename to prevent directory traversal and injection.
        
        Args:
            filename: Original filename
            max_length: Maximum allowed length
            
        Returns:
            Safe filename
            
        Raises:
            FileSecurityError: If filename is malicious
        """
        # Check for dangerous patterns
        for pattern in self.DANGEROUS_PATTERNS:
            if pattern in filename:
                raise FileSecurityError(
                    f"Dangerous pattern '{pattern}' in filename: {filename}"
                )
        
        # Remove path components (keep only basename)
        filename = os.path.basename(filename)
        
        # Replace unsafe characters - allow: alphanumeric, dash, underscore, dot
        safe_filename = re.sub(r'[^a-zA-Z0-9._-]', '_', filename)
        
        # Prevent leading dots (hidden files)
        safe_filename = safe_filename.lstrip('.')
        
        # Prevent empty filename
        if not safe_filename:
            safe_filename = 'unnamed_file'
        
        # Truncate if too long (keep extension)
        if len(safe_filename) > max_length:
            name, ext = os.path.splitext(safe_filename)
            name = name[:max_length - len(ext) - 1]
            safe_filename = f"{name}{ext}"
        
        return safe_filename
    
    def url_to_filename(self, url: str, prefix: str = '') -> str:
        """
        Convert URL to safe filename.
        
        Args:
            url: Source URL
            prefix: Optional prefix
            
        Returns:
            Safe filename based on URL
            
        Example:
            url_to_filename('https://evil.com/../../etc/passwd.js')
            # Returns something like: 'evil_com_passwd_abc123.js'
        """
        parsed = urlparse(url)
        
        # Extract path component
        path = unquote(parsed.path)
        
        # Get basename
        basename = os.path.basename(path)
        
        # If no basename, use domain
        if not basename or basename == '/':
            basename = parsed.netloc.replace('.', '_').replace(':', '_') + '.js'
        
        # Sanitize
        safe_name = self.sanitize_filename(basename)
        
        # Add hash suffix for uniqueness (first 8 chars of URL hash)
        url_hash = hashlib.sha256(url.encode()).hexdigest()[:8]
        name, ext = os.path.splitext(safe_name)
        
        if not ext:
            ext = '.js'
        
        if prefix:
            safe_prefix = self.sanitize_filename(prefix)
            final_name = f"{safe_prefix}_{name}_{url_hash}{ext}"
        else:
            final_name = f"{name}_{url_hash}{ext}"
        
        return final_name
    
    def validate_path(self, path: Union[str, Path], must_exist: bool = False) -> Path:
        """
        Validate that path is within workspace and safe.
        
        Args:
            path: Path to validate
            must_exist: If True, path must already exist
            
        Returns:
            Resolved safe path
            
        Raises:
            FileSecurityError: If path is outside workspace or malicious
        """
        try:
            # Convert to Path and resolve (follows symlinks)
            resolved = Path(path).resolve()
            
            # Check if within workspace
            try:
                resolved.relative_to(self.workspace_root)
            except ValueError:
                raise FileSecurityError(
                    f"Path '{resolved}' is outside workspace '{self.workspace_root}'"
                )
            
            # Check existence if required
            if must_exist and not resolved.exists():
                raise FileSecurityError(f"Path does not exist: {resolved}")
            
            return resolved
            
        except FileSecurityError:
            raise
        except Exception as e:
            raise FileSecurityError(f"Path validation failed: {e}")
    
    def safe_write(
        self,
        content: Union[str, bytes],
        filename: str,
        subdirectory: Optional[str] = None,
        mode: str = 'w'
    ) -> Path:
        """
        Safely write content to file with atomic operation.
        
        Args:
            content: Content to write
            filename: Filename (will be sanitized)
            subdirectory: Optional subdirectory within workspace
            mode: File mode ('w' for text, 'wb' for binary)
            
        Returns:
            Path to written file
            
        Raises:
            FileSecurityError: On security violations
        """
        # Sanitize filename
        safe_name = self.sanitize_filename(filename)
        
        # Build target path
        if subdirectory:
            safe_subdir = self.sanitize_filename(subdirectory)
            target_dir = self.workspace_root / safe_subdir
            target_dir.mkdir(exist_ok=True)
        else:
            target_dir = self.downloads_dir
        
        target_path = target_dir / safe_name
        
        # Validate path
        target_path = self.validate_path(target_path)
        
        # Check size limits
        content_size = len(content) if isinstance(content, (str, bytes)) else 0
        if content_size > self.MAX_JS_SIZE:
            raise FileSecurityError(
                f"Content size {content_size} exceeds limit {self.MAX_JS_SIZE}"
            )
        
        # Atomic write using temp file
        temp_path = target_path.with_suffix('.tmp')
        
        try:
            with open(temp_path, mode) as f:
                f.write(content)
            
            # Atomic rename
            temp_path.replace(target_path)
            
            logger.info(f"Safely wrote {content_size} bytes to {target_path}")
            return target_path
            
        except Exception as e:
            # Clean up temp file
            if temp_path.exists():
                temp_path.unlink()
            raise FileSecurityError(f"Write failed: {e}")
    
    def safe_read(
        self,
        path: Union[str, Path],
        mode: str = 'r',
        max_size: Optional[int] = None
    ) -> Union[str, bytes]:
        """
        Safely read file content with size limits.
        
        Args:
            path: Path to read (must be within workspace)
            mode: Read mode ('r' for text, 'rb' for binary)
            max_size: Maximum file size to read
            
        Returns:
            File content
            
        Raises:
            FileSecurityError: On security violations
        """
        # Validate path exists within workspace
        safe_path = self.validate_path(path, must_exist=True)
        
        # Check size
        file_size = safe_path.stat().st_size
        max_allowed = max_size or self.MAX_JS_SIZE
        
        if file_size > max_allowed:
            raise FileSecurityError(
                f"File size {file_size} exceeds limit {max_allowed}"
            )
        
        # Read content
        try:
            with open(safe_path, mode) as f:
                content = f.read()
            
            logger.debug(f"Read {file_size} bytes from {safe_path}")
            return content
            
        except Exception as e:
            raise FileSecurityError(f"Read failed: {e}")
    
    def download_file(
        self,
        url: str,
        content: Union[str, bytes],
        file_type: str = 'js'
    ) -> Path:
        """
        Save downloaded content with URL-based filename.
        
        Args:
            url: Source URL
            content: Downloaded content
            file_type: File type extension
            
        Returns:
            Path to saved file
        """
        # Generate safe filename from URL
        filename = self.url_to_filename(url, prefix=file_type)
        
        # Write to downloads directory
        mode = 'wb' if isinstance(content, bytes) else 'w'
        return self.safe_write(content, filename, subdirectory='downloads', mode=mode)
    
    def create_poc_file(
        self,
        finding_id: str,
        content: str,
        file_type: str = 'html'
    ) -> Path:
        """
        Create PoC file in dedicated directory.
        
        Args:
            finding_id: Finding identifier
            content: PoC content
            file_type: File extension
            
        Returns:
            Path to PoC file
        """
        safe_id = self.sanitize_filename(finding_id)
        filename = f"poc_{safe_id}.{file_type}"
        
        return self.safe_write(content, filename, subdirectory='pocs')
    
    def cleanup(self, keep_reports: bool = True):
        """
        Clean up workspace files.
        
        Args:
            keep_reports: If True, preserve report directory
        """
        if not self.workspace_root.exists():
            return
        
        try:
            # Clean downloads
            if self.downloads_dir.exists():
                shutil.rmtree(self.downloads_dir)
                self.downloads_dir.mkdir(exist_ok=True)
                logger.info(f"Cleaned downloads: {self.downloads_dir}")
            
            # Clean PoCs
            if self.poc_dir.exists():
                shutil.rmtree(self.poc_dir)
                self.poc_dir.mkdir(exist_ok=True)
                logger.info(f"Cleaned PoCs: {self.poc_dir}")
            
            # Clean cache
            if self.cache_dir.exists():
                shutil.rmtree(self.cache_dir)
                self.cache_dir.mkdir(exist_ok=True)
                logger.info(f"Cleaned cache: {self.cache_dir}")
            
            # Optionally clean reports
            if not keep_reports and self.reports_dir.exists():
                shutil.rmtree(self.reports_dir)
                logger.info(f"Cleaned reports: {self.reports_dir}")
            
            # Remove workspace if it was temporary
            if self._temp_workspace:
                shutil.rmtree(self.workspace_root)
                logger.info(f"Removed temporary workspace: {self.workspace_root}")
                
        except Exception as e:
            logger.error(f"Cleanup failed: {e}")
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - auto cleanup."""
        self.cleanup(keep_reports=True)
