import sqlite3
import logging
import hashlib
from pathlib import Path
from typing import Set, Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

def _sanitize_db_name(domain: str) -> str:
    """SECURITY: Sanitize domain for use in database filename."""
    import re
    # Remove path traversal and dangerous characters
    safe = domain.replace('..', '').replace('/', '_').replace('\\', '_')
    safe = re.sub(r'[^a-zA-Z0-9._-]', '_', safe)
    # Limit length
    if len(safe) > 100:
        import hashlib
        safe = safe[:80] + '_' + hashlib.md5(domain.encode()).hexdigest()[:8]
    return safe or 'unknown'


class StateManager:
    """
    Manages scan state using SQLite for scalability and resilience.
    """
    
    def __init__(self, output_dir: str, domain: str):
        # SECURITY: Sanitize domain to prevent path traversal in db filename
        safe_domain = _sanitize_db_name(domain)
        self.db_path = Path(output_dir) / f"scan_state_{safe_domain}.sqlite"
        self.conn = None
        self._init_db()
        
    def _init_db(self):
        """Initialize SQLite database and schema."""
        try:
            self.conn = sqlite3.connect(self.db_path)
            self.conn.row_factory = sqlite3.Row
            cursor = self.conn.cursor()
            
            # Create files table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS files (
                    file_hash TEXT PRIMARY KEY,
                    file_path TEXT NOT NULL,
                    status TEXT DEFAULT 'pending', 
                    findings_count INTEGER DEFAULT 0,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create metadata table for general scan info
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
            ''')
            
            self.conn.commit()
        except Exception as e:
            logger.error(f"Failed to initialize state DB: {e}")

    def close(self):
        """Close database connection."""
        if self.conn:
            self.conn.close()

    def get_processed_hashes(self) -> Set[str]:
        """Get set of file hashes that have been fully processed."""
        if not self.conn:
            return set()
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT file_hash FROM files WHERE status = 'analyzed'")
            return {row['file_hash'] for row in cursor.fetchall()}
        except Exception as e:
            logger.error(f"Error getting processed hashes: {e}")
            return set()

    def add_file(self, file_path: str, file_hash: str):
        """Add a file to the tracking DB if not exists."""
        if not self.conn:
            return
        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "INSERT OR IGNORE INTO files (file_hash, file_path, status) VALUES (?, ?, 'pending')",
                (file_hash, file_path)
            )
            self.conn.commit()
        except Exception as e:
            logger.error(f"Error adding file {file_path}: {e}")

    def mark_processed(self, file_hash: str, findings_count: int):
        """Mark a file as successfully processed."""
        if not self.conn:
            return
        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "UPDATE files SET status = 'analyzed', findings_count = ?, updated_at = ? WHERE file_hash = ?",
                (findings_count, datetime.now(), file_hash)
            )
            self.conn.commit()
        except Exception as e:
            logger.error(f"Error marking processed {file_hash}: {e}")
            
    def mark_failed(self, file_hash: str):
        """Mark a file as failed."""
        if not self.conn:
            return
        try:
            cursor = self.conn.cursor()
            cursor.execute(
                "UPDATE files SET status = 'failed', updated_at = ? WHERE file_hash = ?",
                (datetime.now(), file_hash)
            )
            self.conn.commit()
        except Exception as e:
            logger.error(f"Error marking failed {file_hash}: {e}")

    @staticmethod
    def compute_hash(content: str) -> str:
        """Compute SHA256 info hash of content."""
        return hashlib.sha256(content.encode('utf-8', errors='ignore')).hexdigest()
