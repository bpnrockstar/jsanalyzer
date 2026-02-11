"""
JSFile data model and Deduplication using SHA256 and SSDeep fuzzy hashing.
Stores metadata including source, timestamp, and hashes.
"""

import hashlib
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from enum import Enum

logger = logging.getLogger(__name__)

# Try to import ssdeep, fall back gracefully if not available
try:
    import ssdeep
    SSDEEP_AVAILABLE = True
except ImportError:
    SSDEEP_AVAILABLE = False
    logger.warning("ssdeep not available. Fuzzy hashing will be disabled. Install with: pip install ssdeep")


class CollectionSource(Enum):
    """Source of the JavaScript file collection."""
    WAYBACK = "wayback"
    GAU = "gau"
    KATANA = "katana"
    PLAYWRIGHT = "playwright"
    DIRECT = "direct"
    SOURCEMAP = "sourcemap"
    UNKNOWN = "unknown"


@dataclass
class JSFile:
    """
    Represents a collected JavaScript file with metadata.
    
    Attributes:
        url: Original URL of the JS file
        content: Raw JavaScript content
        sha256_hash: SHA256 hash of content
        ssdeep_hash: SSDeep fuzzy hash for similarity detection
        source: How the file was collected
        timestamp: When the file was collected
        size: File size in bytes
        file_path: Local path if downloaded
        metadata: Additional metadata
    """
    
    url: str
    content: str = ""
    sha256_hash: str = ""
    ssdeep_hash: str = ""
    source: CollectionSource = CollectionSource.UNKNOWN
    timestamp: datetime = field(default_factory=datetime.now)
    size: int = 0
    file_path: Optional[Path] = None
    content_type: str = "application/javascript"
    status_code: int = 200
    
    # Additional metadata
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    # Deduplication flags
    is_duplicate: bool = False
    duplicate_of: Optional[str] = None  # SHA256 of original
    similarity_score: float = 0.0  # 0-100, for fuzzy matches
    
    def __post_init__(self):
        """Calculate hashes after initialization."""
        if self.content and not self.sha256_hash:
            self.calculate_hashes()
        if self.content and not self.size:
            self.size = len(self.content.encode('utf-8'))
    
    def calculate_hashes(self) -> None:
        """Calculate SHA256 and SSDeep hashes for the content."""
        if not self.content:
            return
        
        # SHA256 hash
        content_bytes = self.content.encode('utf-8')
        self.sha256_hash = hashlib.sha256(content_bytes).hexdigest()
        
        # SSDeep fuzzy hash
        if SSDEEP_AVAILABLE:
            try:
                self.ssdeep_hash = ssdeep.hash(content_bytes)
            except Exception as e:
                logger.warning(f"SSDeep hash failed for {self.url}: {e}")
                self.ssdeep_hash = ""
        else:
            self.ssdeep_hash = ""
    
    def get_normalized_content(self) -> str:
        """
        Get normalized content for better deduplication.
        Removes whitespace variations and comments.
        """
        if not self.content:
            return ""
        
        normalized = self.content
        
        # Remove single-line comments
        normalized = re.sub(r'//.*$', '', normalized, flags=re.MULTILINE)
        
        # Remove multi-line comments
        normalized = re.sub(r'/\*[\s\S]*?\*/', '', normalized)
        
        # Normalize whitespace
        normalized = re.sub(r'\s+', ' ', normalized)
        
        return normalized.strip()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "url": self.url,
            "sha256_hash": self.sha256_hash,
            "ssdeep_hash": self.ssdeep_hash,
            "source": self.source.value,
            "timestamp": self.timestamp.isoformat(),
            "size": self.size,
            "file_path": str(self.file_path) if self.file_path else None,
            "content_type": self.content_type,
            "status_code": self.status_code,
            "is_duplicate": self.is_duplicate,
            "duplicate_of": self.duplicate_of,
            "similarity_score": self.similarity_score,
            "metadata": self.metadata
        }
    
    def __hash__(self):
        return hash(self.sha256_hash or self.url)
    
    def __eq__(self, other):
        if not isinstance(other, JSFile):
            return False
        if self.sha256_hash and other.sha256_hash:
            return self.sha256_hash == other.sha256_hash
        return self.url == other.url


class Deduplicator:
    """
    Deduplication engine using SHA256 exact matching and SSDeep fuzzy matching.
    
    Features:
    - Exact duplicate detection via SHA256
    - Near-duplicate detection via SSDeep fuzzy hashing
    - Configurable similarity threshold
    - Metadata preservation for deduplicated files
    """
    
    def __init__(self, similarity_threshold: int = 80):
        """
        Initialize the deduplicator.
        
        Args:
            similarity_threshold: Minimum SSDeep similarity score (0-100) to consider
                                 files as duplicates. Default is 80.
        """
        self.similarity_threshold = similarity_threshold
        
        # Hash indexes for O(1) lookup
        self._sha256_index: Dict[str, JSFile] = {}
        self._ssdeep_index: Dict[str, JSFile] = {}
        self._url_index: Dict[str, JSFile] = {}
        
        # Statistics
        self.stats = {
            "total_processed": 0,
            "exact_duplicates": 0,
            "fuzzy_duplicates": 0,
            "unique_files": 0
        }
    
    def deduplicate(self, js_files: List[JSFile]) -> List[JSFile]:
        """
        Deduplicate a list of JavaScript files.
        
        Uses two-stage deduplication:
        1. Exact matching via SHA256 hash
        2. Fuzzy matching via SSDeep for near-duplicates
        
        Args:
            js_files: List of JSFile objects to deduplicate
        
        Returns:
            List of unique JSFile objects
        """
        unique_files: List[JSFile] = []
        
        for js_file in js_files:
            self.stats["total_processed"] += 1
            
            # Ensure hashes are calculated
            if not js_file.sha256_hash:
                js_file.calculate_hashes()
            
            # Stage 1: Check exact SHA256 match
            if js_file.sha256_hash in self._sha256_index:
                original = self._sha256_index[js_file.sha256_hash]
                js_file.is_duplicate = True
                js_file.duplicate_of = original.sha256_hash
                js_file.similarity_score = 100.0
                self.stats["exact_duplicates"] += 1
                logger.debug(f"Exact duplicate found: {js_file.url} == {original.url}")
                continue
            
            # Stage 2: Check fuzzy SSDeep match
            if SSDEEP_AVAILABLE and js_file.ssdeep_hash:
                fuzzy_match = self._find_fuzzy_match(js_file)
                if fuzzy_match:
                    js_file.is_duplicate = True
                    js_file.duplicate_of = fuzzy_match.sha256_hash
                    self.stats["fuzzy_duplicates"] += 1
                    logger.debug(
                        f"Fuzzy duplicate found: {js_file.url} ~ {fuzzy_match.url} "
                        f"(similarity: {js_file.similarity_score}%)"
                    )
                    continue
            
            # No duplicate found - this is unique
            js_file.is_duplicate = False
            self._sha256_index[js_file.sha256_hash] = js_file
            if js_file.ssdeep_hash:
                self._ssdeep_index[js_file.ssdeep_hash] = js_file
            self._url_index[js_file.url] = js_file
            unique_files.append(js_file)
            self.stats["unique_files"] += 1
        
        logger.info(
            f"Deduplication complete: {self.stats['unique_files']} unique files, "
            f"{self.stats['exact_duplicates']} exact duplicates, "
            f"{self.stats['fuzzy_duplicates']} fuzzy duplicates"
        )
        
        return unique_files
    
    def _find_fuzzy_match(self, js_file: JSFile) -> Optional[JSFile]:
        """
        Find a fuzzy match for a JS file using SSDeep.
        
        Args:
            js_file: JSFile to find matches for
        
        Returns:
            Matching JSFile if similarity >= threshold, None otherwise
        """
        if not js_file.ssdeep_hash:
            return None
        
        best_match: Optional[JSFile] = None
        best_score: int = 0
        
        for existing_hash, existing_file in self._ssdeep_index.items():
            try:
                score = ssdeep.compare(js_file.ssdeep_hash, existing_hash)
                if score >= self.similarity_threshold and score > best_score:
                    best_score = score
                    best_match = existing_file
            except Exception as e:
                logger.warning(f"SSDeep comparison failed: {e}")
                continue
        
        if best_match:
            js_file.similarity_score = float(best_score)
        
        return best_match
    
    def is_duplicate(self, js_file: JSFile) -> bool:
        """
        Check if a JS file is a duplicate without adding to index.
        
        Args:
            js_file: JSFile to check
        
        Returns:
            True if file is a duplicate
        """
        if not js_file.sha256_hash:
            js_file.calculate_hashes()
        
        # Check exact match
        if js_file.sha256_hash in self._sha256_index:
            return True
        
        # Check fuzzy match
        if SSDEEP_AVAILABLE and js_file.ssdeep_hash:
            return self._find_fuzzy_match(js_file) is not None
        
        return False
    
    def get_original(self, js_file: JSFile) -> Optional[JSFile]:
        """
        Get the original file that this file is a duplicate of.
        
        Args:
            js_file: Potentially duplicate JSFile
        
        Returns:
            Original JSFile if found, None otherwise
        """
        if js_file.duplicate_of:
            return self._sha256_index.get(js_file.duplicate_of)
        return None
    
    def add_file(self, js_file: JSFile) -> bool:
        """
        Add a file to the deduplication index.
        
        Args:
            js_file: JSFile to add
        
        Returns:
            True if file was added (unique), False if duplicate
        """
        if not js_file.sha256_hash:
            js_file.calculate_hashes()
        
        if self.is_duplicate(js_file):
            return False
        
        self._sha256_index[js_file.sha256_hash] = js_file
        if js_file.ssdeep_hash:
            self._ssdeep_index[js_file.ssdeep_hash] = js_file
        self._url_index[js_file.url] = js_file
        
        return True
    
    def get_stats(self) -> Dict[str, int]:
        """Get deduplication statistics."""
        return self.stats.copy()
    
    def clear(self) -> None:
        """Clear all indexes and reset statistics."""
        self._sha256_index.clear()
        self._ssdeep_index.clear()
        self._url_index.clear()
        self.stats = {
            "total_processed": 0,
            "exact_duplicates": 0,
            "fuzzy_duplicates": 0,
            "unique_files": 0
        }
    
    def get_all_unique(self) -> List[JSFile]:
        """Get all unique files in the index."""
        return list(self._sha256_index.values())
    
    def export_index(self) -> Dict[str, Any]:
        """Export the deduplication index for persistence."""
        return {
            "files": [f.to_dict() for f in self._sha256_index.values()],
            "stats": self.stats,
            "similarity_threshold": self.similarity_threshold
        }
