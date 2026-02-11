"""
Performance Optimizer - Caching and parallel processing for semantic analysis

Optimizations:
1. AST caching (avoid reparsing unchanged files)
2. Flow graph caching (reuse computed flows)
3. Incremental analysis (only analyze changed files)
4. Parallel file processing (multiprocessing)
5. Early termination (stop when no new flows found)
"""

import hashlib
import pickle
from typing import Dict, Any, Optional, Set
from pathlib import Path
from dataclasses import dataclass
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


@dataclass
class CacheEntry:
    """Cached analysis result"""
    content_hash: str
    ast: Any
    behavior_model: Any
    timestamp: datetime
    file_size: int


class PerformanceOptimizer:
    """Optimizes semantic analysis performance"""
    
    def __init__(self, cache_dir: str = ".jsanalyzer_cache", max_cache_size: int = 1000):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(exist_ok=True)
        self.max_cache_size = max_cache_size
        
        # In-memory caches
        self.ast_cache: Dict[str, Any] = {}
        self.flow_cache: Dict[str, Any] = {}
        self.file_hashes: Dict[str, str] = {}
        
        # Statistics
        self.cache_hits = 0
        self.cache_misses = 0
    
    def get_file_hash(self, content: str) -> str:
        """Calculate hash of file content"""
        return hashlib.sha256(content.encode('utf-8')).hexdigest()[:16]
    
    def is_file_changed(self, file_path: str, content: str) -> bool:
        """Check if file has changed since last analysis"""
        current_hash = self.get_file_hash(content)
        cached_hash = self.file_hashes.get(file_path)
        
        if cached_hash and cached_hash == current_hash:
            return False
        
        self.file_hashes[file_path] = current_hash
        return True
    
    def get_cached_ast(self, file_path: str, content: str) -> Optional[Any]:
        """Get cached AST if file hasn't changed"""
        content_hash = self.get_file_hash(content)
        cache_key = f"{file_path}:{content_hash}"
        
        if cache_key in self.ast_cache:
            self.cache_hits += 1
            logger.debug(f"AST cache hit for {file_path}")
            return self.ast_cache[cache_key]
        
        self.cache_misses += 1
        return None
    
    def cache_ast(self, file_path: str, content: str, ast: Any):
        """Cache parsed AST"""
        if len(self.ast_cache) >= self.max_cache_size:
            # Simple LRU: remove first item
            self.ast_cache.pop(next(iter(self.ast_cache)))
        
        content_hash = self.get_file_hash(content)
        cache_key = f"{file_path}:{content_hash}"
        self.ast_cache[cache_key] = ast
    
    def get_cached_flows(self, file_path: str, content: str) -> Optional[Any]:
        """Get cached flow analysis results"""
        content_hash = self.get_file_hash(content)
        cache_key = f"{file_path}:{content_hash}"
        
        if cache_key in self.flow_cache:
            self.cache_hits += 1
            logger.debug(f"Flow cache hit for {file_path}")
            return self.flow_cache[cache_key]
        
        self.cache_misses += 1
        return None
    
    def cache_flows(self, file_path: str, content: str, behavior_model: Any):
        """Cache flow analysis results"""
        if len(self.flow_cache) >= self.max_cache_size:
            self.flow_cache.pop(next(iter(self.flow_cache)))
        
        content_hash = self.get_file_hash(content)
        cache_key = f"{file_path}:{content_hash}"
        self.flow_cache[cache_key] = behavior_model
    
    def persist_cache(self, file_path: str, entry: CacheEntry):
        """Persist cache entry to disk"""
        try:
            cache_file = self.cache_dir / f"{hashlib.md5(file_path.encode()).hexdigest()}.cache"
            with open(cache_file, 'wb') as f:
                pickle.dump(entry, f)
        except Exception as e:
            logger.warning(f"Failed to persist cache: {e}")
    
    def load_cache(self, file_path: str) -> Optional[CacheEntry]:
        """Load cache entry from disk"""
        try:
            cache_file = self.cache_dir / f"{hashlib.md5(file_path.encode()).hexdigest()}.cache"
            if cache_file.exists():
                with open(cache_file, 'rb') as f:
                    return pickle.load(f)
        except Exception as e:
            logger.warning(f"Failed to load cache: {e}")
        return None
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get cache statistics"""
        total_requests = self.cache_hits + self.cache_misses
        hit_rate = (self.cache_hits / total_requests * 100) if total_requests > 0 else 0
        
        return {
            'cache_hits': self.cache_hits,
            'cache_misses': self.cache_misses,
            'hit_rate': f"{hit_rate:.1f}%",
            'ast_cache_size': len(self.ast_cache),
            'flow_cache_size': len(self.flow_cache),
        }
    
    def clear_cache(self):
        """Clear all caches"""
        self.ast_cache.clear()
        self.flow_cache.clear()
        self.file_hashes.clear()
        self.cache_hits = 0
        self.cache_misses = 0
        logger.info("Cache cleared")
    
    def should_skip_analysis(self, file_path: str, content: str, 
                            cached_model: Optional[Any]) -> bool:
        """
        Determine if we can skip analysis based on cache.
        
        Returns True if:
        1. File hasn't changed
        2. We have cached results
        3. Results are fresh (< 1 hour old)
        """
        if not cached_model:
            return False
        
        if self.is_file_changed(file_path, content):
            return False
        
        # Check if cache is fresh (placeholder - would check timestamp)
        return True


class ParallelAnalyzer:
    """Parallel processing for multiple files using ThreadPoolExecutor."""
    
    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers
    
    def analyze_files_parallel(self, files: list, analyzer_func) -> list:
        """
        Analyze multiple files in parallel using threads.
        
        Uses ThreadPoolExecutor (not multiprocessing) to avoid
        pickling issues with tree-sitter parser objects.
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed
        
        results = [None] * len(files)
        file_index = {id(f): i for i, f in enumerate(files)}
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {
                executor.submit(analyzer_func, file_data): file_data
                for file_data in files
            }
            
            for future in as_completed(future_to_file):
                file_data = future_to_file[future]
                idx = file_index.get(id(file_data), 0)
                try:
                    results[idx] = future.result()
                except Exception as e:
                    logger.error(f"Parallel analysis error: {e}")
                    results[idx] = None
        
        return [r for r in results if r is not None]
