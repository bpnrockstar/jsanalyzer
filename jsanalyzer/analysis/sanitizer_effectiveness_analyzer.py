"""
Sanitizer Effectiveness Analyzer Module for Phase 4

Validates that sanitizers are actually effective for specific sinks.
Detects sanitizer bypasses where the wrong sanitizer is used.

Example bypass:
    const cleaned = escapeHtml(userInput);
    db.query(`SELECT * FROM users WHERE id = ${cleaned}`);
    // escapeHtml() doesn't protect against SQL injection!

Author: JSAnalyzer Phase 4
"""

import logging
from typing import Dict, List, Set, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class SanitizerInfo:
    """Information about a sanitizer's effectiveness."""
    name: str
    effective_for: Set[str]  # Sink categories it protects against
    ineffective_for: Set[str]  # Sink categories it doesn't protect against
    description: str


# Comprehensive sanitizer-sink compatibility matrix
SANITIZER_SINK_MATRIX = {
    # HTML/XSS Sanitizers
    'escapeHtml': SanitizerInfo(
        name='escapeHtml',
        effective_for={'xss', 'dom_xss', 'reflected_xss'},
        ineffective_for={'sql_injection', 'command_injection', 'path_traversal', 'code_injection'},
        description='HTML entity encoding - only protects against XSS'
    ),
    
    'DOMPurify.sanitize': SanitizerInfo(
        name='DOMPurify.sanitize',
        effective_for={'xss', 'dom_xss', 'reflected_xss'},
        ineffective_for={'sql_injection', 'command_injection', 'path_traversal', 'code_injection'},
        description='DOM-based HTML sanitizer - only protects against XSS'
    ),
    
    'sanitize-html': SanitizerInfo(
        name='sanitize-html',
        effective_for={'xss', 'dom_xss'},
        ineffective_for={'sql_injection', 'command_injection', 'path_traversal', 'code_injection'},
        description='HTML sanitizer library - only protects against XSS'
    ),
    
    # SQL Sanitizers
    'parameterize': SanitizerInfo(
        name='parameterize',
        effective_for={'sql_injection'},
        ineffective_for={'xss', 'command_injection', 'path_traversal', 'code_injection'},
        description='SQL parameterization - only protects against SQL injection'
    ),
    
    'escape': SanitizerInfo(
        name='escape',
        effective_for={'sql_injection'},
        ineffective_for={'xss', 'command_injection', 'path_traversal', 'code_injection'},
        description='SQL escaping - only protects against SQL injection'
    ),
    
    'mysql.escape': SanitizerInfo(
        name='mysql.escape',
        effective_for={'sql_injection'},
        ineffective_for={'xss', 'command_injection', 'path_traversal', 'code_injection'},
        description='MySQL escape function - only protects against SQL injection'
    ),
    
    # URL/Redirect Sanitizers
    'encodeURIComponent': SanitizerInfo(
        name='encodeURIComponent',
        effective_for={'open_redirect', 'url_injection'},
        ineffective_for={'xss', 'sql_injection', 'command_injection'},
        description='URL encoding - protects against URL-based attacks'
    ),
    
    'encodeURI': SanitizerInfo(
        name='encodeURI',
        effective_for={'open_redirect', 'url_injection'},
        ineffective_for={'xss', 'sql_injection', 'command_injection'},
        description='URI encoding - protects against URL-based attacks'
    ),
    
    # Path Sanitizers
    'path.normalize': SanitizerInfo(
        name='path.normalize',
        effective_for={'path_traversal'},
        ineffective_for={'xss', 'sql_injection', 'command_injection'},
        description='Path normalization - helps prevent path traversal'
    ),
    
    'path.resolve': SanitizerInfo(
        name='path.resolve',
        effective_for={'path_traversal'},
        ineffective_for={'xss', 'sql_injection', 'command_injection'},
        description='Path resolution - helps prevent path traversal'
    ),
    
    # Command Injection Sanitizers
    'shellEscape': SanitizerInfo(
        name='shellEscape',
        effective_for={'command_injection'},
        ineffective_for={'xss', 'sql_injection', 'path_traversal'},
        description='Shell escaping - protects against command injection'
    ),
    
    # JSON Sanitizers
    'JSON.stringify': SanitizerInfo(
        name='JSON.stringify',
        effective_for={'code_injection'},
        ineffective_for={'xss', 'sql_injection', 'command_injection'},
        description='JSON encoding - limited protection'
    ),
}


class SanitizerEffectivenessAnalyzer:
    """
    Analyzes whether sanitizers are effective for specific sinks.
    
    Detects sanitizer bypasses where developers use the wrong
    sanitizer for a particular vulnerability type.
    """
    
    def __init__(self):
        """Initialize SanitizerEffectivenessAnalyzer."""
        self.matrix = SANITIZER_SINK_MATRIX
    
    def is_effective(self, sanitizer_name: str, sink_category: str) -> bool:
        """
        Check if a sanitizer is effective for a given sink category.
        
        Args:
            sanitizer_name: Name of the sanitizer function
            sink_category: Category of the sink (e.g., 'xss', 'sql_injection')
        
        Returns:
            True if sanitizer is effective, False otherwise
        
        Example:
            is_effective('escapeHtml', 'xss') → True
            is_effective('escapeHtml', 'sql_injection') → False
        """
        # Normalize sanitizer name
        sanitizer_key = self._normalize_sanitizer_name(sanitizer_name)
        
        # Check exact match
        if sanitizer_key in self.matrix:
            info = self.matrix[sanitizer_key]
            return sink_category in info.effective_for
        
        # Check partial matches (e.g., 'DOMPurify' in 'DOMPurify.sanitize')
        for key, info in self.matrix.items():
            if key in sanitizer_name or sanitizer_name in key:
                return sink_category in info.effective_for
        
        # Unknown sanitizer → assume ineffective (conservative)
        logger.debug(f"Unknown sanitizer: {sanitizer_name}, assuming ineffective")
        return False
    
    def get_bypass_info(self, sanitizer_name: str, sink_category: str) -> Optional[str]:
        """
        Get information about a sanitizer bypass.
        
        Args:
            sanitizer_name: Name of the sanitizer
            sink_category: Category of the sink
        
        Returns:
            Bypass description if ineffective, None if effective
        """
        if self.is_effective(sanitizer_name, sink_category):
            return None
        
        sanitizer_key = self._normalize_sanitizer_name(sanitizer_name)
        
        if sanitizer_key in self.matrix:
            info = self.matrix[sanitizer_key]
            if sink_category in info.ineffective_for:
                return (
                    f"SANITIZER BYPASS: {info.name} is ineffective for {sink_category}. "
                    f"{info.description}. "
                    f"Effective for: {', '.join(info.effective_for)}"
                )
        
        return f"SANITIZER BYPASS: {sanitizer_name} may be ineffective for {sink_category}"
    
    def get_effective_sanitizers(self, sink_category: str) -> List[str]:
        """
        Get list of sanitizers that are effective for a sink category.
        
        Args:
            sink_category: Category of the sink
        
        Returns:
            List of effective sanitizer names
        """
        effective = []
        for key, info in self.matrix.items():
            if sink_category in info.effective_for:
                effective.append(info.name)
        return effective
    
    def analyze_sanitizer_chain(self, sanitizers: List[str], 
                                sink_category: str) -> Dict[str, bool]:
        """
        Analyze a chain of sanitizers for effectiveness.
        
        Args:
            sanitizers: List of sanitizer names in order
            sink_category: Category of the sink
        
        Returns:
            Dict mapping sanitizer name to effectiveness
        """
        results = {}
        for sanitizer in sanitizers:
            results[sanitizer] = self.is_effective(sanitizer, sink_category)
        return results
    
    def _normalize_sanitizer_name(self, name: str) -> str:
        """
        Normalize sanitizer name for lookup.
        
        Args:
            name: Raw sanitizer name
        
        Returns:
            Normalized name
        """
        # Remove common prefixes/suffixes
        name = name.strip()
        
        # Handle method calls: obj.method() → method
        if '.' in name:
            parts = name.split('.')
            # Check if full path matches first
            if name in self.matrix:
                return name
            # Otherwise try last part (method name)
            return parts[-1]
        
        return name
    
    def register_custom_sanitizer(self, name: str, effective_for: Set[str],
                                  ineffective_for: Set[str], description: str) -> None:
        """
        Register a custom sanitizer for project-specific sanitizers.
        
        Args:
            name: Sanitizer name
            effective_for: Set of sink categories it protects against
            ineffective_for: Set of sink categories it doesn't protect against
            description: Description of the sanitizer
        """
        self.matrix[name] = SanitizerInfo(
            name=name,
            effective_for=effective_for,
            ineffective_for=ineffective_for,
            description=description
        )
        logger.info(f"Registered custom sanitizer: {name}")
