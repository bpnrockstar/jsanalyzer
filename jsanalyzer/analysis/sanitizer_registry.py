"""
Sanitizer-Sink Type Matching Registry.

Maps sanitizers to the specific vulnerability types they actually prevent.
This eliminates false positives where a sanitizer exists but doesn't protect
against the specific sink type being flagged.

Example: DOMPurify.sanitize() protects against innerHTML XSS,
but NOT against location.href open redirect.
"""

import re
import logging
from typing import Dict, Set, Optional, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class SinkCategory(Enum):
    """Categories of dangerous sinks."""
    HTML_INJECTION = "html_injection"       # innerHTML, outerHTML, document.write
    JS_EXECUTION = "js_execution"           # eval, setTimeout(str), Function()
    URL_REDIRECT = "url_redirect"           # location.href, window.open
    URL_REQUEST = "url_request"             # fetch, XMLHttpRequest, axios
    SQL_QUERY = "sql_query"                 # db.query, execute
    COMMAND_EXEC = "command_exec"           # exec, spawn, execSync
    FILE_ACCESS = "file_access"             # fs.readFile, fs.writeFile
    TEMPLATE_INJECTION = "template_injection"  # template literals in render


# Which sanitizers protect which sink categories
SANITIZER_COVERAGE: Dict[str, Set[SinkCategory]] = {
    # HTML sanitizers
    "DOMPurify.sanitize": {SinkCategory.HTML_INJECTION},
    "DOMPurify": {SinkCategory.HTML_INJECTION},
    "sanitize-html": {SinkCategory.HTML_INJECTION},
    "xss-filters": {SinkCategory.HTML_INJECTION},
    "sanitizeHtml": {SinkCategory.HTML_INJECTION},
    "bleach": {SinkCategory.HTML_INJECTION},
    "he.encode": {SinkCategory.HTML_INJECTION},
    "he.escape": {SinkCategory.HTML_INJECTION},
    "escapeHtml": {SinkCategory.HTML_INJECTION},
    "htmlEncode": {SinkCategory.HTML_INJECTION},
    "encodeHTML": {SinkCategory.HTML_INJECTION},
    "_.escape": {SinkCategory.HTML_INJECTION},
    
    # URL sanitizers  
    "encodeURIComponent": {SinkCategory.URL_REDIRECT, SinkCategory.URL_REQUEST},
    "encodeURI": {SinkCategory.URL_REDIRECT, SinkCategory.URL_REQUEST},
    "URL": {SinkCategory.URL_REDIRECT, SinkCategory.URL_REQUEST},
    "new URL": {SinkCategory.URL_REDIRECT, SinkCategory.URL_REQUEST},
    "url.parse": {SinkCategory.URL_REDIRECT, SinkCategory.URL_REQUEST},
    
    # SQL sanitizers
    "escape": {SinkCategory.SQL_QUERY},
    "mysql.escape": {SinkCategory.SQL_QUERY},
    "pg.escape": {SinkCategory.SQL_QUERY},
    "parameterized": {SinkCategory.SQL_QUERY},
    "prepared_statement": {SinkCategory.SQL_QUERY},
    "knex": {SinkCategory.SQL_QUERY},
    "sequelize": {SinkCategory.SQL_QUERY},
    
    # Command sanitizers
    "shell-escape": {SinkCategory.COMMAND_EXEC},
    "shellescape": {SinkCategory.COMMAND_EXEC},
    "escapeshellarg": {SinkCategory.COMMAND_EXEC},
    
    # Path sanitizers
    "path.join": {SinkCategory.FILE_ACCESS},
    "path.resolve": {SinkCategory.FILE_ACCESS},
    "path.normalize": {SinkCategory.FILE_ACCESS},
    "path.basename": {SinkCategory.FILE_ACCESS},
    
    # Generic sanitizers (cover multiple categories)
    "validator.escape": {SinkCategory.HTML_INJECTION, SinkCategory.SQL_QUERY},
    "sanitize": {SinkCategory.HTML_INJECTION},
    "purify": {SinkCategory.HTML_INJECTION},
}

# Map sink patterns to their categories
SINK_CATEGORIES: Dict[str, SinkCategory] = {
    # HTML sinks
    "innerHTML": SinkCategory.HTML_INJECTION,
    "outerHTML": SinkCategory.HTML_INJECTION,
    "document.write": SinkCategory.HTML_INJECTION,
    "document.writeln": SinkCategory.HTML_INJECTION,
    "insertAdjacentHTML": SinkCategory.HTML_INJECTION,
    
    # JS execution sinks
    "eval": SinkCategory.JS_EXECUTION,
    "setTimeout": SinkCategory.JS_EXECUTION,
    "setInterval": SinkCategory.JS_EXECUTION,
    "Function": SinkCategory.JS_EXECUTION,
    "new Function": SinkCategory.JS_EXECUTION,
    
    # URL redirect sinks
    "location.href": SinkCategory.URL_REDIRECT,
    "location.assign": SinkCategory.URL_REDIRECT,
    "location.replace": SinkCategory.URL_REDIRECT,
    "window.open": SinkCategory.URL_REDIRECT,
    "location": SinkCategory.URL_REDIRECT,
    
    # URL request sinks
    "fetch": SinkCategory.URL_REQUEST,
    "XMLHttpRequest": SinkCategory.URL_REQUEST,
    "axios": SinkCategory.URL_REQUEST,
    "$.ajax": SinkCategory.URL_REQUEST,
    "$.get": SinkCategory.URL_REQUEST,
    "$.post": SinkCategory.URL_REQUEST,
    "http.request": SinkCategory.URL_REQUEST,
    "https.request": SinkCategory.URL_REQUEST,
    
    # SQL sinks
    "query": SinkCategory.SQL_QUERY,
    "execute": SinkCategory.SQL_QUERY,
    "exec": SinkCategory.SQL_QUERY,
    "rawQuery": SinkCategory.SQL_QUERY,
    
    # Command execution sinks
    "child_process.exec": SinkCategory.COMMAND_EXEC,
    "child_process.spawn": SinkCategory.COMMAND_EXEC,
    "execSync": SinkCategory.COMMAND_EXEC,
    "spawnSync": SinkCategory.COMMAND_EXEC,
    
    # File sinks
    "fs.readFile": SinkCategory.FILE_ACCESS,
    "fs.writeFile": SinkCategory.FILE_ACCESS,
    "fs.readFileSync": SinkCategory.FILE_ACCESS,
    "fs.writeFileSync": SinkCategory.FILE_ACCESS,
    "fs.createReadStream": SinkCategory.FILE_ACCESS,
}


class SanitizerSinkMatcher:
    """
    Determines if a sanitizer actually protects against a specific sink.
    
    Used by the false positive filter to avoid false negatives where
    a sanitizer exists but doesn't match the sink type.
    """
    
    __slots__ = ()
    
    @staticmethod
    def get_sink_category(sink_name: str) -> Optional[SinkCategory]:
        """Get the category of a sink."""
        # Exact match first
        if sink_name in SINK_CATEGORIES:
            return SINK_CATEGORIES[sink_name]
        
        # Partial match (e.g., "element.innerHTML" contains "innerHTML")
        for pattern, category in SINK_CATEGORIES.items():
            if pattern in sink_name:
                return category
        
        return None
    
    @staticmethod
    def does_sanitizer_protect(sanitizer_name: str, sink_name: str) -> Tuple[bool, str]:
        """
        Check if a sanitizer actually protects against a specific sink.
        
        Returns:
            (protects, reason): Whether the sanitizer blocks the specific
            attack vector of the sink, and the reasoning.
        """
        sink_cat = SanitizerSinkMatcher.get_sink_category(sink_name)
        if sink_cat is None:
            return False, f"Unknown sink category for '{sink_name}'"
        
        # Check each known sanitizer pattern
        for sanitizer_pattern, covered_categories in SANITIZER_COVERAGE.items():
            if sanitizer_pattern in sanitizer_name:
                if sink_cat in covered_categories:
                    return True, (
                        f"'{sanitizer_name}' protects against {sink_cat.value} "
                        f"(covers sink '{sink_name}')"
                    )
                else:
                    return False, (
                        f"'{sanitizer_name}' does NOT protect against {sink_cat.value} — "
                        f"it only covers: {', '.join(c.value for c in covered_categories)}"
                    )
        
        return False, f"Unknown sanitizer '{sanitizer_name}'"
    
    @staticmethod
    def find_sanitizers_in_code(code: str, line_start: int, line_end: int) -> list:
        """Find sanitizer calls near the vulnerability location."""
        lines = code.split('\n')
        # Search a window around the finding: 10 lines before to 5 after
        search_start = max(0, line_start - 10)
        search_end = min(len(lines), line_end + 5)
        context = '\n'.join(lines[search_start:search_end])
        
        found = []
        for sanitizer_name in SANITIZER_COVERAGE:
            if sanitizer_name in context:
                found.append(sanitizer_name)
        
        return found
