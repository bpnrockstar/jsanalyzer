"""
Receiver-Type Gating — Phase 1.2

Bug Bounty Hunter Problem:
--------------------------
Generic method names like .find(), .query(), .update(), .delete() appear in BOTH:
  - Safe contexts: Array.find(), String.match(), jQuery.find()
  - Dangerous contexts: db.collection.find(), Model.query(), SQL.execute()

Current scanners flag ALL of them → massive false positives.

This module answers: "Is the receiver object a database/dangerous type?"

Example:
  items.find(x => x.id === 5)  → Array.find() → SAFE
  db.users.find({email: input}) → MongoDB find() → NOSQL INJECTION

The difference is the RECEIVER (items vs db.users).
"""

import logging
import re
from typing import Dict, Set, Optional, Tuple
from enum import Enum
from dataclasses import dataclass

from jsanalyzer.analysis.ast_parser import ASTNode

logger = logging.getLogger(__name__)


class ReceiverType(Enum):
    """Classification of receiver objects"""
    DATABASE = "database"           # db, collection, model, mongoose, sequelize
    HTTP_CLIENT = "http_client"     # axios, fetch, http, request
    FILE_SYSTEM = "file_system"     # fs, path, require
    COMMAND_EXEC = "command_exec"   # child_process, exec, spawn
    SAFE_BUILTIN = "safe_builtin"   # Array, String, Math, Object, JSON
    SAFE_LIBRARY = "safe_library"   # jQuery, lodash, moment, React
    DOM_ELEMENT = "dom_element"     # HTMLElement, document, window
    UNKNOWN = "unknown"             # Can't determine — treat conservatively


@dataclass
class ReceiverClassification:
    """Result of receiver type classification"""
    receiver_type: ReceiverType
    confidence: float  # 0.0-1.0
    reasoning: str
    is_dangerous_for_method: bool  # Is this receiver dangerous for the specific method?


class ReceiverTypeGate:
    """
    Gates generic sinks based on receiver type.
    
    Bug bounty hunter workflow:
    1. Scanner sees: `x.find(userInput)`
    2. This gate checks: what is `x`? Database collection or Array?
    3. If database → REAL SINK (NoSQL injection)
    4. If Array → SAFE (just array search)
    5. If unknown → KEEP finding but reduce confidence (manual verification needed)
    """
    
    def __init__(self, strict_mode: bool = False):
        """
        Args:
            strict_mode: If True, drop findings on unknown receivers.
                        If False (default), keep findings but reduce confidence.
        """
        self.strict_mode = strict_mode
        self._load_receiver_patterns()
    
    def _load_receiver_patterns(self):
        """
        Load patterns for identifying receiver types.
        
        Hunter's perspective: These patterns are based on common library APIs
        and naming conventions in real-world JavaScript code.
        """
        
        # DATABASE receivers (dangerous for .find, .query, .update, .delete, .remove)
        self.database_patterns = {
            # MongoDB
            r'\bdb\b', r'\bcollection\b', r'\bmongoose\b', r'\.model\(',
            r'mongoose\.model', r'\.collection\(', r'db\.collection',
            
            # SQL ORMs
            r'\bsequelize\b', r'\.query\b', r'knex\b', r'\.table\(',
            r'connection\.', r'pool\.', r'\.execute\b',
            
            # Generic database indicators
            r'Model\.', r'Schema\.', r'\.findOne', r'\.findById',
            r'\.aggregate\b', r'\.distinct\b',
        }
        
        # HTTP_CLIENT receivers (dangerous for SSRF in fetch, get, post, request)
        self.http_client_patterns = {
            r'\baxios\b', r'\bfetch\b', r'http\.', r'https\.',
            r'request\.', r'\.get\(', r'\.post\(', r'\.put\(',
            r'XMLHttpRequest', r'\.ajax\(', r'\$\.ajax',
        }
        
        # FILE_SYSTEM receivers (dangerous for path traversal)
        self.file_system_patterns = {
            r'\bfs\b', r'fs\.promises', r'\.readFile', r'\.writeFile',
            r'\.createReadStream', r'\.createWriteStream',
            r'\brequire\b', r'\bimport\b',
        }
        
        # COMMAND_EXEC receivers (dangerous for command injection)
        self.command_exec_patterns = {
            r'child_process\.', r'\.exec\(', r'\.spawn\(',
            r'\.execFile\(', r'\.execSync\(', r'\.spawnSync\(',
        }
        
        # SAFE_BUILTIN receivers (NOT dangerous)
        self.safe_builtin_patterns = {
            r'\bArray\b', r'\bString\b', r'\bMath\b', r'\bObject\b',
            r'\bJSON\b', r'\bDate\b', r'\bRegExp\b', r'\bNumber\b',
            r'\bBoolean\b', r'\.map\(', r'\.filter\(', r'\.reduce\(',
            r'\.forEach\(', r'\.slice\(', r'\.splice\(',
        }
        
        # SAFE_LIBRARY receivers (NOT dangerous)
        self.safe_library_patterns = {
            r'\bjQuery\b', r'\$\(', r'lodash', r'_\.', r'moment\(',
            r'React\.', r'Vue\.', r'Angular\.', r'\.component\(',
        }
        
        # DOM_ELEMENT receivers (dangerous for XSS, not for NoSQL)
        self.dom_element_patterns = {
            r'\bdocument\b', r'\bwindow\b', r'\.getElementById',
            r'\.querySelector', r'\.createElement', r'HTMLElement',
            r'\.parentNode', r'\.childNodes', r'\.firstChild',
        }
    
    def classify_receiver(
        self,
        receiver_code: str,
        method_name: str,
        receiver_node: Optional[ASTNode] = None
    ) -> ReceiverClassification:
        """
        Classify the receiver object to determine if it's dangerous.
        
        Args:
            receiver_code: The receiver expression (e.g., "db.users", "items", "axios")
            method_name: The method being called (e.g., "find", "query", "get")
            receiver_node: Optional AST node for deeper analysis
        
        Returns:
            ReceiverClassification with type, confidence, and danger assessment
        
        Bug bounty hunter interpretation:
        - DATABASE receiver + .find() → DANGEROUS (NoSQL injection)
        - SAFE_BUILTIN receiver + .find() → SAFE (array search)
        - UNKNOWN receiver + .find() → UNCERTAIN (reduce confidence, manual check)
        """
        
        receiver_lower = receiver_code.lower()
        
        # Check each pattern category
        if self._matches_patterns(receiver_lower, self.database_patterns):
            is_dangerous = method_name.lower() in {
                'find', 'findone', 'findbyid', 'query', 'update', 'updateone',
                'updatemany', 'delete', 'deleteone', 'deletemany', 'remove',
                'removeone', 'removemany', 'aggregate', 'distinct', 'count',
                'execute', 'raw', 'exec'
            }
            return ReceiverClassification(
                receiver_type=ReceiverType.DATABASE,
                confidence=0.9,
                reasoning=f"Receiver '{receiver_code}' matches database patterns",
                is_dangerous_for_method=is_dangerous
            )
        
        if self._matches_patterns(receiver_lower, self.http_client_patterns):
            is_dangerous = method_name.lower() in {
                'get', 'post', 'put', 'delete', 'patch', 'request',
                'fetch', 'ajax', 'send', 'open'
            }
            return ReceiverClassification(
                receiver_type=ReceiverType.HTTP_CLIENT,
                confidence=0.9,
                reasoning=f"Receiver '{receiver_code}' matches HTTP client patterns",
                is_dangerous_for_method=is_dangerous
            )
        
        if self._matches_patterns(receiver_lower, self.file_system_patterns):
            is_dangerous = method_name.lower() in {
                'readfile', 'readfilesync', 'writefile', 'writefilesync',
                'createreadstream', 'createwritestream', 'require', 'import'
            }
            return ReceiverClassification(
                receiver_type=ReceiverType.FILE_SYSTEM,
                confidence=0.9,
                reasoning=f"Receiver '{receiver_code}' matches file system patterns",
                is_dangerous_for_method=is_dangerous
            )
        
        if self._matches_patterns(receiver_lower, self.command_exec_patterns):
            is_dangerous = method_name.lower() in {
                'exec', 'execsync', 'spawn', 'spawnsync', 'execfile', 'execfilesync'
            }
            return ReceiverClassification(
                receiver_type=ReceiverType.COMMAND_EXEC,
                confidence=0.9,
                reasoning=f"Receiver '{receiver_code}' matches command execution patterns",
                is_dangerous_for_method=is_dangerous
            )
        
        if self._matches_patterns(receiver_lower, self.safe_builtin_patterns):
            return ReceiverClassification(
                receiver_type=ReceiverType.SAFE_BUILTIN,
                confidence=0.95,
                reasoning=f"Receiver '{receiver_code}' is a safe JavaScript builtin",
                is_dangerous_for_method=False
            )
        
        if self._matches_patterns(receiver_lower, self.safe_library_patterns):
            return ReceiverClassification(
                receiver_type=ReceiverType.SAFE_LIBRARY,
                confidence=0.85,
                reasoning=f"Receiver '{receiver_code}' is a safe library (jQuery/lodash/React)",
                is_dangerous_for_method=False
            )
        
        if self._matches_patterns(receiver_lower, self.dom_element_patterns):
            # DOM elements are dangerous for XSS, not for NoSQL/SQL
            is_dangerous = method_name.lower() in {
                'innerhtml', 'outerhtml', 'setattribute', 'insertadjacenthtml'
            }
            return ReceiverClassification(
                receiver_type=ReceiverType.DOM_ELEMENT,
                confidence=0.9,
                reasoning=f"Receiver '{receiver_code}' is a DOM element",
                is_dangerous_for_method=is_dangerous
            )
        
        # UNKNOWN receiver — this is where hunter judgment is needed
        logger.debug(f"Unknown receiver type for '{receiver_code}.{method_name}()'")
        
        # Conservative approach: assume it MIGHT be dangerous
        # But reduce confidence to signal uncertainty
        return ReceiverClassification(
            receiver_type=ReceiverType.UNKNOWN,
            confidence=0.5,  # 50% confidence — needs manual verification
            reasoning=f"Cannot determine receiver type for '{receiver_code}' — manual verification needed",
            is_dangerous_for_method=True  # Assume dangerous until proven safe
        )
    
    def _matches_patterns(self, text: str, patterns: Set[str]) -> bool:
        """Check if text matches any pattern in the set"""
        for pattern in patterns:
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    return True
            except re.error:
                # If pattern is invalid regex, fall back to substring match
                if pattern.lower() in text:
                    return True
        return False
    
    def should_gate_finding(
        self,
        receiver_code: str,
        method_name: str,
        sink_category: str
    ) -> Tuple[bool, float, str]:
        """
        Determine if a finding should be gated (suppressed or reduced confidence).
        
        Args:
            receiver_code: The receiver expression
            method_name: The method being called
            sink_category: The sink category (e.g., "nosql_injection", "xss")
        
        Returns:
            (should_suppress, confidence_multiplier, reasoning)
        
        Bug bounty hunter interpretation:
        - should_suppress=True → Drop the finding entirely (safe receiver)
        - should_suppress=False, confidence_multiplier=1.0 → Keep at full confidence (dangerous)
        - should_suppress=False, confidence_multiplier=0.5 → Keep but reduce confidence (uncertain)
        """
        
        classification = self.classify_receiver(receiver_code, method_name)
        
        # If receiver is definitely safe, suppress the finding
        if classification.receiver_type in {ReceiverType.SAFE_BUILTIN, ReceiverType.SAFE_LIBRARY}:
            return (
                True,
                0.0,
                f"Suppressed: {classification.reasoning}"
            )
        
        # If receiver is dangerous for this method, keep at full confidence
        if classification.is_dangerous_for_method:
            return (
                False,
                1.0,
                f"Confirmed dangerous: {classification.reasoning}"
            )
        
        # If receiver type doesn't match sink category, suppress
        # Example: DOM_ELEMENT receiver for NoSQL sink → not relevant
        if not self._receiver_matches_sink_category(classification.receiver_type, sink_category):
            return (
                True,
                0.0,
                f"Suppressed: Receiver type {classification.receiver_type.value} not relevant for {sink_category}"
            )
        
        # UNKNOWN receiver — apply strict mode policy
        if classification.receiver_type == ReceiverType.UNKNOWN:
            if self.strict_mode:
                # Strict mode: drop uncertain findings
                return (
                    True,
                    0.0,
                    f"Suppressed in strict mode: {classification.reasoning}"
                )
            else:
                # Conservative mode: keep but reduce confidence
                return (
                    False,
                    classification.confidence,  # 0.5 for unknown
                    f"Reduced confidence: {classification.reasoning}"
                )
        
        # Default: keep finding
        return (False, classification.confidence, classification.reasoning)
    
    def _receiver_matches_sink_category(self, receiver_type: ReceiverType, sink_category: str) -> bool:
        """Check if receiver type is relevant for sink category"""
        sink_lower = sink_category.lower()
        
        if receiver_type == ReceiverType.DATABASE:
            return any(x in sink_lower for x in ['sql', 'nosql', 'injection', 'query'])
        
        if receiver_type == ReceiverType.HTTP_CLIENT:
            return any(x in sink_lower for x in ['ssrf', 'redirect', 'request'])
        
        if receiver_type == ReceiverType.FILE_SYSTEM:
            return any(x in sink_lower for x in ['path', 'traversal', 'file'])
        
        if receiver_type == ReceiverType.COMMAND_EXEC:
            return any(x in sink_lower for x in ['command', 'injection', 'exec'])
        
        if receiver_type == ReceiverType.DOM_ELEMENT:
            return any(x in sink_lower for x in ['xss', 'html', 'dom'])
        
        # Unknown or other types — assume relevant
        return True
