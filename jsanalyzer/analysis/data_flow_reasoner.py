"""
Data Flow Reasoner Module for Phase 4

Classifies variables based on actual data flow, not keywords.
Replaces keyword-based VariableSemantics with true semantic analysis.

This eliminates false positives like:
- userService.getUser() flagged as XSS (contains "user")
- cleanData flagged as sanitized (contains "clean")

Author: JSAnalyzer Phase 4
"""

import logging
from dataclasses import dataclass
from typing import Dict, List, Set, Optional, Any
from enum import Enum

logger = logging.getLogger(__name__)


class Classification(Enum):
    """Variable classification based on data flow."""
    USER_CONTROLLED = "user_controlled"      # Flows from user input
    SERVER_CONTROLLED = "server_controlled"  # Flows from DB/API responses
    CONSTANT = "constant"                    # Literal values, config
    DERIVED = "derived"                      # Computed from other vars
    UNKNOWN = "unknown"                      # Cannot determine


# Patterns that indicate server-controlled data sources
SERVER_DATA_SOURCES = {
    # Database operations
    'db.query', 'db.get', 'db.find', 'db.findOne', 'db.select',
    'database.query', 'database.get', 'database.find',
    'collection.find', 'collection.findOne', 'collection.get',
    'model.find', 'model.findOne', 'model.get',
    
    # ORM methods
    'User.find', 'User.findOne', 'User.get', 'User.findById',
    '.findById', '.findByPk', '.findAll', '.findAndCountAll',
    
    # API responses
    'fetch', 'axios.get', 'axios.post', 'http.get', 'http.post',
    'request.get', 'request.post',
    
    # File system (server-controlled)
    'fs.readFile', 'fs.readFileSync', 'readFile', 'readFileSync',
    
    # Environment/config
    'process.env', 'config.get', 'getConfig',
}

# Patterns that indicate user-controlled data sources
USER_DATA_SOURCES = {
    # HTTP request data
    'req.body', 'req.query', 'req.params', 'req.cookies', 'req.headers',
    'request.body', 'request.query', 'request.params',
    
    # URL/location
    'location.hash', 'location.search', 'location.href',
    'window.location', 'document.location',
    
    # DOM input
    'document.getElementById', 'document.querySelector',
    '.value', '.innerHTML', '.textContent',
    
    # WebSocket/postMessage
    'socket.on', 'ws.on', 'event.data', 'message.data',
}


@dataclass
class ClassificationResult:
    """Result of variable classification."""
    classification: Classification
    confidence: float  # 0.0 - 1.0
    reasoning: str
    source_node: Optional[Any] = None


class DataFlowReasoner:
    """
    Classifies variables based on data flow analysis.
    
    Traces variables backwards through assignments to determine
    their true source, not just keyword matching.
    """
    
    def __init__(self, ast_parser):
        """
        Initialize DataFlowReasoner.
        
        Args:
            ast_parser: ASTParser instance for walking the AST
        """
        self.parser = ast_parser
        self._classification_cache: Dict[str, ClassificationResult] = {}
        self._max_trace_depth = 15
    
    def classify_variable(self, var_name: str, context_node: Any = None, 
                         depth: int = 0) -> ClassificationResult:
        """
        Classify a variable based on its data flow.
        
        Args:
            var_name: Variable name to classify
            context_node: AST node for context
            depth: Current trace depth
        
        Returns:
            ClassificationResult with classification and reasoning
        """
        # Check cache
        cache_key = f"{var_name}_{id(context_node) if context_node else 0}"
        if cache_key in self._classification_cache:
            return self._classification_cache[cache_key]
        
        # Prevent infinite recursion
        if depth > self._max_trace_depth:
            result = ClassificationResult(
                classification=Classification.UNKNOWN,
                confidence=0.3,
                reasoning="Trace depth exceeded"
            )
            self._classification_cache[cache_key] = result
            return result
        
        try:
            # 1. Check if it's a direct user input source
            if self._is_user_source(var_name):
                result = ClassificationResult(
                    classification=Classification.USER_CONTROLLED,
                    confidence=1.0,
                    reasoning=f"Direct user input: {var_name}"
                )
                self._classification_cache[cache_key] = result
                return result
            
            # 2. Check if it's a server data source
            if self._is_server_source(var_name):
                result = ClassificationResult(
                    classification=Classification.SERVER_CONTROLLED,
                    confidence=1.0,
                    reasoning=f"Server data source: {var_name}"
                )
                self._classification_cache[cache_key] = result
                return result
            
            # 3. Check if it's a constant
            if context_node and self._is_constant(context_node):
                result = ClassificationResult(
                    classification=Classification.CONSTANT,
                    confidence=1.0,
                    reasoning="Literal value or constant"
                )
                self._classification_cache[cache_key] = result
                return result
            
            # 4. Trace through assignments (if context available)
            if context_node:
                traced = self._trace_assignment(var_name, context_node, depth)
                if traced:
                    self._classification_cache[cache_key] = traced
                    return traced
            
            # 5. Heuristic classification based on naming patterns
            heuristic = self._heuristic_classification(var_name)
            self._classification_cache[cache_key] = heuristic
            return heuristic
            
        except Exception as e:
            logger.debug(f"Error classifying {var_name}: {e}")
            result = ClassificationResult(
                classification=Classification.UNKNOWN,
                confidence=0.3,
                reasoning=f"Classification error: {e}"
            )
            return result
    
    def _is_user_source(self, var_name: str) -> bool:
        """Check if variable name matches user input patterns."""
        var_lower = var_name.lower()
        
        # Direct match
        for pattern in USER_DATA_SOURCES:
            if pattern in var_lower:
                return True
        
        # Property access patterns
        if any(var_lower.startswith(p) for p in ['req.', 'request.', 'location.', 'event.', 'message.']):
            return True
        
        return False
    
    def _is_server_source(self, var_name: str) -> bool:
        """Check if variable name matches server data patterns."""
        var_lower = var_name.lower()
        
        # Direct match
        for pattern in SERVER_DATA_SOURCES:
            if pattern in var_lower:
                return True
        
        # Database/API call patterns
        if any(keyword in var_lower for keyword in ['db.', 'database.', 'model.', 'collection.']):
            if any(method in var_lower for method in ['find', 'get', 'query', 'select']):
                return True
        
        return False
    
    def _is_constant(self, node: Any) -> bool:
        """Check if node represents a constant value."""
        if not node:
            return False
        
        node_type = getattr(node, 'type', None)
        
        # Literal types
        if node_type in ('Literal', 'StringLiteral', 'NumericLiteral', 'BooleanLiteral'):
            return True
        
        # Check for literal values
        if hasattr(node, 'value'):
            value = node.value
            if isinstance(value, (str, int, float, bool)) or value is None:
                return True
        
        # Object/Array literals (empty or with literal values)
        if node_type in ('ObjectExpression', 'ArrayExpression'):
            return True
        
        return False
    
    def _trace_assignment(self, var_name: str, context_node: Any, 
                         depth: int) -> Optional[ClassificationResult]:
        """
        Trace variable through assignments to find its source.
        
        Args:
            var_name: Variable to trace
            context_node: Current AST node
            depth: Current trace depth
        
        Returns:
            ClassificationResult if source found, None otherwise
        """
        try:
            # Look for variable declarator or assignment
            # This is a simplified trace - in production, we'd use the symbol table
            
            # Check if this is a call expression (function return value)
            if hasattr(context_node, 'type'):
                if context_node.type == 'CallExpression':
                    callee_name = self._get_callee_name(context_node)
                    if callee_name:
                        # Check if it's a server data source
                        if self._is_server_source(callee_name):
                            return ClassificationResult(
                                classification=Classification.SERVER_CONTROLLED,
                                confidence=0.9,
                                reasoning=f"Return value from server call: {callee_name}"
                            )
                        
                        # Check if it's a user data source
                        if self._is_user_source(callee_name):
                            return ClassificationResult(
                                classification=Classification.USER_CONTROLLED,
                                confidence=0.9,
                                reasoning=f"Return value from user input: {callee_name}"
                            )
                
                # Check if it's a member expression (property access)
                elif context_node.type == 'MemberExpression':
                    obj_name = self._get_object_name(context_node)
                    if obj_name:
                        # Recursively classify the object
                        obj_classification = self.classify_variable(obj_name, None, depth + 1)
                        
                        # Property inherits classification from object
                        return ClassificationResult(
                            classification=obj_classification.classification,
                            confidence=obj_classification.confidence * 0.9,
                            reasoning=f"Property of {obj_classification.classification.value}: {obj_name}"
                        )
            
            return None
            
        except Exception as e:
            logger.debug(f"Error tracing assignment for {var_name}: {e}")
            return None
    
    def _get_callee_name(self, call_node: Any) -> Optional[str]:
        """Extract callee name from CallExpression."""
        try:
            if not hasattr(call_node, 'callee'):
                return None
            
            callee = call_node.callee
            
            # Simple identifier: func()
            if hasattr(callee, 'type') and callee.type == 'Identifier':
                return getattr(callee, 'name', None)
            
            # Member expression: obj.method()
            elif hasattr(callee, 'type') and callee.type == 'MemberExpression':
                parts = []
                current = callee
                
                while current:
                    if hasattr(current, 'property'):
                        prop = current.property
                        if hasattr(prop, 'name'):
                            parts.insert(0, prop.name)
                    
                    if hasattr(current, 'object'):
                        obj = current.object
                        if hasattr(obj, 'type') and obj.type == 'Identifier':
                            if hasattr(obj, 'name'):
                                parts.insert(0, obj.name)
                            break
                        elif hasattr(obj, 'type') and obj.type == 'MemberExpression':
                            current = obj
                        else:
                            break
                    else:
                        break
                
                return '.'.join(parts) if parts else None
            
            return None
            
        except Exception as e:
            logger.debug(f"Error getting callee name: {e}")
            return None
    
    def _get_object_name(self, member_node: Any) -> Optional[str]:
        """Extract object name from MemberExpression."""
        try:
            if not hasattr(member_node, 'object'):
                return None
            
            obj = member_node.object
            
            # Simple identifier
            if hasattr(obj, 'type') and obj.type == 'Identifier':
                return getattr(obj, 'name', None)
            
            # Nested member expression
            elif hasattr(obj, 'type') and obj.type == 'MemberExpression':
                # Recursively build the full path
                parts = []
                current = obj
                
                while current:
                    if hasattr(current, 'property'):
                        prop = current.property
                        if hasattr(prop, 'name'):
                            parts.insert(0, prop.name)
                    
                    if hasattr(current, 'object'):
                        obj_inner = current.object
                        if hasattr(obj_inner, 'type') and obj_inner.type == 'Identifier':
                            if hasattr(obj_inner, 'name'):
                                parts.insert(0, obj_inner.name)
                            break
                        elif hasattr(obj_inner, 'type') and obj_inner.type == 'MemberExpression':
                            current = obj_inner
                        else:
                            break
                    else:
                        break
                
                return '.'.join(parts) if parts else None
            
            return None
            
        except Exception as e:
            logger.debug(f"Error getting object name: {e}")
            return None
    
    def _heuristic_classification(self, var_name: str) -> ClassificationResult:
        """
        Fallback heuristic classification based on naming patterns.
        
        This is a last resort when data flow analysis fails.
        Uses conservative confidence scores.
        """
        var_lower = var_name.lower()
        
        # User input indicators (conservative)
        user_keywords = ['input', 'param', 'query', 'hash', 'search', 'cookie']
        if any(keyword in var_lower for keyword in user_keywords):
            return ClassificationResult(
                classification=Classification.USER_CONTROLLED,
                confidence=0.6,
                reasoning=f"Heuristic: name suggests user input ({var_name})"
            )
        
        # Server data indicators (conservative)
        server_keywords = ['response', 'result', 'data', 'record', 'row']
        if any(keyword in var_lower for keyword in server_keywords):
            return ClassificationResult(
                classification=Classification.SERVER_CONTROLLED,
                confidence=0.5,
                reasoning=f"Heuristic: name suggests server data ({var_name})"
            )
        
        # Default: unknown
        return ClassificationResult(
            classification=Classification.UNKNOWN,
            confidence=0.3,
            reasoning=f"Cannot determine classification for {var_name}"
        )
    
    def clear_cache(self) -> None:
        """Clear classification cache."""
        self._classification_cache.clear()
