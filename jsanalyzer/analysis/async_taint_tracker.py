"""
Async Taint Tracker Module for Phase 3

Tracks taint through modern async JavaScript patterns:
- Promise chains (.then(), .catch(), Promise.all(), Promise.race())
- Async/await expressions
- Callback parameter taint injection
- Higher-order functions (.map(), .filter(), .reduce())

This enables detection of vulnerabilities in async code that traditional
taint engines miss by losing track at async boundaries.

Author: JSAnalyzer Phase 3
"""

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Any, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class AsyncPatternType(Enum):
    """Type of async pattern."""
    PROMISE_THEN = "promise_then"
    PROMISE_CATCH = "promise_catch"
    PROMISE_ALL = "promise_all"
    PROMISE_RACE = "promise_race"
    AWAIT = "await"
    CALLBACK = "callback"
    ARRAY_METHOD = "array_method"


@dataclass
class PromiseChainLink:
    """
    A link in a Promise chain.
    
    Represents one .then() or .catch() call in a chain.
    """
    promise_node: Any  # The Promise expression (fetch(), etc.)
    callback_node: Optional[Any] = None  # The .then() callback function
    callback_param: Optional[str] = None  # First parameter name
    taint_source: Optional[Any] = None  # Inherited taint
    chain_depth: int = 0  # How many .then() calls deep
    pattern_type: AsyncPatternType = AsyncPatternType.PROMISE_THEN
    
    def __repr__(self) -> str:
        return (
            f"PromiseChainLink(depth={self.chain_depth}, "
            f"param={self.callback_param}, tainted={self.taint_source is not None})"
        )


# Callback taint source map: which APIs make their callback parameters tainted?
CALLBACK_TAINT_SOURCES = {
    # Event listeners - DOM events
    'addEventListener': {
        'message': {
            'param_index': 0,
            'description': 'postMessage XSS/CSRF',
            'requires_origin_check': True,  # If missing, boost confidence
        },
        'click': {'param_index': 0, 'description': 'DOM click event'},
        'input': {'param_index': 0, 'description': 'user input event'},
        'change': {'param_index': 0, 'description': 'user change event'},
        'submit': {'param_index': 0, 'description': 'form submit event'},
    },
    
    # HTTP route handlers (Express, etc.)
    'get': {'param_index': 0, 'description': 'HTTP GET request', 'taint_properties': ['body', 'query', 'params']},
    'post': {'param_index': 0, 'description': 'HTTP POST request', 'taint_properties': ['body', 'query', 'params']},
    'put': {'param_index': 0, 'description': 'HTTP PUT request', 'taint_properties': ['body', 'query', 'params']},
    'delete': {'param_index': 0, 'description': 'HTTP DELETE request', 'taint_properties': ['body', 'query', 'params']},
    'patch': {'param_index': 0, 'description': 'HTTP PATCH request', 'taint_properties': ['body', 'query', 'params']},
    
    # Socket handlers
    'on': {'param_index': 0, 'description': 'socket data'},
    
    # File I/O
    'readFile': {'param_index': 1, 'description': 'file contents'},
    'readFileSync': {'param_index': 0, 'description': 'file contents'},
    
    # Array higher-order functions
    'forEach': {'param_index': 0, 'description': 'array element'},
    'map': {'param_index': 0, 'description': 'array element'},
    'filter': {'param_index': 0, 'description': 'array element'},
    'reduce': {'param_index': 0, 'description': 'accumulator'},
    'find': {'param_index': 0, 'description': 'array element'},
    'findIndex': {'param_index': 0, 'description': 'array element'},
    'some': {'param_index': 0, 'description': 'array element'},
    'every': {'param_index': 0, 'description': 'array element'},
}


class AsyncTaintTracker:
    """
    Tracks taint through async patterns.
    
    Handles Promise chains, async/await, callbacks, and higher-order functions.
    """
    
    def __init__(self, ast_parser):
        """
        Initialize AsyncTaintTracker.
        
        Args:
            ast_parser: ASTParser instance for walking the AST
        """
        self.parser = ast_parser
        self.promise_chains: List[PromiseChainLink] = []
        self.async_sources: Dict[str, Any] = {}  # var -> TaintSource
        self.callback_taints: Dict[str, Any] = {}  # callback_param -> TaintSource
        
    def track_promise_chain(self, call_node: Any, current_taint: Optional[Any] = None) -> Optional[Any]:
        """
        Track taint through a Promise chain.
        
        Example:
            fetch(userUrl)              // Tainted if userUrl is tainted
              .then(r => r.json())      // r inherits taint, r.json() returns tainted
              .then(data => ...)        // data inherits taint
        
        Args:
            call_node: AST node for .then() or .catch() call
            current_taint: Current taint state
        
        Returns:
            TaintSource if tainted, None otherwise
        """
        try:
            # Check if this is a .then() or .catch() call
            callee = call_node.get('callee')
            if not callee or callee.type != 'MemberExpression':
                return None
            
            property_node = callee.get('property')
            if not property_node:
                return None
            
            method_name = property_node.get('name', '')
            if method_name not in ('then', 'catch', 'finally'):
                return None
            
            # Get the object (the Promise being called on)
            obj = callee.get('object')
            if not obj:
                return None
            
            # Get the callback function (first argument)
            args = call_node.get('arguments', [])
            if not args:
                return None
            
            callback = args[0]
            if callback.type not in ('FunctionExpression', 'ArrowFunctionExpression'):
                return None
            
            # Get the callback's first parameter
            params = callback.get('params', [])
            if not params:
                return None
            
            param = params[0]
            param_name = param.get('name') if param.type == 'Identifier' else None
            
            if not param_name:
                return None
            
            # Create chain link
            link = PromiseChainLink(
                promise_node=obj,
                callback_node=callback,
                callback_param=param_name,
                taint_source=current_taint,
                pattern_type=AsyncPatternType.PROMISE_THEN if method_name == 'then' else AsyncPatternType.PROMISE_CATCH
            )
            
            self.promise_chains.append(link)
            
            # If the Promise is tainted, the callback parameter inherits taint
            if current_taint:
                self.callback_taints[param_name] = current_taint
                logger.debug(f"Promise chain: {param_name} inherits taint from {method_name}()")
                return current_taint
            
            return None
            
        except Exception as e:
            logger.debug(f"Error tracking Promise chain: {e}")
            return None
    
    def track_promise_all(self, call_node: Any, tainted_promises: List[Any]) -> Optional[Any]:
        """
        Track taint through Promise.all().
        
        Example:
            Promise.all([p1, p2])  // Result array[i] inherits from promise[i]
        
        Args:
            call_node: AST node for Promise.all() call
            tainted_promises: List of tainted promises in the array
        
        Returns:
            TaintSource if any promise is tainted, None otherwise
        """
        try:
            # If ANY promise in the array is tainted, the result is tainted
            if tainted_promises:
                logger.debug(f"Promise.all() with {len(tainted_promises)} tainted promises")
                return tainted_promises[0]  # Use first tainted promise as source
            return None
        except Exception as e:
            logger.debug(f"Error tracking Promise.all(): {e}")
            return None
    
    def track_promise_race(self, call_node: Any, tainted_promises: List[Any]) -> Optional[Any]:
        """
        Track taint through Promise.race().
        
        Example:
            Promise.race([p1, p2])  // Result inherits from ANY tainted promise
        
        Args:
            call_node: AST node for Promise.race() call
            tainted_promises: List of tainted promises in the array
        
        Returns:
            TaintSource if any promise is tainted, None otherwise
        """
        try:
            # Worst-case: if ANY promise is tainted, result is tainted
            if tainted_promises:
                logger.debug(f"Promise.race() with {len(tainted_promises)} tainted promises")
                return tainted_promises[0]
            return None
        except Exception as e:
            logger.debug(f"Error tracking Promise.race(): {e}")
            return None
    
    def get_callback_taint_info(self, method_name: str, event_type: Optional[str] = None) -> Optional[Dict]:
        """
        Get taint information for a callback parameter.
        
        Args:
            method_name: Method name (e.g., 'addEventListener', 'map')
            event_type: Event type for addEventListener (e.g., 'message')
        
        Returns:
            Dict with taint info, or None
        """
        if method_name not in CALLBACK_TAINT_SOURCES:
            return None
        
        source_info = CALLBACK_TAINT_SOURCES[method_name]
        
        # For addEventListener, check event type
        if method_name == 'addEventListener' and event_type:
            if event_type in source_info:
                return source_info[event_type]
            return None
        
        return source_info
    
    def should_check_origin(self, method_name: str, event_type: Optional[str] = None) -> bool:
        """
        Check if this callback requires origin validation.
        
        Args:
            method_name: Method name
            event_type: Event type for addEventListener
        
        Returns:
            True if origin check is required
        """
        info = self.get_callback_taint_info(method_name, event_type)
        if info and isinstance(info, dict):
            return info.get('requires_origin_check', False)
        return False
    
    def check_origin_validation(self, callback_body: Any) -> bool:
        """
        Check if a postMessage callback validates event.origin.
        
        Args:
            callback_body: AST node for callback body
        
        Returns:
            True if origin check found, False otherwise
        """
        try:
            # Search for: event.origin, e.origin, evt.origin checks
            # This is a simplified check - in production, we'd do deeper analysis
            
            if not callback_body:
                return False
            
            # Walk the callback body looking for origin checks
            for node in self.parser.walk(callback_body):
                # Look for MemberExpression with property 'origin'
                if node.type == 'MemberExpression':
                    prop = node.get('property')
                    if prop and prop.type == 'Identifier' and prop.get('name') == 'origin':
                        logger.debug("Found event.origin check in postMessage handler")
                        return True
            
            return False
            
        except Exception as e:
            logger.debug(f"Error checking origin validation: {e}")
            return False
    
    def track_array_method_taint(self, call_node: Any, array_taint: Optional[Any]) -> Optional[Any]:
        """
        Track taint through array methods (.map(), .filter(), .reduce()).
        
        Examples:
            userArray.map(item => item.name)     // Result array inherits taint
            userArray.filter(x => x.id > 5)      // Result array inherits taint
            userArray.reduce((acc, x) => ...)    // Accumulator inherits taint
        
        Args:
            call_node: AST node for array method call
            array_taint: Taint of the array being operated on
        
        Returns:
            TaintSource if array is tainted, None otherwise
        """
        try:
            if not array_taint:
                return None
            
            # Get method name
            callee = call_node.get('callee')
            if not callee or callee.type != 'MemberExpression':
                return None
            
            property_node = callee.get('property')
            if not property_node:
                return None
            
            method_name = property_node.get('name', '')
            
            # Check if this is a taint-propagating array method
            if method_name in ('map', 'filter', 'reduce', 'forEach', 'find', 'findIndex', 'some', 'every'):
                # Get the callback function
                args = call_node.get('arguments', [])
                if not args:
                    return None
                
                callback = args[0]
                if callback.type not in ('FunctionExpression', 'ArrowFunctionExpression'):
                    return None
                
                # Get callback's first parameter
                params = callback.get('params', [])
                if not params:
                    return None
                
                param = params[0]
                param_name = param.get('name') if param.type == 'Identifier' else None
                
                if param_name:
                    # Callback parameter inherits taint from array
                    self.callback_taints[param_name] = array_taint
                    logger.debug(f"Array.{method_name}(): {param_name} inherits taint from array")
                
                # Result inherits taint
                return array_taint
            
            return None
            
        except Exception as e:
            logger.debug(f"Error tracking array method taint: {e}")
            return None
    
    def is_callback_param_tainted(self, param_name: str) -> Optional[Any]:
        """
        Check if a callback parameter is tainted.
        
        Args:
            param_name: Parameter name
        
        Returns:
            TaintSource if tainted, None otherwise
        """
        return self.callback_taints.get(param_name)
    
    def clear(self) -> None:
        """Clear all tracked state."""
        self.promise_chains.clear()
        self.async_sources.clear()
        self.callback_taints.clear()
