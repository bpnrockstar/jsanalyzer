"""
ExecutionContextDetector - Determines if JS code runs in browser or Node.js.

Uses weighted indicator scoring to classify files as:
- CLIENT_BROWSER: webpack bundles, React apps, DOM manipulation
- SERVER_NODE: Express, fs/child_process, req/res patterns
- UNIVERSAL: Both client and server indicators present
- UNKNOWN: Insufficient signals

This enables skipping irrelevant detectors (e.g., NoSQL injection on browser code).
"""

import logging
from enum import Enum
from typing import Dict, Tuple, Set

logger = logging.getLogger(__name__)


class ExecutionContext(Enum):
    """Execution context for a JavaScript file."""
    CLIENT_BROWSER = "client_browser"
    SERVER_NODE = "server_node"
    UNIVERSAL = "universal"
    UNKNOWN = "unknown"


# Weighted indicators for context detection
# Higher weight = stronger signal

CLIENT_INDICATORS: Dict[str, int] = {
    # Strong signals (weight 5) - unambiguously client-side
    "webpackJsonp": 5,
    "webpackChunk": 5,
    "__webpack_require__": 5,
    "document.getElementById": 5,
    "document.querySelector": 5,
    "window.addEventListener": 5,
    "React.createElement": 5,
    "ReactDOM.render": 5,
    "createRoot": 5,
    "Vue.component": 5,
    "angular.module": 5,

    # Medium signals (weight 3)
    "document.": 3,
    "window.": 3,
    "navigator.": 3,
    "localStorage": 3,
    "sessionStorage": 3,
    "XMLHttpRequest": 3,
    "innerHTML": 3,
    "addEventListener": 3,
    "createElement": 3,
    "querySelector": 3,
    "classList": 3,
    "getBoundingClientRect": 3,
    "requestAnimationFrame": 3,
    "history.pushState": 3,

    # Weak signals (weight 1)
    "console.log": 1,
    "fetch(": 1,
    "Promise": 1,
    "async ": 1,
}

SERVER_INDICATORS: Dict[str, int] = {
    # Strong signals (weight 5) - unambiguously server-side
    "require('fs')": 5,
    'require("fs")': 5,
    "require('child_process')": 5,
    'require("child_process")': 5,
    "require('http')": 5,
    'require("http")': 5,
    "require('express')": 5,
    'require("express")': 5,
    "require('path')": 5,
    'require("path")': 5,
    "express()": 5,
    "app.listen": 5,
    "module.exports": 5,
    "process.env": 5,
    "req.body": 5,
    "res.send": 5,
    "res.json": 5,
    "res.status": 5,

    # Medium signals (weight 3)
    "require(": 3,
    "process.": 3,
    "__dirname": 3,
    "__filename": 3,
    "Buffer.": 3,
    "stream.": 3,
    "fs.readFile": 3,
    "fs.writeFile": 3,
    "mongoose.": 3,
    "sequelize.": 3,
    "knex(": 3,

    # Weak signals (weight 1)
    "exports.": 1,
    "global.": 1,
}

# Which vulnerability types are applicable per execution context
# Empty set means ALL vulns are applicable (no filtering)
CONTEXT_VULN_MATRIX: Dict[ExecutionContext, Set[str]] = {
    ExecutionContext.CLIENT_BROWSER: {
        # Client-side vulnerabilities
        "dom_xss", "reflected_xss", "stored_xss",
        "open_redirect",
        "prototype_pollution",
        "insecure_postmessage",
        "clickjacking",
        "tabnabbing",
        "cors_misconfiguration",
        "hardcoded_secret",
        "sensitive_data_exposure",
        "insecure_storage",
        "ssrf",  # Client-side request forgery is real
        "csrf",
        "sri_missing",
        "weak_crypto",
        "redos",
        "configuration",
        "info_disclosure",
        "jwt_vulnerability",
        "websocket_issue",
        "other",
    },
    ExecutionContext.SERVER_NODE: {
        # Server-side vulnerabilities
        "sql_injection", "nosql_injection",
        "command_injection",
        "path_traversal",
        "ssrf",
        "xxe",
        "template_injection",
        "insecure_deserialization",
        "header_injection",
        "ldap_injection",
        "xpath_injection",
        "sandbox_escape",
        "hardcoded_secret",
        "sensitive_data_exposure",
        "prototype_pollution",
        "auth_bypass",
        "idor",
        "race_condition",
        "dos",
        "configuration",
        "weak_crypto",
        "redos",
        "info_disclosure",
        "jwt_vulnerability",
        "graphql_issue",
        "websocket_issue",
        "server_side",  # General category for unified server-side detectors
        "other",
    },
    ExecutionContext.UNIVERSAL: set(),  # Empty = all vulns applicable
    ExecutionContext.UNKNOWN: set(),    # Empty = all vulns applicable
}

# Map detector class names to the vulnerability types they detect
DETECTOR_VULN_MAP: Dict[str, str] = {
    # Server-side only detectors (these get skipped on CLIENT_BROWSER)
    "NoSQLInjectionDetector": "nosql_injection",
    "SQLInjectionDetector": "sql_injection",
    "ServerSideJSInjectionDetector": "command_injection",
    "LDAPInjectionDetector": "ldap_injection",
    "XPathInjectionDetector": "xpath_injection",
    "XXEDetector": "xxe",
    "PathTraversalDetector": "path_traversal",

    # Unified server-side detectors (produce multiple server-side vuln types)
    "ServerSideVulnerabilityDetector": "server_side",
    "HighRecallServerSideDetector": "server_side",

    # Client-side only detectors (these get skipped on SERVER_NODE)
    "DOMXSSDetector": "dom_xss",
    "PostMessageDetector": "insecure_postmessage",
    "ClickjackingDetector": "clickjacking",
    "TabnabbingDetector": "tabnabbing",
    "SRIDetector": "sri_missing",

    # Universal detectors (these run everywhere - not in this map)
    # SecretsDetector, PrototypePollutionDetector, EvalDetector, etc.
}


class ExecutionContextDetector:
    """
    Detects JavaScript execution context using weighted indicator scoring.

    Scans the first 10KB of source code for client/server indicators,
    sums their weights, and classifies the file. This enables skipping
    irrelevant detectors (e.g., SQL injection on a React webpack bundle).
    """

    def detect_context(self, source_code: str) -> Tuple[ExecutionContext, float]:
        """
        Detect execution context from source code.

        Args:
            source_code: JavaScript source code

        Returns:
            Tuple of (ExecutionContext, confidence_score 0.0-1.0)
        """
        # Check first 10KB for speed (indicators are usually at the top)
        head = source_code[:10000]

        client_score = 0
        server_score = 0

        for pattern, weight in CLIENT_INDICATORS.items():
            if pattern in head:
                client_score += weight

        for pattern, weight in SERVER_INDICATORS.items():
            if pattern in head:
                server_score += weight

        total = client_score + server_score
        if total == 0:
            return ExecutionContext.UNKNOWN, 0.0

        # Decision logic
        if client_score > server_score * 2:
            confidence = client_score / total
            context = ExecutionContext.CLIENT_BROWSER
        elif server_score > client_score * 2:
            confidence = server_score / total
            context = ExecutionContext.SERVER_NODE
        elif client_score > 0 and server_score > 0:
            # Mixed signals - could be isomorphic/universal code
            confidence = 0.5
            context = ExecutionContext.UNIVERSAL
        else:
            confidence = 0.0
            context = ExecutionContext.UNKNOWN

        logger.debug(
            f"Context detection: {context.value} "
            f"(client={client_score}, server={server_score}, confidence={confidence:.2f})"
        )
        return context, confidence

    def should_skip_detector(self, detector_class_name: str,
                              context: ExecutionContext) -> bool:
        """
        Check if a detector should be skipped for this execution context.

        Args:
            detector_class_name: Name of the detector class (e.g., "NoSQLInjectionDetector")
            context: Detected execution context

        Returns:
            True if detector is irrelevant for this context
        """
        # When unsure, run everything
        if context in (ExecutionContext.UNIVERSAL, ExecutionContext.UNKNOWN):
            return False

        # Look up what vuln type this detector finds
        vuln_type = DETECTOR_VULN_MAP.get(detector_class_name)
        if not vuln_type:
            return False  # Unknown detector - run it (safe default)

        # Check if that vuln type is applicable in this context
        applicable = CONTEXT_VULN_MATRIX.get(context, set())
        if not applicable:
            return False  # Empty set = all applicable

        should_skip = vuln_type not in applicable
        if should_skip:
            logger.debug(
                f"Skipping {detector_class_name} ({vuln_type}) - "
                f"not applicable for {context.value}"
            )
        return should_skip
