"""
Service Worker Abuse Detector.
Detects insecure Service Worker registrations and cache poisoning vectors.

Service Workers are powerful browser APIs that intercept network requests.
When misconfigured, they enable persistent XSS, phishing, and data exfiltration.
"""

import re
import logging
from typing import List, Any

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)


class ServiceWorkerDetector:
    """
    Detects Service Worker abuse vulnerabilities.
    
    Identifies:
    - Service Worker registration with user-controlled scope/URL
    - Cache poisoning via Cache API (caches.put/addAll with untrusted responses)
    - Overly broad fetch event interception (hijacking all requests)
    - importScripts from user-controlled or HTTP URLs
    - Background Sync / Push API abuse for persistent tracking
    """
    
    def __init__(self):
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        
        self.source_code = source_code
        findings: List[Finding] = []
        lines = source_code.split('\n')
        
        # Pattern 1: Insecure SW registration
        findings.extend(self._detect_insecure_registration(lines, file_path))
        
        # Pattern 2: Cache poisoning
        findings.extend(self._detect_cache_poisoning(lines, file_path))
        
        # Pattern 3: importScripts from unsafe sources
        findings.extend(self._detect_unsafe_imports(lines, file_path))
        
        # Pattern 4: Overly broad fetch interception
        findings.extend(self._detect_broad_interception(lines, file_path))
        
        # Pattern 5: Persistent tracking via SW
        findings.extend(self._detect_persistent_tracking(lines, file_path))
        
        return findings
    
    def _detect_insecure_registration(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect Service Worker registration with user-controlled URL."""
        findings: List[Finding] = []
        
        # Pattern: navigator.serviceWorker.register(userInput)
        reg_pattern = re.compile(
            r'navigator\.serviceWorker\.register\s*\(\s*(\w+)',
        )
        
        # Known user-input sources  
        user_sources = {
            'location', 'window.location', 'document.location',
            'search', 'hash', 'params', 'query', 'input', 'url',
        }
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            m = reg_pattern.search(line)
            if not m:
                continue
            
            arg = m.group(1)
            
            # Check if the argument is a static string (safe) or a variable (potentially unsafe)
            is_static = re.search(
                r'register\s*\(\s*["\']', line
            )
            if is_static:
                continue
            
            # Check if it might be user-controlled  
            is_user_controlled = any(src in line.lower() for src in user_sources)
            
            snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
            
            severity = Severity.CRITICAL if is_user_controlled else Severity.HIGH
            finding = Finding(
                vulnerability_type=VulnerabilityType.DOM_XSS,
                title="Service Worker: Dynamic registration URL",
                description=(
                    f"Service Worker registered with dynamic URL variable '{arg}'. "
                    f"If an attacker can control this URL, they can register a malicious "
                    f"Service Worker that intercepts all network requests, enabling "
                    f"persistent XSS, credential theft, and phishing."
                ),
                severity=severity,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=i + 1,
                    line_end=i + 3,
                    code_snippet=snippet,
                ),
                metadata={
                    "vuln_subtype": "sw_insecure_registration",
                    "argument": arg,
                    "is_user_controlled": is_user_controlled,
                    "fix": "Use a static, hardcoded Service Worker URL",
                }
            )
            finding.add_gate_result(GateResult(
                "Gate 1: AST Pattern", True, 0.90,
                f"Dynamic SW registration with variable '{arg}'", {}
            ))
            finding.add_gate_result(GateResult(
                "Gate 2: Context", True, 0.85 if is_user_controlled else 0.70,
                "User-controlled" if is_user_controlled else "Dynamic variable", {}
            ))
            finding.add_gate_result(GateResult(
                "Gate 3: Exploitability", True, 0.90,
                "SW controls all network requests — persistent compromise", {}
            ))
            findings.append(finding)
        
        return findings
    
    def _detect_cache_poisoning(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect Cache API usage that could enable cache poisoning."""
        findings: List[Finding] = []
        
        # Pattern: caches.put() or cache.put() with external/dynamic URLs
        cache_put_pattern = re.compile(
            r'(?:caches?\.put|caches?\.addAll)\s*\(',
        )
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            m = cache_put_pattern.search(line)
            if not m:
                continue
            
            # Check if the response is validated
            has_ok_check = False
            context_range = lines[max(0, i-5):min(len(lines), i+5)]
            context_text = '\n'.join(context_range)
            
            if re.search(r'response\.ok|response\.status\s*===?\s*200|\.clone\(\)', context_text):
                has_ok_check = True
            
            if has_ok_check:
                continue  # Response is validated, less risky
            
            snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
            finding = Finding(
                vulnerability_type=VulnerabilityType.CONFIGURATION,
                title="Service Worker: Cache poisoning risk",
                description=(
                    "Cache API stores responses without proper validation. "
                    "If an attacker can poison the cache (e.g., via MITM or "
                    "DNS rebinding), the Service Worker will serve malicious "
                    "content from cache, persisting across page reloads."
                ),
                severity=Severity.MEDIUM,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=i + 1,
                    line_end=i + 3,
                    code_snippet=snippet,
                ),
                metadata={
                    "vuln_subtype": "sw_cache_poisoning",
                    "fix": "Validate response.ok before caching; use HTTPS only",
                }
            )
            finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.80, "Unvalidated cache.put()", {}))
            finding.add_gate_result(GateResult("Gate 2: Context", True, 0.75, "No response.ok check", {}))
            finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.70, "Cache poisoning persists", {}))
            findings.append(finding)
        
        return findings
    
    def _detect_unsafe_imports(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect importScripts from unsafe sources."""
        findings: List[Finding] = []
        
        import_pattern = re.compile(r'importScripts\s*\(\s*(.+?)\)')
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            m = import_pattern.search(line)
            if not m:
                continue
            
            arg = m.group(1).strip()
            
            # Check for HTTP (non-HTTPS) URLs
            is_http = 'http://' in arg
            # Check for dynamic variable (not a static string)
            is_dynamic = not (arg.startswith('"') or arg.startswith("'") or arg.startswith('`'))
            
            if not is_http and not is_dynamic:
                continue
            
            snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
            
            reason = "HTTP URL" if is_http else "dynamic variable"
            finding = Finding(
                vulnerability_type=VulnerabilityType.DOM_XSS,
                title=f"Service Worker: importScripts from {reason}",
                description=(
                    f"Service Worker imports scripts from {reason}: {arg}. "
                    f"This allows code injection into the Service Worker context, "
                    f"which has full control over network requests and caching."
                ),
                severity=Severity.CRITICAL if is_dynamic else Severity.HIGH,
                source_url=file_path,
                location=Location(
                    file_path=file_path,
                    line_start=i + 1,
                    line_end=i + 3,
                    code_snippet=snippet,
                ),
                metadata={
                    "vuln_subtype": "sw_unsafe_import",
                    "import_arg": arg,
                    "fix": "Use static HTTPS URLs for importScripts()",
                }
            )
            finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.90, f"importScripts with {reason}", {}))
            finding.add_gate_result(GateResult("Gate 2: Context", True, 0.85, "SW context = full network control", {}))
            finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.85, "Code injection in SW", {}))
            findings.append(finding)
        
        return findings
    
    def _detect_broad_interception(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect overly broad fetch event interception."""
        findings: List[Finding] = []
        
        # Pattern: fetch event listener that responds to everything
        fetch_listener = re.compile(
            r'addEventListener\s*\(\s*["\']fetch["\']'
        )
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            m = fetch_listener.search(line)
            if not m:
                continue
            
            # Check if there's URL filtering in the handler
            context_range = lines[i:min(len(lines), i + 20)]
            context_text = '\n'.join(context_range)
            
            has_url_filter = bool(re.search(
                r'event\.request\.url\.(?:includes|startsWith|match|indexOf)|'
                r'new URL\(event\.request\.url\)',
                context_text
            ))
            
            if has_url_filter:
                continue  # Handler filters URLs, not overly broad
            
            # Check if it forwards credentials
            forwards_creds = bool(re.search(
                r'credentials\s*:\s*["\']include["\']|'
                r'event\.request\.headers',
                context_text
            ))
            
            if forwards_creds:
                snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+5)])
                finding = Finding(
                    vulnerability_type=VulnerabilityType.CONFIGURATION,
                    title="Service Worker: Broad fetch interception with credentials",
                    description=(
                        "Service Worker intercepts all fetch events and forwards "
                        "credentials without URL filtering. If the SW script is "
                        "compromised, all authenticated requests can be hijacked."
                    ),
                    severity=Severity.HIGH,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=i + 1,
                        line_end=i + 5,
                        code_snippet=snippet,
                    ),
                    metadata={
                        "vuln_subtype": "sw_broad_interception",
                        "fix": "Filter request URLs in fetch handler; limit scope",
                    }
                )
                finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.80, "Unfiltered fetch handler", {}))
                finding.add_gate_result(GateResult("Gate 2: Context", True, 0.80, "Credentials forwarded", {}))
                finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.75, "Request hijacking risk", {}))
                findings.append(finding)
        
        return findings
    
    def _detect_persistent_tracking(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect persistent tracking via Service Worker Push/Sync APIs."""
        findings: List[Finding] = []
        
        tracking_patterns = [
            (re.compile(r'addEventListener\s*\(\s*["\']push["\']'), "Push API"),
            (re.compile(r'registration\.sync\.register|addEventListener\s*\(\s*["\']sync["\']'), "Background Sync"),
            (re.compile(r'registration\.periodicSync'), "Periodic Background Sync"),
        ]
        
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('//'):
                continue
            
            for pattern, api_name in tracking_patterns:
                m = pattern.search(line)
                if not m:
                    continue
                
                # Check if it sends data to external servers
                context_range = lines[i:min(len(lines), i + 15)]
                context_text = '\n'.join(context_range)
                
                sends_data = bool(re.search(
                    r'fetch\s*\(|XMLHttpRequest|navigator\.sendBeacon|'
                    r'analytics|tracking|telemetry',
                    context_text, re.IGNORECASE
                ))
                
                if sends_data:
                    snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.INFO_DISCLOSURE,
                        title=f"Service Worker: Persistent tracking via {api_name}",
                        description=(
                            f"Service Worker uses {api_name} to send data even when "
                            f"the page is closed. This enables persistent user tracking "
                            f"that survives tab/browser closure."
                        ),
                        severity=Severity.LOW,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i + 1,
                            line_end=i + 3,
                            code_snippet=snippet,
                        ),
                        metadata={
                            "vuln_subtype": "sw_persistent_tracking",
                            "api": api_name,
                        }
                    )
                    finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.80, f"{api_name} usage", {}))
                    finding.add_gate_result(GateResult("Gate 2: Context", True, 0.75, "Data sent to server", {}))
                    finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.70, "Persists after page close", {}))
                    findings.append(finding)
        
        return findings
