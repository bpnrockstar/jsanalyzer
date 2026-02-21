"""
DOM Clobbering Detector.
Detects patterns where DOM elements can override JavaScript globals,
potentially leading to XSS, open redirect, or logic bypass.

DOM Clobbering occurs when HTML elements with id/name attributes
shadow global variables that JavaScript code relies on.
"""

import re
import logging
from typing import List, Any, Set

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)

# Globals commonly targeted by DOM Clobbering
CLOBBERABLE_GLOBALS = {
    'location', 'href', 'src', 'action', 'formAction', 'data',
    'origin', 'hostname', 'pathname', 'protocol', 'search', 'hash',
    'toString', 'valueOf', 'constructor', 'URL', 'baseURI',
}

# Sinks where clobbered values become dangerous
CLOBBER_SINKS = {
    'innerHTML', 'outerHTML', 'document.write', 'document.writeln',
    'eval', 'setTimeout', 'setInterval', 'Function',
    'location.href', 'location.assign', 'location.replace',
    'window.open', 'fetch', 'XMLHttpRequest',
    'a.href', 'script.src', 'iframe.src', 'img.src',
}


class DOMClobberingDetector:
    """
    Detects DOM Clobbering vulnerabilities.
    
    Identifies:
    - document.getElementById / getElementsByName used in sinks
    - Global variable access that can be clobbered via named DOM elements
    - Form element clobbering (form.action, form.method overrides)
    - Anchor element href clobbering (a.href for toString abuse)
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
        
        # Pattern 1: getElementById result used in a sink
        findings.extend(self._detect_element_to_sink(lines, file_path))
        
        # Pattern 2: Global variable used without typeof/existence check
        findings.extend(self._detect_global_clobber(lines, file_path))
        
        # Pattern 3: Form clobbering (form.action override)
        findings.extend(self._detect_form_clobber(lines, file_path))
        
        return findings
    
    def _detect_element_to_sink(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect getElementById/getElementsByName result flowing to a sink."""
        findings: List[Finding] = []
        
        # Find variables assigned from DOM lookups
        dom_vars: Set[str] = set()
        dom_access_pattern = re.compile(
            r'(?:var|let|const)\s+(\w+)\s*=\s*'
            r'document\.(?:getElementById|getElementsByName|querySelector)\s*\('
        )
        
        for i, line in enumerate(lines):
            m = dom_access_pattern.search(line)
            if m:
                dom_vars.add(m.group(1))
        
        if not dom_vars:
            return findings
        
        # Check if any DOM-sourced variable is used in a sink
        for i, line in enumerate(lines):
            for var in dom_vars:
                for sink in CLOBBER_SINKS:
                    # Check patterns like: element.innerHTML, eval(element), etc.
                    if var in line and sink in line:
                        # Verify it's not just a comment
                        stripped = line.strip()
                        if stripped.startswith('//') or stripped.startswith('*'):
                            continue
                        
                        snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                        finding = Finding(
                            vulnerability_type=VulnerabilityType.DOM_XSS,
                            title=f"DOM Clobbering: Element ID flows to {sink}",
                            description=(
                                f"A DOM element accessed via getElementById/querySelector is used "
                                f"in sink '{sink}'. An attacker who controls HTML (e.g., via "
                                f"user-generated content or injection) can clobber the element's "
                                f"properties to achieve XSS or redirect."
                            ),
                            severity=Severity.HIGH,
                            source_url=file_path,
                            location=Location(
                                file_path=file_path,
                                line_start=i + 1,
                                line_end=i + 3,
                                code_snippet=snippet,
                            ),
                            metadata={
                                "vuln_subtype": "dom_clobbering",
                                "clobbered_var": var,
                                "sink": sink,
                                "fix": "Validate DOM element type and properties before use in sinks",
                            }
                        )
                        finding.add_gate_result(GateResult(
                            "Gate 1: AST Pattern", True, 0.85,
                            f"DOM element '{var}' used in sink '{sink}'", {}
                        ))
                        finding.add_gate_result(GateResult(
                            "Gate 2: Context", True, 0.80,
                            "Element properties can be controlled via HTML injection", {}
                        ))
                        finding.add_gate_result(GateResult(
                            "Gate 3: Exploitability", True, 0.75,
                            "DOM Clobbering attack possible if attacker controls HTML", {}
                        ))
                        findings.append(finding)
        
        return findings
    
    def _detect_global_clobber(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect global variables that can be clobbered by named DOM elements."""
        findings: List[Finding] = []
        
        # Look for window.X or global X access without typeof check
        global_access = re.compile(
            r'(?:window\.(\w+)|(?:^|\s)typeof\s+(\w+)\s*[!=]==?\s*["\']undefined["\'])'
        )
        
        # Track which globals have typeof guards
        guarded: Set[str] = set()
        for line in lines:
            typeof_match = re.search(r'typeof\s+(\w+)\s*[!=]==?\s*["\']undefined["\']', line)
            if typeof_match:
                guarded.add(typeof_match.group(1))
        
        # Find window.X accesses used in sinks without guards
        for i, line in enumerate(lines):
            m = re.search(r'window\.(\w+)', line)
            if not m:
                continue
            
            global_name = m.group(1)
            if global_name in guarded or global_name not in CLOBBERABLE_GLOBALS:
                continue
            
            # Check if used in a dangerous context
            for sink in CLOBBER_SINKS:
                if sink in line:
                    stripped = line.strip()
                    if stripped.startswith('//'):
                        continue
                    
                    snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.DOM_XSS,
                        title=f"DOM Clobbering: window.{global_name} unguarded in sink",
                        description=(
                            f"Global 'window.{global_name}' is used in sink '{sink}' without "
                            f"a typeof guard. An attacker can inject <a id='{global_name}' "
                            f"href='javascript:...'> to clobber this global."
                        ),
                        severity=Severity.HIGH,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=i + 1,
                            line_end=i + 3,
                            code_snippet=snippet,
                        ),
                        metadata={
                            "vuln_subtype": "dom_clobbering_global",
                            "clobbered_global": global_name,
                            "sink": sink,
                        }
                    )
                    finding.add_gate_result(GateResult(
                        "Gate 1: AST Pattern", True, 0.80,
                        f"Unguarded window.{global_name} in sink", {}
                    ))
                    finding.add_gate_result(GateResult(
                        "Gate 2: Context", True, 0.75,
                        "No typeof check found for this global", {}
                    ))
                    finding.add_gate_result(GateResult(
                        "Gate 3: Exploitability", True, 0.70,
                        "Named element can clobber window property", {}
                    ))
                    findings.append(finding)
                    break
        
        return findings
    
    def _detect_form_clobber(self, lines: List[str], file_path: str) -> List[Finding]:
        """Detect form element clobbering (form.action, form.method)."""
        findings: List[Finding] = []
        
        form_clobber_pattern = re.compile(
            r'(?:document\.forms\[\d+\]\.action|'
            r'form\.action|form\.method|'
            r'formElement\.action)\s*(?:=|\.replace|\.assign)',
        )
        
        for i, line in enumerate(lines):
            m = form_clobber_pattern.search(line)
            if m:
                stripped = line.strip()
                if stripped.startswith('//'):
                    continue
                
                snippet = '\n'.join(lines[max(0, i-1):min(len(lines), i+3)])
                finding = Finding(
                    vulnerability_type=VulnerabilityType.DOM_XSS,
                    title="DOM Clobbering: Form action/method override",
                    description=(
                        "Form action or method is being set dynamically. If an attacker "
                        "can inject a named input element (e.g., <input name='action'>), "
                        "form.action returns the input element instead of the URL, "
                        "potentially redirecting form submissions."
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
                        "vuln_subtype": "form_clobbering",
                        "fix": "Use getAttribute('action') instead of form.action",
                    }
                )
                finding.add_gate_result(GateResult(
                    "Gate 1: AST Pattern", True, 0.80,
                    "Dynamic form action access", {}
                ))
                finding.add_gate_result(GateResult(
                    "Gate 2: Context", True, 0.75,
                    "Form element properties are clobberable", {}
                ))
                finding.add_gate_result(GateResult(
                    "Gate 3: Exploitability", True, 0.70,
                    "Input name='action' overrides form.action", {}
                ))
                findings.append(finding)
        
        return findings
