"""
SARIF Report Exporter.
Exports findings to SARIF (Static Analysis Results Interchange Format).

SARIF is the industry standard for static analysis tools, supported by:
- GitHub Security Tab
- Azure DevOps
- VS Code SARIF Viewer
- Many CI/CD pipelines
"""

import json
import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
from datetime import datetime

from jsanalyzer.core.finding import Finding, Severity, VulnerabilityType

logger = logging.getLogger(__name__)

# CWE mappings for vulnerability types
CWE_MAPPINGS = {
    VulnerabilityType.DOM_XSS: ["CWE-79"],
    VulnerabilityType.REFLECTED_XSS: ["CWE-79"],
    VulnerabilityType.STORED_XSS: ["CWE-79"],
    VulnerabilityType.PROTOTYPE_POLLUTION: ["CWE-1321"],
    VulnerabilityType.OPEN_REDIRECT: ["CWE-601"],
    VulnerabilityType.SSRF: ["CWE-918"],
    VulnerabilityType.HARDCODED_SECRET: ["CWE-798", "CWE-259"],
    VulnerabilityType.SENSITIVE_DATA_EXPOSURE: ["CWE-200"],
    VulnerabilityType.INSECURE_POSTMESSAGE: ["CWE-346"],
    VulnerabilityType.CORS_MISCONFIGURATION: ["CWE-942"],
    VulnerabilityType.TEMPLATE_INJECTION: ["CWE-94"],
    VulnerabilityType.PATH_TRAVERSAL: ["CWE-22"],
    VulnerabilityType.COMMAND_INJECTION: ["CWE-78"],
    VulnerabilityType.INSECURE_STORAGE: ["CWE-922"],
    VulnerabilityType.INFO_DISCLOSURE: ["CWE-200"],
    VulnerabilityType.CSRF: ["CWE-352"],
    VulnerabilityType.CLICKJACKING: ["CWE-1021"],
    VulnerabilityType.WEAK_CRYPTO: ["CWE-327"],
    VulnerabilityType.RACE_CONDITION: ["CWE-362"],
    VulnerabilityType.IDOR: ["CWE-639"],
    VulnerabilityType.AUTH_BYPASS: ["CWE-287"],
    VulnerabilityType.JWT_VULNERABILITY: ["CWE-345"],
    VulnerabilityType.GRAPHQL_ISSUE: ["CWE-200"],
    VulnerabilityType.WEBSOCKET_ISSUE: ["CWE-1385"],
    VulnerabilityType.REDOS: ["CWE-1333"],
    VulnerabilityType.SRI_MISSING: ["CWE-353"],
    VulnerabilityType.TABNABBING: ["CWE-1022"],
    VulnerabilityType.OTHER: ["CWE-1035"],
}

# SARIF severity levels
SARIF_SEVERITY = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}

# SARIF security severity for GitHub
SARIF_SECURITY_SEVERITY = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "low",
}


class SARIFExporter:
    """
    Exports security findings to SARIF format.
    
    SARIF 2.1.0 compliant output for integration with:
    - GitHub Advanced Security
    - Azure DevOps
    - CI/CD pipelines
    - IDE extensions
    """
    
    SARIF_VERSION = "2.1.0"
    SCHEMA_URL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
    
    def __init__(self, tool_name: str = "JSAnalyzer", version: str = "1.0.0"):
        self.tool_name = tool_name
        self.version = version
    
    def export(
        self, 
        findings: List[Finding], 
        output_path: Optional[str] = None,
        include_suppressed: bool = False
    ) -> Dict[str, Any]:
        """
        Export findings to SARIF format.
        
        Args:
            findings: List of findings to export
            output_path: Optional path to save SARIF file
            include_suppressed: Include suppressed/low-confidence findings
            
        Returns:
            SARIF report as dictionary
        """
        sarif_report = {
            "$schema": self.SCHEMA_URL,
            "version": self.SARIF_VERSION,
            "runs": [self._create_run(findings, include_suppressed)]
        }
        
        if output_path:
            self._save_report(sarif_report, output_path)
            logger.info(f"SARIF report saved to: {output_path}")
        
        return sarif_report
    
    def _create_run(self, findings: List[Finding], include_suppressed: bool) -> Dict[str, Any]:
        """Create a SARIF run object."""
        # Collect unique rules from findings
        rules = self._extract_rules(findings)
        
        return {
            "tool": {
                "driver": {
                    "name": self.tool_name,
                    "version": self.version,
                    "informationUri": "https://github.com/jsanalyzer/jsanalyzer",
                    "rules": rules,
                    "properties": {
                        "tags": ["security", "javascript", "vulnerability-scanner"]
                    }
                }
            },
            "results": [
                self._finding_to_result(f) 
                for f in findings 
                if include_suppressed or f.confidence >= 50
            ],
            "invocations": [{
                "executionSuccessful": True,
                "startTimeUtc": datetime.utcnow().isoformat() + "Z"
            }]
        }
    
    def _extract_rules(self, findings: List[Finding]) -> List[Dict[str, Any]]:
        """Extract unique rules from findings."""
        seen_rules = set()
        rules = []
        
        for finding in findings:
            rule_id = self._get_rule_id(finding)
            if rule_id not in seen_rules:
                seen_rules.add(rule_id)
                rules.append(self._create_rule(finding))
        
        return rules
    
    def _get_rule_id(self, finding: Finding) -> str:
        """Generate a unique rule ID for a finding type."""
        return f"JS{finding.vulnerability_type.value.upper()}"
    
    def _create_rule(self, finding: Finding) -> Dict[str, Any]:
        """Create a SARIF rule object."""
        vuln_type = finding.vulnerability_type
        cwes = CWE_MAPPINGS.get(vuln_type, ["CWE-1035"])
        
        return {
            "id": self._get_rule_id(finding),
            "name": vuln_type.value.replace("_", " ").title(),
            "shortDescription": {
                "text": finding.title
            },
            "fullDescription": {
                "text": finding.description or f"Security vulnerability: {vuln_type.value}"
            },
            "helpUri": f"https://cwe.mitre.org/data/definitions/{cwes[0].split('-')[1]}.html",
            "defaultConfiguration": {
                "level": SARIF_SEVERITY.get(finding.severity, "warning")
            },
            "properties": {
                "tags": ["security", vuln_type.value],
                "security-severity": self._get_cvss_score(finding),
                "cwe": cwes
            }
        }
    
    def _finding_to_result(self, finding: Finding) -> Dict[str, Any]:
        """Convert a Finding to a SARIF result object."""
        result = {
            "ruleId": self._get_rule_id(finding),
            "ruleIndex": 0,  # Will be updated based on rule list
            "level": SARIF_SEVERITY.get(finding.severity, "warning"),
            "message": {
                "text": finding.description or finding.title
            },
            "locations": self._get_locations(finding),
            "properties": {
                "confidence": finding.confidence,
                "security-severity": SARIF_SECURITY_SEVERITY.get(finding.severity, "medium"),
                "precision": self._get_precision(finding)
            }
        }
        
        # Add fingerprint for deduplication
        if finding.id:
            result["fingerprints"] = {
                "primaryLocationLineHash": finding.id
            }
        
        # Add code flows if available
        if finding.metadata.get('taint_flow'):
            result["codeFlows"] = self._get_code_flows(finding)
        
        # Add fix suggestions if available
        if finding.metadata.get('remediation'):
            result["fixes"] = [{
                "description": {
                    "text": finding.metadata['remediation']
                }
            }]
        
        return result
    
    def _get_locations(self, finding: Finding) -> List[Dict[str, Any]]:
        """Get SARIF locations from finding."""
        locations = []
        
        if finding.location:
            loc = finding.location
            physical_location = {
                "artifactLocation": {
                    "uri": loc.file_path.replace("\\", "/")
                },
                "region": {
                    "startLine": loc.line_start,
                    "endLine": loc.line_end
                }
            }
            
            if loc.column_start:
                physical_location["region"]["startColumn"] = loc.column_start
            if loc.column_end:
                physical_location["region"]["endColumn"] = loc.column_end
            
            if loc.code_snippet:
                # SECURITY: Remove control characters that could corrupt JSON
                import unicodedata
                safe_snippet = ''.join(
                    c for c in loc.code_snippet[:500] 
                    if unicodedata.category(c) != 'Cc' or c in '\n\r\t'
                )
                physical_location["region"]["snippet"] = {
                    "text": safe_snippet
                }
            
            location = {"physicalLocation": physical_location}
            
            if loc.function_name:
                location["logicalLocations"] = [{
                    "name": loc.function_name,
                    "kind": "function"
                }]
            
            locations.append(location)
        
        return locations
    
    def _get_code_flows(self, finding: Finding) -> List[Dict[str, Any]]:
        """Generate code flows from taint analysis data."""
        taint_flow = finding.metadata.get('taint_flow', {})
        
        if not taint_flow:
            return []
        
        thread_flows = []
        locations = taint_flow.get('path', [])
        
        if locations:
            thread_flow_locations = []
            for i, step in enumerate(locations):
                thread_flow_locations.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": step.get('file', 'unknown')
                            },
                            "region": {
                                "startLine": step.get('line', 1)
                            }
                        },
                        "message": {
                            "text": step.get('description', f"Step {i+1}")
                        }
                    }
                })
            
            thread_flows.append({
                "locations": thread_flow_locations
            })
        
        return [{
            "threadFlows": thread_flows,
            "message": {
                "text": f"Data flow from {taint_flow.get('source', 'source')} to {taint_flow.get('sink', 'sink')}"
            }
        }]
    
    def _get_precision(self, finding: Finding) -> str:
        """Determine precision level based on confidence."""
        if finding.confidence >= 90:
            return "very-high"
        elif finding.confidence >= 75:
            return "high"
        elif finding.confidence >= 50:
            return "medium"
        else:
            return "low"
    
    def _get_cvss_score(self, finding: Finding) -> str:
        """Get CVSS score as string for GitHub security severity."""
        severity_scores = {
            Severity.CRITICAL: "9.0",
            Severity.HIGH: "7.5",
            Severity.MEDIUM: "5.0",
            Severity.LOW: "3.0",
            Severity.INFO: "1.0",
        }
        return severity_scores.get(finding.severity, "5.0")
    
    def _save_report(self, report: Dict[str, Any], path: str) -> None:
        """Save SARIF report to file."""
        output_path = Path(path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)


def export_sarif(
    findings: List[Finding], 
    output_path: str,
    tool_name: str = "JSAnalyzer",
    version: str = "1.0.0"
) -> Dict[str, Any]:
    """
    Convenience function to export findings to SARIF.
    
    Args:
        findings: List of findings to export
        output_path: Path to save SARIF file
        tool_name: Name of the scanning tool
        version: Tool version
        
    Returns:
        SARIF report as dictionary
    """
    exporter = SARIFExporter(tool_name, version)
    return exporter.export(findings, output_path)
