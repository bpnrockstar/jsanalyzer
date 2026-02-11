"""
Nuclei Template Generator.

Automatically generates Nuclei templates from discovered vulnerabilities.
Enables automated retesting and regression detection.
"""

import logging
import re
import yaml
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity

logger = logging.getLogger(__name__)


@dataclass
class NucleiTemplate:
    """Represents a Nuclei template."""
    id: str
    name: str
    severity: str
    description: str
    requests: List[Dict[str, Any]]
    matchers: List[Dict[str, Any]]
    tags: List[str]
    metadata: Dict[str, Any]


class NucleiTemplateGenerator:
    """
    Generates Nuclei templates from JSAnalyzer findings.
    
    Enables:
    - Automated vulnerability retesting
    - CI/CD integration
    - Continuous monitoring
    - Regression detection
    """
    
    SEVERITY_MAP = {
        Severity.CRITICAL: "critical",
        Severity.HIGH: "high",
        Severity.MEDIUM: "medium",
        Severity.LOW: "low",
        Severity.INFO: "info",
    }
    
    VULN_TAGS = {
        VulnerabilityType.DOM_XSS: ["xss", "dom-xss", "javascript"],
        VulnerabilityType.REFLECTED_XSS: ["xss", "reflected-xss"],
        VulnerabilityType.STORED_XSS: ["xss", "stored-xss"],
        VulnerabilityType.SSRF: ["ssrf", "server-side"],
        VulnerabilityType.OPEN_REDIRECT: ["redirect", "open-redirect"],
        VulnerabilityType.IDOR: ["idor", "broken-access-control"],
        VulnerabilityType.AUTH_BYPASS: ["auth-bypass", "authentication"],
        VulnerabilityType.HARDCODED_SECRET: ["exposure", "secret", "token"],
        VulnerabilityType.PROTOTYPE_POLLUTION: ["prototype-pollution", "javascript"],
        VulnerabilityType.COMMAND_INJECTION: ["rce", "command-injection"],
        VulnerabilityType.SQL_INJECTION: ["sqli", "injection"],
    }
    
    def __init__(self, output_dir: Optional[Path] = None, author: str = "jsanalyzer"):
        """
        Initialize the generator.
        
        Args:
            output_dir: Directory to save templates
            author: Author name for templates
        """
        self.output_dir = output_dir or Path("nuclei_templates")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.author = author
    
    def generate_from_findings(self, findings: List[Finding], base_url: str) -> List[Path]:
        """
        Generate Nuclei templates from findings.
        
        Args:
            findings: List of findings to convert
            base_url: Base URL of the target
        
        Returns:
            List of paths to generated templates
        """
        generated: List[Path] = []
        
        for finding in findings:
            template = self._finding_to_template(finding, base_url)
            if template:
                path = self._save_template(template)
                generated.append(path)
        
        logger.info(f"Generated {len(generated)} Nuclei templates")
        return generated
    
    def _finding_to_template(self, finding: Finding, base_url: str) -> Optional[NucleiTemplate]:
        """Convert a finding to a Nuclei template."""
        # Get endpoint from finding
        endpoint = self._extract_endpoint(finding)
        if not endpoint:
            return None
        
        template_id = self._generate_id(finding)
        severity = self.SEVERITY_MAP.get(finding.severity, "medium")
        tags = self.VULN_TAGS.get(finding.vulnerability_type, ["jsanalyzer"])
        
        # Build request based on vulnerability type
        requests, matchers = self._build_request_matchers(finding, base_url, endpoint)
        
        return NucleiTemplate(
            id=template_id,
            name=finding.title[:100],
            severity=severity,
            description=self._clean_description(finding.description),
            requests=requests,
            matchers=matchers,
            tags=["jsanalyzer"] + tags,
            metadata={
                "source_file": finding.source_url,
                "line": finding.location.line_start if finding.location else 0,
                "generated": datetime.now().isoformat(),
            }
        )
    
    def _extract_endpoint(self, finding: Finding) -> Optional[str]:
        """Extract testable endpoint from finding."""
        # Check metadata for endpoint
        endpoint = finding.metadata.get("endpoint", "")
        if endpoint:
            return endpoint
        
        # Try to extract from code snippet
        if finding.location and finding.location.code_snippet:
            code = finding.location.code_snippet
            
            # Look for API paths
            patterns = [
                r'[\'"`](/api[^\'"` ]+)[\'"`]',
                r'fetch\s*\(\s*[\'"`]([^\'"` ]+)[\'"`]',
                r'axios\.\w+\s*\(\s*[\'"`]([^\'"` ]+)[\'"`]',
                r'url\s*[:=]\s*[\'"`]([^\'"` ]+)[\'"`]',
            ]
            
            for pattern in patterns:
                match = re.search(pattern, code)
                if match:
                    return match.group(1)
        
        return None
    
    def _generate_id(self, finding: Finding) -> str:
        """Generate unique template ID."""
        vuln_type = finding.vulnerability_type.value.lower().replace("_", "-")
        # Create short hash from title
        import hashlib
        hash_input = f"{finding.title}{finding.source_url}"
        short_hash = hashlib.md5(hash_input.encode()).hexdigest()[:6]
        return f"jsanalyzer-{vuln_type}-{short_hash}"
    
    def _clean_description(self, desc: str) -> str:
        """Clean description for YAML."""
        # Remove markdown and limit length
        desc = re.sub(r'\*\*([^*]+)\*\*', r'\1', desc)
        desc = re.sub(r'```[^`]+```', '', desc)
        desc = re.sub(r'\n+', ' ', desc)
        return desc[:500]
    
    def _build_request_matchers(self, finding: Finding, base_url: str, 
                                 endpoint: str) -> tuple:
        """Build request and matchers based on vulnerability type."""
        requests = []
        matchers = []
        
        vuln_type = finding.vulnerability_type
        
        if vuln_type == VulnerabilityType.DOM_XSS:
            # XSS test
            requests.append({
                "method": "GET",
                "path": [f"{endpoint}?q={{{{interactsh-url}}}}"],
                "headers": {
                    "User-Agent": "Mozilla/5.0 jsanalyzer-scanner"
                }
            })
            matchers.append({
                "type": "word",
                "part": "interactsh_protocol",
                "words": ["http", "dns"]
            })
            
        elif vuln_type == VulnerabilityType.SSRF:
            # SSRF test with interactsh
            requests.append({
                "method": "GET",
                "path": [f"{endpoint}?url={{{{interactsh-url}}}}"],
            })
            matchers.append({
                "type": "word",
                "part": "interactsh_protocol",
                "words": ["http"]
            })
            
        elif vuln_type == VulnerabilityType.OPEN_REDIRECT:
            # Open redirect test
            requests.append({
                "method": "GET",
                "path": [f"{endpoint}?redirect=https://evil.com", 
                        f"{endpoint}?url=https://evil.com",
                        f"{endpoint}?next=https://evil.com"],
            })
            matchers.append({
                "type": "regex",
                "part": "header",
                "regex": ["Location: https?://evil\\.com"]
            })
            
        elif vuln_type == VulnerabilityType.IDOR:
            # IDOR test - try sequential IDs
            requests.append({
                "method": "GET",
                "path": [re.sub(r'/\d+', '/{{id}}', endpoint)],
                "payloads": {
                    "id": ["1", "2", "99999", "admin"]
                }
            })
            matchers.append({
                "type": "status",
                "status": [200]
            })
            
        elif vuln_type == VulnerabilityType.HARDCODED_SECRET:
            # Secret exposure check
            secret = finding.metadata.get("masked_value", "")
            if secret:
                requests.append({
                    "method": "GET",
                    "path": [endpoint or "/"],
                })
                matchers.append({
                    "type": "regex",
                    "part": "body",
                    "regex": [r"['\"]?(?:api[_-]?key|secret|token)['\"]?\s*[:=]\s*['\"][a-zA-Z0-9]{20,}['\"]"]
                })
        
        else:
            # Generic request
            requests.append({
                "method": "GET",
                "path": [endpoint],
            })
            matchers.append({
                "type": "status",
                "status": [200]
            })
        
        return requests, matchers
    
    def _save_template(self, template: NucleiTemplate) -> Path:
        """Save template to YAML file."""
        template_dict = {
            "id": template.id,
            "info": {
                "name": template.name,
                "author": self.author,
                "severity": template.severity,
                "description": template.description,
                "tags": ",".join(template.tags),
                "metadata": template.metadata,
            },
            "requests": template.requests,
        }
        
        # Add matchers to first request
        if template.requests and template.matchers:
            template_dict["requests"][0]["matchers"] = template.matchers
        
        file_path = self.output_dir / f"{template.id}.yaml"
        
        with open(file_path, 'w') as f:
            yaml.dump(template_dict, f, default_flow_style=False, sort_keys=False)
        
        logger.debug(f"Saved template: {file_path}")
        return file_path
    
    def generate_workflow(self, template_paths: List[Path], name: str = "jsanalyzer-scan") -> Path:
        """
        Generate a Nuclei workflow from multiple templates.
        
        Args:
            template_paths: List of template file paths
            name: Workflow name
        
        Returns:
            Path to workflow file
        """
        workflow = {
            "id": name,
            "info": {
                "name": f"JSAnalyzer Generated Workflow",
                "author": self.author,
                "severity": "high",
            },
            "workflows": [
                {"template": str(p.name)} for p in template_paths
            ]
        }
        
        workflow_path = self.output_dir / f"{name}-workflow.yaml"
        with open(workflow_path, 'w') as f:
            yaml.dump(workflow, f, default_flow_style=False)
        
        return workflow_path
    
    def generate_scan_command(self, target: str) -> str:
        """Generate nuclei scan command."""
        return f"nuclei -t {self.output_dir} -u {target} -o nuclei-results.txt"
