"""
Custom Rule DSL for User-Defined Detectors.

Allows users to define custom detection rules in YAML format,
which are compiled into regex-based or AST-based detectors at runtime.

Example rule file (rules.yaml):
    rules:
      - id: CUSTOM-001
        name: "Hardcoded admin password"
        pattern: "password\\s*=\\s*['\"]admin['\"]"
        severity: critical
        description: "Admin password is hardcoded"
        cwe: CWE-798
"""

import re
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)

# Try to import yaml, fallback to json
try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False
    import json


SEVERITY_MAP = {
    'critical': Severity.CRITICAL,
    'high': Severity.HIGH,
    'medium': Severity.MEDIUM,
    'low': Severity.LOW,
    'info': Severity.INFO,
}


@dataclass
class CustomRule:
    """A user-defined detection rule."""
    id: str
    name: str
    pattern: str
    severity: Severity = Severity.MEDIUM
    description: str = ""
    cwe: str = ""
    remediation: str = ""
    tags: List[str] = field(default_factory=list)
    enabled: bool = True
    compiled: Optional[Any] = field(default=None, repr=False)
    
    def __post_init__(self):
        try:
            self.compiled = re.compile(self.pattern, re.IGNORECASE | re.MULTILINE)
        except re.error as e:
            logger.error(f"Invalid regex in rule {self.id}: {e}")
            self.enabled = False


class CustomRuleDSL:
    """
    Loads and executes custom detection rules from YAML/JSON files.
    
    Usage:
        dsl = CustomRuleDSL()
        dsl.load_rules("my_rules.yaml")
        findings = dsl.scan(source_code, "target.js")
    """
    
    def __init__(self):
        self.rules: List[CustomRule] = []
    
    def load_rules(self, path: str) -> int:
        """
        Load rules from a YAML or JSON file.
        
        Returns:
            Number of rules loaded
        """
        file_path = Path(path)
        if not file_path.exists():
            logger.warning(f"Rule file not found: {path}")
            return 0
        
        content = file_path.read_text(encoding='utf-8')
        
        if file_path.suffix in ('.yaml', '.yml') and HAS_YAML:
            # CRITICAL: Use yaml.safe_load to prevent arbitrary code execution
            # yaml.load() without Loader parameter allows RCE via crafted YAML
            data = yaml.safe_load(content)
        else:
            data = json.loads(content)
        
        if not isinstance(data, dict) or 'rules' not in data:
            logger.warning(f"Invalid rule file format: {path}")
            return 0
        
        count = 0
        for rule_def in data['rules']:
            try:
                rule = CustomRule(
                    id=rule_def.get('id', f'CUSTOM-{count}'),
                    name=rule_def.get('name', 'Unnamed rule'),
                    pattern=rule_def['pattern'],
                    severity=SEVERITY_MAP.get(
                        rule_def.get('severity', 'medium').lower(),
                        Severity.MEDIUM
                    ),
                    description=rule_def.get('description', ''),
                    cwe=rule_def.get('cwe', ''),
                    remediation=rule_def.get('remediation', ''),
                    tags=rule_def.get('tags', []),
                    enabled=rule_def.get('enabled', True),
                )
                if rule.enabled:
                    self.rules.append(rule)
                    count += 1
            except KeyError as e:
                logger.warning(f"Skipping rule with missing field: {e}")
            except Exception as e:
                logger.warning(f"Error loading rule: {e}")
        
        logger.info(f"Loaded {count} custom rules from {path}")
        return count
    
    def add_rule(self, rule: CustomRule):
        """Add a single rule programmatically."""
        self.rules.append(rule)
    
    def scan(self, source_code: str, file_path: str = "unknown") -> List[Finding]:
        """
        Run all custom rules against source code.
        
        Returns:
            List of findings from custom rules
        """
        findings: List[Finding] = []
        lines = source_code.split('\n')
        
        for rule in self.rules:
            if not rule.enabled or not rule.compiled:
                continue
            
            for m in rule.compiled.finditer(source_code):
                line_num = source_code[:m.start()].count('\n') + 1
                snippet = '\n'.join(lines[max(0, line_num-2):min(len(lines), line_num+2)])
                
                finding = Finding(
                    vulnerability_type=VulnerabilityType.CONFIGURATION,
                    title=f"Custom: {rule.name}",
                    description=rule.description or f"Custom rule '{rule.name}' matched",
                    severity=rule.severity,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=line_num,
                        line_end=line_num + 1,
                        code_snippet=snippet,
                    ),
                    metadata={
                        "vuln_subtype": "custom_rule",
                        "rule_id": rule.id,
                        "cwe": rule.cwe,
                        "remediation": rule.remediation,
                        "tags": rule.tags,
                    }
                )
                finding.add_gate_result(GateResult(
                    "Gate 1: Custom Rule Match", True, 0.90,
                    f"Pattern matched: {rule.id}", {}
                ))
                findings.append(finding)
        
        return findings
