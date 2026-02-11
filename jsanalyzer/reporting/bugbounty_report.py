"""
Bug Bounty Report Generator.
Creates submission-ready reports for bug bounty platforms.

Formats findings for:
- HackerOne
- Bugcrowd
- Intigriti
- Custom programs
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, Severity, VulnerabilityType

logger = logging.getLogger(__name__)


# Bug Bounty Value Estimates
BOUNTY_ESTIMATES = {
    VulnerabilityType.DOM_XSS: {"min": 500, "max": 5000, "typical": 1500},
    VulnerabilityType.REFLECTED_XSS: {"min": 300, "max": 3000, "typical": 800},
    VulnerabilityType.STORED_XSS: {"min": 1000, "max": 10000, "typical": 3000},
    VulnerabilityType.PROTOTYPE_POLLUTION: {"min": 500, "max": 10000, "typical": 2500},
    VulnerabilityType.OPEN_REDIRECT: {"min": 100, "max": 1000, "typical": 300},
    VulnerabilityType.SSRF: {"min": 1000, "max": 25000, "typical": 5000},
    VulnerabilityType.HARDCODED_SECRET: {"min": 500, "max": 15000, "typical": 2000},
    VulnerabilityType.SENSITIVE_DATA_EXPOSURE: {"min": 500, "max": 10000, "typical": 2000},
    VulnerabilityType.INSECURE_POSTMESSAGE: {"min": 500, "max": 5000, "typical": 1500},
    VulnerabilityType.CORS_MISCONFIGURATION: {"min": 300, "max": 5000, "typical": 1000},
    VulnerabilityType.TEMPLATE_INJECTION: {"min": 2000, "max": 50000, "typical": 10000},
    VulnerabilityType.COMMAND_INJECTION: {"min": 5000, "max": 50000, "typical": 15000},
    VulnerabilityType.RACE_CONDITION: {"min": 500, "max": 25000, "typical": 3000},
    VulnerabilityType.IDOR: {"min": 500, "max": 10000, "typical": 2000},
    VulnerabilityType.AUTH_BYPASS: {"min": 2000, "max": 25000, "typical": 7500},
    VulnerabilityType.JWT_VULNERABILITY: {"min": 1000, "max": 15000, "typical": 3500},
    VulnerabilityType.GRAPHQL_ISSUE: {"min": 300, "max": 5000, "typical": 1000},
}


@dataclass
class BugBountyReport:
    """A formatted bug bounty report."""
    title: str
    severity: str
    vulnerability_type: str
    summary: str
    description: str
    steps_to_reproduce: str
    impact: str
    remediation: str
    poc: Optional[str] = None
    estimated_bounty: Dict[str, int] = None
    
    def to_markdown(self) -> str:
        """Convert to markdown format."""
        md = f"""# {self.title}

## Severity
**{self.severity}**

## Vulnerability Type
{self.vulnerability_type}

## Summary
{self.summary}

## Description
{self.description}

## Steps to Reproduce
{self.steps_to_reproduce}

## Impact
{self.impact}

## Remediation
{self.remediation}
"""
        if self.poc:
            md += f"""
## Proof of Concept
```javascript
{self.poc}
```
"""
        
        if self.estimated_bounty:
            md += f"""
---
*Estimated bounty range: ${self.estimated_bounty['min']:,} - ${self.estimated_bounty['max']:,}*
"""
        
        return md
    
    def to_hackerone(self) -> Dict[str, Any]:
        """Format for HackerOne submission."""
        return {
            "title": self.title,
            "severity_rating": self.severity.lower(),
            "vulnerability_type": self.vulnerability_type,
            "report_body": self._format_report_body(),
            "weakness_id": self._get_weakness_id()
        }
    
    def _format_report_body(self) -> str:
        """Format report body for platform submission."""
        return f"""## Summary
{self.summary}

## Steps To Reproduce
{self.steps_to_reproduce}

## Supporting Material/References
{self.poc if self.poc else 'See description for technical details.'}

## Impact
{self.impact}

## Remediation
{self.remediation}
"""
    
    def _get_weakness_id(self) -> int:
        """Get HackerOne weakness ID."""
        # HackerOne weakness IDs (partial mapping)
        weakness_map = {
            "DOM-Based XSS": 79,
            "Reflected XSS": 79,
            "Open Redirect": 69,
            "SSRF": 136,
            "Hardcoded Secret": 13,
            "CORS Misconfiguration": 76,
        }
        return weakness_map.get(self.vulnerability_type, 0)


class BugBountyReportGenerator:
    """
    Generates submission-ready bug bounty reports.
    
    Features:
    - Platform-specific formatting (HackerOne, Bugcrowd)
    - Automated severity assessment
    - Steps to reproduce generation
    - Impact analysis
    - Remediation suggestions
    - Bounty estimation
    """
    
    # Impact templates by vulnerability type
    IMPACT_TEMPLATES = {
        VulnerabilityType.DOM_XSS: """
An attacker can execute arbitrary JavaScript in the context of the victim's browser session.

**Impact includes:**
- Session hijacking via cookie theft
- Account takeover
- Phishing attacks via page manipulation
- Keylogging and credential theft
- Actions on behalf of the victim
""",
        VulnerabilityType.SSRF: """
An attacker can make the server perform requests to arbitrary URLs.

**Impact includes:**
- Access to internal services (AWS metadata, internal APIs)
- Port scanning of internal networks
- Reading sensitive files via file:// protocol
- Potential Remote Code Execution via protocol handlers
""",
        VulnerabilityType.HARDCODED_SECRET: """
Exposed credentials can be used to access sensitive resources.

**Impact includes:**
- Unauthorized access to cloud resources (AWS, GCP, Azure)
- API abuse and data exfiltration
- Financial impact from resource misuse
- Lateral movement to other systems
""",
        VulnerabilityType.PROTOTYPE_POLLUTION: """
An attacker can modify JavaScript object prototypes.

**Impact includes:**
- Denial of Service via Object.prototype pollution
- Remote Code Execution in Node.js environments
- Security control bypass
- Property injection leading to XSS or authentication bypass
""",
        VulnerabilityType.OPEN_REDIRECT: """
An attacker can redirect users to malicious websites.

**Impact includes:**
- Phishing attacks with trusted URL
- OAuth token theft via redirect manipulation
- SSO session hijacking
- Reputation damage
""",
        VulnerabilityType.IDOR: """
An attacker can access resources belonging to other users.

**Impact includes:**
- Access to other users' private data
- Modification of other users' resources
- Privacy violations (GDPR, CCPA)
- Potential for mass data extraction
""",
    }
    
    # Remediation templates
    REMEDIATION_TEMPLATES = {
        VulnerabilityType.DOM_XSS: """
1. **Use safe DOM APIs**: Replace `innerHTML` with `textContent` or `innerText`
2. **Implement CSP**: Add Content-Security-Policy header to prevent inline script execution
3. **Use DOMPurify**: Sanitize all user input before DOM insertion
4. **Encode output**: Use appropriate encoding for the context (HTML, URL, JS)

```javascript
// Bad
element.innerHTML = userInput;

// Good
element.textContent = userInput;
// Or with sanitization:
element.innerHTML = DOMPurify.sanitize(userInput);
```
""",
        VulnerabilityType.SSRF: """
1. **Whitelist allowed domains**: Only permit requests to known-safe destinations
2. **Block internal networks**: Reject requests to private IP ranges and localhost
3. **Use a proxy/gateway**: Route all external requests through a controlled proxy
4. **Validate URLs**: Parse and validate URLs before making requests

```javascript
// Implementation example
const allowedHosts = ['api.example.com', 'cdn.example.com'];
const url = new URL(userProvidedUrl);
if (!allowedHosts.includes(url.hostname)) {
    throw new Error('Host not allowed');
}
```
""",
        VulnerabilityType.HARDCODED_SECRET: """
1. **Remove from source code**: Delete all hardcoded secrets immediately
2. **Rotate credentials**: Generate new credentials and revoke old ones
3. **Use environment variables**: Store secrets in environment configuration
4. **Use secrets management**: Implement HashiCorp Vault, AWS Secrets Manager, etc.
5. **Audit git history**: Use tools like git-secrets or truffleHog to scan history

```bash
# Scan for secrets in git history
truffleHog --regex --entropy=True git-repo-url
```
""",
        VulnerabilityType.OPEN_REDIRECT: """
1. **Use relative URLs**: Avoid user-controlled absolute URLs in redirects
2. **Whitelist destinations**: Only allow redirects to approved domains
3. **Validate URL structure**: Ensure redirect targets are on the same domain
4. **Add confirmation page**: Warn users before external redirects

```javascript
// Validation example
function isSafeRedirect(url) {
    try {
        const parsed = new URL(url, window.location.origin);
        return parsed.origin === window.location.origin;
    } catch {
        return false;
    }
}
```
""",
    }
    
    def __init__(self, program_name: str = ""):
        self.program_name = program_name
    
    def generate(self, finding: Finding) -> BugBountyReport:
        """
        Generate a bug bounty report from a finding.
        
        Args:
            finding: The security finding
            
        Returns:
            BugBountyReport ready for submission
        """
        vuln_type = finding.vulnerability_type
        
        return BugBountyReport(
            title=self._generate_title(finding),
            severity=finding.severity.value,
            vulnerability_type=self._format_vuln_type(vuln_type),
            summary=self._generate_summary(finding),
            description=self._generate_description(finding),
            steps_to_reproduce=self._generate_steps(finding),
            impact=self._get_impact(finding),
            remediation=self._get_remediation(finding),
            poc=self._generate_poc(finding),
            estimated_bounty=BOUNTY_ESTIMATES.get(vuln_type, {"min": 100, "max": 1000, "typical": 300})
        )
    
    def generate_batch(self, findings: List[Finding]) -> List[BugBountyReport]:
        """Generate reports for multiple findings."""
        return [self.generate(f) for f in findings if f.confidence >= 70]
    
    def _generate_title(self, finding: Finding) -> str:
        """Generate a compelling report title."""
        vuln_name = self._format_vuln_type(finding.vulnerability_type)
        
        # Add location context
        if finding.location:
            file_name = Path(finding.location.file_path).name
            return f"[{finding.severity.value}] {vuln_name} in {file_name}"
        
        return f"[{finding.severity.value}] {vuln_name}"
    
    def _format_vuln_type(self, vuln_type: VulnerabilityType) -> str:
        """Format vulnerability type for display."""
        type_names = {
            VulnerabilityType.DOM_XSS: "DOM-Based XSS",
            VulnerabilityType.REFLECTED_XSS: "Reflected XSS",
            VulnerabilityType.STORED_XSS: "Stored XSS",
            VulnerabilityType.PROTOTYPE_POLLUTION: "Prototype Pollution",
            VulnerabilityType.OPEN_REDIRECT: "Open Redirect",
            VulnerabilityType.SSRF: "Server-Side Request Forgery (SSRF)",
            VulnerabilityType.HARDCODED_SECRET: "Hardcoded Secret / Credential Exposure",
            VulnerabilityType.INSECURE_POSTMESSAGE: "Insecure PostMessage Handler",
            VulnerabilityType.CORS_MISCONFIGURATION: "CORS Misconfiguration",
            VulnerabilityType.COMMAND_INJECTION: "Command Injection",
            VulnerabilityType.RACE_CONDITION: "Race Condition",
            VulnerabilityType.IDOR: "Insecure Direct Object Reference (IDOR)",
        }
        return type_names.get(vuln_type, vuln_type.value.replace("_", " ").title())
    
    def _generate_summary(self, finding: Finding) -> str:
        """Generate a concise summary."""
        vuln_name = self._format_vuln_type(finding.vulnerability_type)
        
        if finding.location:
            return (
                f"A {vuln_name} vulnerability was identified in "
                f"`{finding.location.file_path}` at line {finding.location.line_start}. "
                f"This vulnerability has a confidence score of {finding.confidence:.0f}% "
                f"and is rated as {finding.severity.value} severity."
            )
        
        return f"A {vuln_name} vulnerability was identified with {finding.confidence:.0f}% confidence."
    
    def _generate_description(self, finding: Finding) -> str:
        """Generate detailed description."""
        parts = [finding.description or ""]
        
        if finding.location and finding.location.code_snippet:
            parts.append("\n\n**Vulnerable Code:**\n```javascript")
            parts.append(finding.location.code_snippet[:500])
            parts.append("```")
        
        # Add validation details if present
        if finding.metadata.get('validation'):
            validation = finding.metadata['validation']
            parts.append(f"\n\n**Validation:** {validation.get('explanation', 'Automated analysis')}")
        
        return "\n".join(parts)
    
    def _generate_steps(self, finding: Finding) -> str:
        """Generate steps to reproduce."""
        steps = []
        
        # Step 1: Navigate to vulnerable page
        if finding.source_url:
            steps.append(f"1. Navigate to: `{finding.source_url}`")
        elif finding.location:
            steps.append(f"1. Locate the file: `{finding.location.file_path}`")
        else:
            steps.append("1. Access the application")
        
        # Step 2: Identify vulnerable code
        if finding.location:
            steps.append(
                f"2. Navigate to line {finding.location.line_start} "
                f"in the JavaScript file"
            )
        
        # Step 3: Trigger vulnerability
        vuln_type = finding.vulnerability_type
        if vuln_type == VulnerabilityType.DOM_XSS:
            steps.append("3. Inject XSS payload via URL fragment: `#<img src=x onerror=alert(1)>`")
            steps.append("4. Observe JavaScript execution in browser console")
        elif vuln_type == VulnerabilityType.OPEN_REDIRECT:
            steps.append("3. Modify the redirect parameter to point to `https://evil.com`")
            steps.append("4. Observe redirect to external domain")
        elif vuln_type == VulnerabilityType.HARDCODED_SECRET:
            steps.append("3. Extract the exposed credential from the source code")
            steps.append("4. Attempt to use the credential against the relevant API/service")
        elif vuln_type == VulnerabilityType.PROTOTYPE_POLLUTION:
            steps.append("3. Submit payload containing `__proto__` or `constructor.prototype`")
            steps.append("4. Verify prototype modification via console: `({}).polluted`")
        else:
            steps.append("3. Trigger the vulnerability as demonstrated in the POC")
            steps.append("4. Observe the security impact")
        
        return "\n".join(steps)
    
    def _get_impact(self, finding: Finding) -> str:
        """Get impact description."""
        template = self.IMPACT_TEMPLATES.get(finding.vulnerability_type)
        if template:
            return template.strip()
        
        return (
            f"This {finding.severity.value.lower()} severity vulnerability "
            f"could allow an attacker to compromise the security of the application. "
            f"Impact depends on the specific context but may include data theft, "
            f"unauthorized access, or service disruption."
        )
    
    def _get_remediation(self, finding: Finding) -> str:
        """Get remediation guidance."""
        template = self.REMEDIATION_TEMPLATES.get(finding.vulnerability_type)
        if template:
            return template.strip()
        
        # Check metadata for custom remediation
        if finding.metadata.get('remediation'):
            return finding.metadata['remediation']
        
        return (
            "1. Review the vulnerable code and understand the attack vector\n"
            "2. Implement proper input validation and output encoding\n"
            "3. Follow the principle of least privilege\n"
            "4. Add security headers where applicable\n"
            "5. Consider implementing additional security controls"
        )
    
    def _generate_poc(self, finding: Finding) -> Optional[str]:
        """Generate proof of concept code."""
        # Check metadata for POC
        if finding.metadata.get('poc'):
            return finding.metadata['poc']
        
        vuln_type = finding.vulnerability_type
        
        if vuln_type == VulnerabilityType.DOM_XSS:
            if finding.source_url:
                return (
                    f"// DOM XSS PoC\n"
                    f"// Navigate to: {finding.source_url}#<img src=x onerror=alert(document.domain)>\n"
                    f"// Or inject via URL parameter if applicable"
                )
        
        if vuln_type == VulnerabilityType.PROTOTYPE_POLLUTION:
            return (
                "// Prototype Pollution PoC\n"
                "// Inject via JSON input or query parameter:\n"
                '{"__proto__": {"polluted": true}}\n\n'
                "// Verify in console:\n"
                "console.log(({}).polluted); // true if vulnerable"
            )
        
        if finding.location and finding.location.code_snippet:
            return (
                f"// Vulnerable code at line {finding.location.line_start}:\n"
                f"{finding.location.code_snippet}"
            )
        
        return None
    
    def export_markdown(self, findings: List[Finding], output_dir: str) -> List[str]:
        """Export all findings as individual markdown reports."""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        
        exported = []
        for i, finding in enumerate(findings, 1):
            if finding.confidence >= 70:
                report = self.generate(finding)
                file_name = f"report_{i:03d}_{finding.vulnerability_type.value}.md"
                file_path = output_path / file_name
                
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(report.to_markdown())
                
                exported.append(str(file_path))
                logger.info(f"Exported: {file_name}")
        
        logger.info(f"Exported {len(exported)} bug bounty reports to {output_dir}")
        return exported
