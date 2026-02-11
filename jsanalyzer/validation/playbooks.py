"""
JSAnalyzer Verification Playbooks.

Provides manual verification steps for each vulnerability type.
These playbooks guide bug bounty hunters on how to confirm
findings without sending exploit payloads automatically.

Philosophy:
- Never auto-exploit, always guide verification
- Provide copy-paste ready commands
- Include expected responses that prove impact
- Respect target scope and rate limits
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
import json

from jsanalyzer.core.finding import VulnerabilityType, Finding


class VerificationMethod(Enum):
    """Methods for verifying vulnerabilities."""
    BROWSER_DEVTOOLS = "browser_devtools"
    CURL_REQUEST = "curl_request"
    BURP_REPEATER = "burp_repeater"
    JAVASCRIPT_CONSOLE = "javascript_console"
    NETWORK_INSPECTION = "network_inspection"
    MANUAL_CODE_REVIEW = "manual_code_review"


@dataclass
class VerificationStep:
    """A single step in the verification process."""
    step_number: int
    title: str
    description: str
    method: VerificationMethod
    command: Optional[str] = None  # Copy-paste ready command
    expected_result: Optional[str] = None
    indicates_vulnerable: Optional[str] = None
    indicates_safe: Optional[str] = None


@dataclass
class VerificationPlaybook:
    """Complete playbook for verifying a vulnerability type."""
    vulnerability_type: VulnerabilityType
    title: str
    description: str
    preconditions: List[str]
    steps: List[VerificationStep]
    indicators_of_success: List[str]
    false_positive_checks: List[str]
    impact_confirmation: str
    report_template: str
    
    def to_markdown(self) -> str:
        """Convert playbook to markdown format."""
        md = []
        md.append(f"# Verification Playbook: {self.title}\n")
        md.append(f"{self.description}\n")
        
        md.append("## Preconditions\n")
        for pre in self.preconditions:
            md.append(f"- {pre}")
        md.append("")
        
        md.append("## Verification Steps\n")
        for step in self.steps:
            md.append(f"### Step {step.step_number}: {step.title}\n")
            md.append(f"**Method:** {step.method.value}\n")
            md.append(f"{step.description}\n")
            
            if step.command:
                md.append("```")
                md.append(step.command)
                md.append("```\n")
            
            if step.expected_result:
                md.append(f"**Expected Result:** {step.expected_result}\n")
            
            if step.indicates_vulnerable:
                md.append(f"✅ **Vulnerable if:** {step.indicates_vulnerable}\n")
            
            if step.indicates_safe:
                md.append(f"❌ **Safe if:** {step.indicates_safe}\n")
        
        md.append("## Success Indicators\n")
        for indicator in self.indicators_of_success:
            md.append(f"- ✅ {indicator}")
        md.append("")
        
        md.append("## False Positive Checks\n")
        for check in self.false_positive_checks:
            md.append(f"- ⚠️ {check}")
        md.append("")
        
        md.append("## Impact Confirmation\n")
        md.append(f"{self.impact_confirmation}\n")
        
        return "\n".join(md)


class PlaybookGenerator:
    """Generates verification playbooks for findings."""
    
    def __init__(self):
        self._playbooks = self._build_playbooks()
    
    def _build_playbooks(self) -> Dict[VulnerabilityType, VerificationPlaybook]:
        """Build playbooks for each vulnerability type."""
        return {
            VulnerabilityType.DOM_XSS: self._dom_xss_playbook(),
            VulnerabilityType.HARDCODED_SECRET: self._secret_playbook(),
            VulnerabilityType.OPEN_REDIRECT: self._redirect_playbook(),
            VulnerabilityType.PROTOTYPE_POLLUTION: self._prototype_pollution_playbook(),
            VulnerabilityType.POSTMESSAGE_VULNERABILITY: self._postmessage_playbook(),
            VulnerabilityType.IDOR: self._idor_playbook(),
            VulnerabilityType.SSRF: self._ssrf_playbook(),
            VulnerabilityType.GRAPHQL_VULNERABILITY: self._graphql_playbook(),
            VulnerabilityType.NOSQL_INJECTION: self._nosql_playbook(),
            VulnerabilityType.JWT_VULNERABILITY: self._jwt_playbook(),
            VulnerabilityType.CORS_MISCONFIGURATION: self._cors_playbook(),
            VulnerabilityType.RACE_CONDITION: self._race_condition_playbook(),
        }
    
    def get_playbook(self, finding: Finding) -> Optional[VerificationPlaybook]:
        """Get verification playbook for a finding."""
        return self._playbooks.get(finding.vulnerability_type)
    
    def generate_for_finding(self, finding: Finding) -> str:
        """Generate customized playbook markdown for specific finding."""
        playbook = self.get_playbook(finding)
        if not playbook:
            return self._generic_playbook(finding)
        
        md = playbook.to_markdown()
        
        # Add finding-specific context
        context = f"""
## Finding-Specific Details

**File:** `{finding.source_url}`
**Line:** {finding.location.line_start if finding.location else 'N/A'}
**Confidence:** {finding.calculate_confidence():.1f}%

### Vulnerable Code
```javascript
{finding.location.code_snippet if finding.location else 'N/A'}
```

### Sink
`{finding.sink if finding.sink else 'N/A'}`

### Source (if applicable)
`{finding.source if finding.source else 'N/A'}`
"""
        return md + context
    
    def _dom_xss_playbook(self) -> VerificationPlaybook:
        """DOM XSS verification playbook."""
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.DOM_XSS,
            title="DOM-Based XSS",
            description="Verify that user-controlled input flows to a dangerous DOM sink without sanitization.",
            preconditions=[
                "Access to the target page in a browser",
                "Browser DevTools available",
                "Input source is accessible (URL params, hash, etc.)"
            ],
            steps=[
                VerificationStep(
                    step_number=1,
                    title="Identify the injection point",
                    description="Open the page and locate where user input enters the DOM.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="// In DevTools Console:\ndocument.location.search\ndocument.location.hash",
                    expected_result="Your controlled input value appears"
                ),
                VerificationStep(
                    step_number=2,
                    title="Test with harmless payload",
                    description="Inject a harmless canary value to confirm it reaches the sink.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="// Add to URL:\n?param=CANARY_TEST_12345\n\n// Then search in DOM:\ndocument.body.innerHTML.includes('CANARY_TEST_12345')",
                    expected_result="true",
                    indicates_vulnerable="Canary appears in DOM without encoding",
                    indicates_safe="Canary is HTML-encoded or not present"
                ),
                VerificationStep(
                    step_number=3,
                    title="Confirm XSS with safe payload",
                    description="Use a safe payload that proves execution without harm.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="// Try this safe payload:\n?param=<img src=x onerror=console.log('XSS')>\n\n// Or for attributes:\n?param=\" onfocus=console.log('XSS') autofocus=\"",
                    expected_result="'XSS' appears in console",
                    indicates_vulnerable="JavaScript executes in console",
                    indicates_safe="Payload is encoded or blocked by CSP"
                ),
                VerificationStep(
                    step_number=4,
                    title="Check CSP headers",
                    description="Verify if CSP would block exploitation.",
                    method=VerificationMethod.NETWORK_INSPECTION,
                    command="// In DevTools Network tab, check response headers:\n// Look for: Content-Security-Policy",
                    indicates_vulnerable="No CSP or CSP allows unsafe-inline",
                    indicates_safe="Strict CSP blocks inline scripts"
                )
            ],
            indicators_of_success=[
                "Injected script executes in browser context",
                "DOM reflects unsanitized user input",
                "No CSP blocking inline execution"
            ],
            false_positive_checks=[
                "Is the sink actually reached at runtime?",
                "Does sanitization occur between source and sink?",
                "Is input validation blocking dangerous characters?",
                "Is this in dead/unreachable code?"
            ],
            impact_confirmation="Demonstrate alert(), document.cookie access, or DOM manipulation to prove impact.",
            report_template="""
## DOM XSS Vulnerability

**Endpoint:** [URL]
**Parameter:** [param name]
**Sink:** [innerHTML/document.write/etc.]

### Steps to Reproduce
1. Navigate to [URL]
2. Modify [parameter] to include payload
3. Observe script execution

### Proof of Concept
[Screenshot or video showing console.log execution]

### Impact
An attacker can execute arbitrary JavaScript in victim's browser session, potentially:
- Stealing session tokens
- Performing actions as the victim
- Defacing the page
"""
        )
    
    def _secret_playbook(self) -> VerificationPlaybook:
        """Hardcoded secret verification playbook."""
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.HARDCODED_SECRET,
            title="Hardcoded Secret/API Key",
            description="Verify that the detected secret is valid and provides access to sensitive resources.",
            preconditions=[
                "The secret value extracted from JS",
                "Knowledge of the secret type (AWS, Stripe, etc.)",
                "Safe testing environment"
            ],
            steps=[
                VerificationStep(
                    step_number=1,
                    title="Identify secret type",
                    description="Determine what service the secret belongs to based on format.",
                    method=VerificationMethod.MANUAL_CODE_REVIEW,
                    command="""
# Common patterns:
# AWS: AKIA[0-9A-Z]{16}
# Stripe: sk_live_[a-zA-Z0-9]+
# GitHub: ghp_[a-zA-Z0-9]{36}
# OpenAI: sk-[a-zA-Z0-9]{32,}
"""
                ),
                VerificationStep(
                    step_number=2,
                    title="Test with read-only API call",
                    description="Make a non-destructive API call to verify the key works.",
                    method=VerificationMethod.CURL_REQUEST,
                    command="""
# For AWS (read-only STS check):
aws sts get-caller-identity --access-key-id AKIAXXXXXXXX --secret-access-key XXXXX

# For GitHub:
curl -H "Authorization: token ghp_XXXXX" https://api.github.com/user

# For Stripe:
curl https://api.stripe.com/v1/balance -u sk_live_XXXXX:
""",
                    indicates_vulnerable="API returns valid response with account info",
                    indicates_safe="401/403 unauthorized response"
                ),
                VerificationStep(
                    step_number=3,
                    title="Check secret scope/permissions",
                    description="Determine what access the secret provides.",
                    method=VerificationMethod.CURL_REQUEST,
                    command="""
# Check AWS permissions:
aws sts get-access-key-info --access-key-id AKIAXXXXXXXX

# Check GitHub scopes:
curl -I -H "Authorization: token ghp_XXXXX" https://api.github.com/user
# Look for X-OAuth-Scopes header
""",
                    expected_result="List of permissions/scopes"
                ),
                VerificationStep(
                    step_number=4,
                    title="Document without exfiltrating data",
                    description="Record the secret's validity and scope without accessing actual user data.",
                    method=VerificationMethod.MANUAL_CODE_REVIEW,
                    indicates_vulnerable="Secret provides read or write access to production resources",
                    indicates_safe="Secret is test/sandbox, revoked, or limited scope"
                )
            ],
            indicators_of_success=[
                "API authenticates successfully",
                "Response contains account/organization info",
                "Secret has production (not test) scope"
            ],
            false_positive_checks=[
                "Is this a test/example key? (sk_test_, AKIA...EXAMPLE)",
                "Is the key already rotated/revoked?",
                "Is this a public API key designed for client-side use?",
                "Is this in example/test code that's never deployed?"
            ],
            impact_confirmation="Show the API returns valid account info. Do NOT access or modify actual data.",
            report_template="""
## Hardcoded API Key Exposure

**File:** [JS file URL]
**Line:** [line number]
**Secret Type:** [AWS/Stripe/GitHub/etc.]
**Secret (masked):** [first 4 chars]****[last 4 chars]

### Verification
- API call returned: [account name/org info]
- Permissions: [read/write/admin]
- Environment: [production/test]

### Impact
This secret provides [describe access level] to [service name], allowing an attacker to:
- [specific impact 1]
- [specific impact 2]

### Remediation
1. Immediately rotate this credential
2. Audit access logs for unauthorized use
3. Move secrets to environment variables or secret manager
"""
        )
    
    def _redirect_playbook(self) -> VerificationPlaybook:
        """Open redirect verification playbook."""
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.OPEN_REDIRECT,
            title="Open Redirect",
            description="Verify that the application redirects to attacker-controlled URLs.",
            preconditions=[
                "Access to the vulnerable endpoint",
                "Parameter that controls redirect destination"
            ],
            steps=[
                VerificationStep(
                    step_number=1,
                    title="Identify redirect parameter",
                    description="Find the URL parameter that controls redirection.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="// Common parameter names:\n?redirect=\n?url=\n?next=\n?return=\n?returnUrl=\n?goto="
                ),
                VerificationStep(
                    step_number=2,
                    title="Test with external domain",
                    description="Try redirecting to an external domain you control.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="?redirect=https://attacker.com\n?redirect=//attacker.com\n?redirect=https://attacker.com%00.target.com",
                    indicates_vulnerable="Browser navigates to external domain",
                    indicates_safe="Redirect is blocked or stays on same domain"
                ),
                VerificationStep(
                    step_number=3,
                    title="Test bypass techniques",
                    description="Try common bypass techniques for redirect validation.",
                    method=VerificationMethod.CURL_REQUEST,
                    command="""
# Common bypasses:
?redirect=https://target.com@attacker.com
?redirect=https://attacker.com#target.com
?redirect=https://attacker.com?.target.com
?redirect=//attacker.com
?redirect=\\/\\/attacker.com
?redirect=https:attacker.com
""",
                    expected_result="Location header points to attacker domain"
                )
            ],
            indicators_of_success=[
                "Browser redirects to external domain",
                "Location header contains attacker URL",
                "No validation of redirect destination"
            ],
            false_positive_checks=[
                "Does the app validate redirect is same-origin?",
                "Is there a whitelist of allowed domains?",
                "Is the redirect parameter actually used?",
                "Does the app show a warning before redirecting?"
            ],
            impact_confirmation="Show the redirect to an external domain. This enables phishing attacks.",
            report_template="""
## Open Redirect Vulnerability

**Endpoint:** [URL]
**Parameter:** [redirect/url/next]
**Payload:** [external URL]

### Steps to Reproduce
1. Navigate to [base URL]
2. Add ?redirect=[attacker URL]
3. Observe redirect to external domain

### Impact
Attackers can use this for:
- Phishing attacks using trusted domain
- OAuth token theft
- Bypassing referrer checks

### Remediation
- Validate redirect URLs are same-origin
- Use whitelist of allowed redirect destinations
- Avoid using user input for redirects
"""
        )
    
    def _prototype_pollution_playbook(self) -> VerificationPlaybook:
        """Prototype pollution verification playbook."""
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
            title="Prototype Pollution",
            description="Verify that user input can pollute Object.prototype.",
            preconditions=[
                "Identified merge/extend function with user input",
                "Browser DevTools access"
            ],
            steps=[
                VerificationStep(
                    step_number=1,
                    title="Test prototype pollution payload",
                    description="Inject a test property into Object.prototype.",
                    method=VerificationMethod.JAVASCRIPT_CONSOLE,
                    command="""
// Input payload (URL/JSON):
{"__proto__": {"polluted": "yes"}}
// or via URL:
?__proto__[polluted]=yes

// Then check in console:
({}).polluted  // Should return "yes" if vulnerable
""",
                    indicates_vulnerable="({}).polluted returns 'yes'",
                    indicates_safe="({}).polluted returns undefined"
                ),
                VerificationStep(
                    step_number=2,
                    title="Identify gadget chains",
                    description="Look for code that uses properties from prototype.",
                    method=VerificationMethod.MANUAL_CODE_REVIEW,
                    command="""
// Common gadgets to look for:
// - innerHTML usage with template
// - eval with options object
// - child_process.exec with shell option
// - jQuery .html() with template
""",
                    expected_result="Code uses unpolluted property from options"
                ),
                VerificationStep(
                    step_number=3,
                    title="Test with safe XSS gadget",
                    description="Try to achieve XSS via prototype pollution.",
                    method=VerificationMethod.JAVASCRIPT_CONSOLE,
                    command="""
// Pollute with XSS payload:
{"__proto__": {"innerHTML": "<img src=x onerror=console.log('PP-XSS')>"}}

// If the app does: element.innerHTML = obj.innerHTML || ''
// Your payload will execute
""",
                    indicates_vulnerable="XSS executes via polluted property"
                )
            ],
            indicators_of_success=[
                "Object.prototype is polluted",
                "Gadget chain leads to XSS/RCE",
                "No prototype freeze or null prototype"
            ],
            false_positive_checks=[
                "Does the code actually merge user input?",
                "Is Object.prototype frozen?",
                "Does input validation block __proto__?",
                "Is this in unreachable code?"
            ],
            impact_confirmation="Demonstrate XSS or other impact via gadget chain.",
            report_template="""
## Prototype Pollution

**Endpoint:** [URL]
**Injection Point:** [parameter/JSON body]
**Gadget:** [innerHTML/eval/etc.]

### Proof of Concept
1. Send payload: `{"__proto__": {"polluted": "yes"}}`
2. Execute: `({}).polluted` returns "yes"
3. Exploit via: [gadget chain description]

### Impact
Can lead to:
- XSS via DOM gadgets
- RCE on Node.js (via shell options)
- Denial of Service
"""
        )
    
    def _postmessage_playbook(self) -> VerificationPlaybook:
        """PostMessage vulnerability playbook."""
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.POSTMESSAGE_VULNERABILITY,
            title="Insecure PostMessage Handler",
            description="Verify that postMessage handler lacks origin validation.",
            preconditions=[
                "Identified message event listener",
                "Ability to embed target page in iframe"
            ],
            steps=[
                VerificationStep(
                    step_number=1,
                    title="Analyze the message handler",
                    description="Check if origin validation is present.",
                    method=VerificationMethod.MANUAL_CODE_REVIEW,
                    command="""
// Look for these patterns (VULNERABLE):
window.addEventListener('message', (e) => {
    // No origin check!
    doSomething(e.data);
});

// Should be (SAFE):
window.addEventListener('message', (e) => {
    if (e.origin !== 'https://trusted.com') return;
    doSomething(e.data);
});
"""
                ),
                VerificationStep(
                    step_number=2,
                    title="Create proof of concept page",
                    description="Create an HTML page that sends malicious message.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="""
<!-- Create this HTML file locally -->
<!DOCTYPE html>
<html>
<body>
    <iframe id="target" src="https://target.com/vulnerable-page"></iframe>
    <script>
        setTimeout(() => {
            document.getElementById('target')
                .contentWindow
                .postMessage('test_payload', '*');
        }, 2000);
    </script>
</body>
</html>
""",
                    expected_result="Message is received and processed"
                ),
                VerificationStep(
                    step_number=3,
                    title="Test for XSS via postMessage",
                    description="Send XSS payload if handler passes to dangerous sink.",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    command="""
// If handler does: element.innerHTML = e.data
postMessage('<img src=x onerror=console.log("PM-XSS")>', '*');

// If handler does: eval(e.data)
postMessage('console.log("PM-RCE")', '*');
""",
                    indicates_vulnerable="Payload executes in target context"
                )
            ],
            indicators_of_success=[
                "Handler accepts messages from any origin",
                "Message data flows to dangerous sink",
                "XSS or DOM manipulation achieved"
            ],
            false_positive_checks=[
                "Is there origin validation in the handler?",
                "Is the message data sanitized?",
                "Is this handler actually reachable?",
                "Does CSP block the exploitation?"
            ],
            impact_confirmation="Show XSS execution from cross-origin postMessage.",
            report_template="""
## Insecure PostMessage Handler

**Target Page:** [URL]
**Handler Location:** [file:line]
**Missing Check:** Origin validation

### Proof of Concept
```html
<iframe src="https://target.com/page"></iframe>
<script>
    frames[0].postMessage('payload', '*');
</script>
```

### Impact
Attacker can send malicious messages to the page causing:
- XSS via DOM manipulation
- Data theft
- State manipulation
"""
        )
    
    def _idor_playbook(self) -> VerificationPlaybook:
        """IDOR verification playbook."""
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.IDOR,
            title="Insecure Direct Object Reference",
            description="Verify that API endpoints allow access to other users' data by changing IDs.",
            preconditions=[
                "Two test accounts on the application",
                "Identified API endpoint with user-specific ID",
                "Authorization header/cookie available"
            ],
            steps=[
                VerificationStep(
                    step_number=1,
                    title="Identify the vulnerable endpoint",
                    description="Find API calls that use user-specific IDs.",
                    method=VerificationMethod.NETWORK_INSPECTION,
                    command="""
// Common IDOR patterns in JS:
fetch(`/api/users/${userId}/profile`)
fetch(`/api/orders/${orderId}`)
fetch(`/api/documents/${documentId}`)
"""
                ),
                VerificationStep(
                    step_number=2,
                    title="Get object ID from second account",
                    description="Login as User B and capture an ID (order, document, etc.).",
                    method=VerificationMethod.BROWSER_DEVTOOLS,
                    expected_result="User B's object ID"
                ),
                VerificationStep(
                    step_number=3,
                    title="Access User B's data as User A",
                    description="Using User A's session, request User B's object.",
                    method=VerificationMethod.CURL_REQUEST,
                    command="""
# As User A, access User B's resource:
curl 'https://api.target.com/users/USER_B_ID/profile' \\
  -H 'Authorization: Bearer USER_A_TOKEN'
""",
                    indicates_vulnerable="Returns User B's data with User A's token",
                    indicates_safe="Returns 403 Forbidden or 404"
                )
            ],
            indicators_of_success=[
                "Can access other user's data by changing ID",
                "No authorization check on resource ownership",
                "Sequential or guessable IDs"
            ],
            false_positive_checks=[
                "Is authorization properly enforced server-side?",
                "Are you accessing publicly shared data?",
                "Is this your own data under a different ID format?",
                "Is the endpoint actually reachable?"
            ],
            impact_confirmation="Show access to another user's private data using only changed ID.",
            report_template="""
## Insecure Direct Object Reference (IDOR)

**Endpoint:** [API URL]
**Method:** [GET/POST/etc.]
**Vulnerable Parameter:** [userId/orderId/etc.]

### Proof of Concept
1. Login as User A
2. Capture request to `/api/resource/123`
3. Change ID to User B's resource: `/api/resource/456`
4. Observe: User B's data returned

### Impact
Attackers can:
- Access any user's private data
- Enumerate all resources in the system
- Potentially modify/delete other users' data

### Remediation
- Implement authorization checks on resource ownership
- Use non-sequential, unpredictable IDs (UUIDs)
- Add rate limiting to prevent enumeration
"""
        )
    
    # Additional playbooks with simpler structure
    
    def _ssrf_playbook(self) -> VerificationPlaybook:
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.SSRF,
            title="Server-Side Request Forgery",
            description="Verify the application makes requests to attacker-controlled URLs.",
            preconditions=["URL parameter that triggers server-side request", "Burp Collaborator or webhook.site"],
            steps=[
                VerificationStep(1, "Identify URL input", "Find parameter that controls server-side URL",
                    VerificationMethod.NETWORK_INSPECTION),
                VerificationStep(2, "Test with external callback", "Use Burp Collaborator URL",
                    VerificationMethod.BURP_REPEATER, 
                    command="?url=http://BURP_COLLABORATOR_URL",
                    indicates_vulnerable="Receive callback from target server"),
                VerificationStep(3, "Test internal access", "Try accessing internal IPs",
                    VerificationMethod.CURL_REQUEST,
                    command="?url=http://169.254.169.254/latest/meta-data/",
                    indicates_vulnerable="Returns cloud metadata")
            ],
            indicators_of_success=["Server makes request to attacker URL", "Can access internal resources"],
            false_positive_checks=["Is URL validation in place?", "Is this a proxy that only allows specific hosts?"],
            impact_confirmation="Show access to internal metadata or callback received.",
            report_template="## SSRF\n[Standard SSRF report template]"
        )
    
    def _graphql_playbook(self) -> VerificationPlaybook:
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.GRAPHQL_VULNERABILITY,
            title="GraphQL Security Issue",
            description="Verify GraphQL misconfigurations.",
            preconditions=["GraphQL endpoint identified", "Burp Suite or GraphQL client"],
            steps=[
                VerificationStep(1, "Test introspection", "Query the schema",
                    VerificationMethod.CURL_REQUEST,
                    command='curl -X POST -H "Content-Type: application/json" -d \'{"query": "{__schema{types{name}}}"}\' URL'),
                VerificationStep(2, "Find sensitive queries", "Look for mutations without auth",
                    VerificationMethod.MANUAL_CODE_REVIEW)
            ],
            indicators_of_success=["Full schema exposed", "Sensitive queries without auth"],
            false_positive_checks=["Is introspection intentionally enabled?", "Are mutations properly protected?"],
            impact_confirmation="Show schema leak or unauthorized data access.",
            report_template="## GraphQL Introspection/Auth Bypass"
        )
    
    def _nosql_playbook(self) -> VerificationPlaybook:
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.NOSQL_INJECTION,
            title="NoSQL Injection",
            description="Verify NoSQL injection in MongoDB queries.",
            preconditions=["MongoDB backend suspected", "Input that reaches query"],
            steps=[
                VerificationStep(1, "Test operator injection", "Inject MongoDB operators",
                    VerificationMethod.CURL_REQUEST,
                    command='{"username": {"$ne": ""}, "password": {"$ne": ""}}',
                    indicates_vulnerable="Authentication bypassed or different data returned")
            ],
            indicators_of_success=["Query behavior changes with operators", "Auth bypass achieved"],
            false_positive_checks=["Is input sanitized?", "Are operators stripped?"],
            impact_confirmation="Show auth bypass or data extraction.",
            report_template="## NoSQL Injection"
        )
    
    def _jwt_playbook(self) -> VerificationPlaybook:
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.JWT_VULNERABILITY,
            title="JWT Vulnerability",
            description="Verify JWT implementation weaknesses.",
            preconditions=["JWT token available", "jwt_tool or jwt.io"],
            steps=[
                VerificationStep(1, "Decode the token", "Analyze header and payload",
                    VerificationMethod.MANUAL_CODE_REVIEW,
                    command="# Decode at jwt.io or:\necho 'HEADER.PAYLOAD.SIG' | cut -d. -f2 | base64 -d"),
                VerificationStep(2, "Test alg:none attack", "Try algorithm confusion",
                    VerificationMethod.CURL_REQUEST,
                    indicates_vulnerable="Token with alg:none accepted")
            ],
            indicators_of_success=["Weak algorithm accepted", "Signature not verified"],
            false_positive_checks=["Is signature properly verified?", "Is alg header enforced?"],
            impact_confirmation="Show forged token accepted.",
            report_template="## JWT Algorithm Confusion"
        )
    
    def _cors_playbook(self) -> VerificationPlaybook:
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.CORS_MISCONFIGURATION,
            title="CORS Misconfiguration",
            description="Verify overly permissive CORS settings.",
            preconditions=["API endpoint with CORS headers", "Different origin to test from"],
            steps=[
                VerificationStep(1, "Test with arbitrary origin", "Send Origin header",
                    VerificationMethod.CURL_REQUEST,
                    command="curl -H 'Origin: https://evil.com' -I URL",
                    indicates_vulnerable="Access-Control-Allow-Origin reflects evil.com")
            ],
            indicators_of_success=["Origin reflected in ACAO", "Credentials allowed with wildcard"],
            false_positive_checks=["Is this a public API?", "Are cookies/auth actually sent cross-origin?"],
            impact_confirmation="Show sensitive data accessible from attacker origin.",
            report_template="## CORS Misconfiguration"
        )
    
    def _race_condition_playbook(self) -> VerificationPlaybook:
        return VerificationPlaybook(
            vulnerability_type=VulnerabilityType.RACE_CONDITION,
            title="Race Condition",
            description="Verify race condition in async operations.",
            preconditions=["Identified operation that should be atomic", "Ability to send concurrent requests"],
            steps=[
                VerificationStep(1, "Prepare race condition test", "Set up concurrent requests",
                    VerificationMethod.BURP_REPEATER,
                    command="# Use Burp Turbo Intruder or:\nfor i in {1..50}; do curl -X POST URL & done"),
                VerificationStep(2, "Analyze results", "Check for inconsistent state",
                    VerificationMethod.MANUAL_CODE_REVIEW,
                    indicates_vulnerable="Multiple successful operations where only one should succeed")
            ],
            indicators_of_success=["Double-spend achieved", "Limit bypassed", "Inconsistent state"],
            false_positive_checks=["Is locking/mutex in place?", "Is this database-level atomic?"],
            impact_confirmation="Show concrete impact like double-spend or coupon reuse.",
            report_template="## Race Condition / TOCTOU"
        )
    
    def _generic_playbook(self, finding: Finding) -> str:
        """Generate generic playbook for unknown vulnerability types."""
        return f"""
# Manual Verification Required

## Finding: {finding.title}
**Type:** {finding.vulnerability_type.value}
**Confidence:** {finding.calculate_confidence():.1f}%

## Verification Steps

1. **Review the vulnerable code:**
   ```javascript
   {finding.location.code_snippet if finding.location else 'N/A'}
   ```

2. **Identify the data flow:**
   - Source: `{finding.source or 'Unknown'}`
   - Sink: `{finding.sink or 'Unknown'}`

3. **Test manually:**
   - Determine if the code path is reachable
   - Verify if input can be controlled
   - Check for sanitization between source and sink

4. **Confirm exploitability:**
   - What conditions must be true?
   - What is the impact if exploited?

## False Positive Checks
- Is this in dead/unreachable code?
- Is there sanitization not detected by static analysis?
- Is this a test/example file?
"""


# Global playbook generator
PLAYBOOK_GENERATOR = PlaybookGenerator()


def get_verification_playbook(finding: Finding) -> str:
    """Get verification playbook for a finding."""
    return PLAYBOOK_GENERATOR.generate_for_finding(finding)
