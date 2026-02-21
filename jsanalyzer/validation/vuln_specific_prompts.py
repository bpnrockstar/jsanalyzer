"""
Vulnerability-Specific Prompt Templates — Phase 6
===================================================

Each vulnerability class gets a tailored prompt that asks the RIGHT questions,
instead of the generic "is this exploitable?" prompt.

Bug bounty impact:
- XSS prompt asks about output encoding context and DOM sink specifics
- SQLi prompt asks about parameterization and ORM usage
- SSRF prompt asks about URL validation and allowlisting
- IDOR prompt asks about authorization layer analysis

This eliminates false positives that generic prompts miss.
"""

from typing import Optional, Dict, Any


# =====================================================================
# Per-Vulnerability Prompt Templates
# =====================================================================

VULN_PROMPTS: Dict[str, str] = {

    # -----------------------------------------------------------------
    # DOM XSS / Reflected XSS / Stored XSS
    # -----------------------------------------------------------------
    "DOM_XSS": """Analyze this **DOM XSS / Cross-Site Scripting** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**XSS-Specific Analysis** — answer each question:
1. **Sink Context:** Is the sink `innerHTML`, `outerHTML`, `document.write`, or `eval`? Or is it a SAFE sink like `textContent`, `innerText`, `setAttribute` with a safe attribute?
2. **Output Encoding:** Is the data encoded/escaped before reaching the sink? (DOMPurify, escapeHtml, encodeURIComponent, sanitize-html)
3. **Source Controllability:** Is the source FULLY user-controllable (URL hash, query params, postMessage) or only PARTIALLY (e.g., only specific characters)?
4. **CSP Bypass:** Would Content-Security-Policy prevent script execution even if XSS exists?
5. **Framework Protection:** Does the framework auto-escape? (React JSX, Angular templates, Vue v-text)

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "<img src=x onerror=alert(1)>  or null if not exploitable",
    "sink_context": "innerHTML/textContent/eval/other",
    "sanitizer_present": true/false,
    "sanitizer_name": "DOMPurify/escapeHtml/none",
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # SQL Injection
    # -----------------------------------------------------------------
    "SQL_INJECTION": """Analyze this **SQL Injection** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**SQLi-Specific Analysis** — answer each question:
1. **Query Construction:** Is this raw string concatenation/template literals, or parameterized queries ($1, ?, :param)?
2. **ORM Usage:** Is an ORM (Sequelize, Prisma, TypeORM, Knex) being used with safe methods (.findOne, .where)?
3. **Input Validation:** Is the input validated/cast to integer/UUID before query construction?
4. **Database Driver:** Which DB driver? (pg, mysql2, sqlite3, mongodb)
5. **Stored Procedure:** Is this calling a stored procedure with parameters?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "' OR 1=1-- or null if not exploitable",
    "query_type": "raw_concat/template_literal/parameterized/orm",
    "input_validated": true/false,
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # SSRF (Server-Side Request Forgery)
    # -----------------------------------------------------------------
    "SSRF": """Analyze this **Server-Side Request Forgery (SSRF)** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**SSRF-Specific Analysis** — answer each question:
1. **URL Control:** Is the FULL URL user-controlled, or only a path/query parameter?
2. **URL Validation:** Is there URL parsing/validation? (new URL(), url.parse(), regex check)
3. **Allowlist/Denylist:** Is there a domain allowlist or denylist blocking internal IPs?
4. **Protocol Restriction:** Are protocols restricted? (http only, no file://, no gopher://)
5. **Cloud Metadata:** Could this reach cloud metadata endpoints (169.254.169.254)?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "http://169.254.169.254/latest/meta-data/ or null",
    "url_control_level": "full/partial/path_only",
    "validation_present": true/false,
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # Prototype Pollution
    # -----------------------------------------------------------------
    "PROTOTYPE_POLLUTION": """Analyze this **Prototype Pollution** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**Prototype Pollution-Specific Analysis:**
1. **Merge Function:** Is this a deep merge/extend/assign with user-controlled keys?
2. **Key Sanitization:** Are `__proto__`, `constructor`, `prototype` keys filtered?
3. **Object.freeze:** Is the target object frozen/sealed?
4. **Gadget Available:** Is there a downstream gadget that reads from prototype? (template engines, child_process)
5. **Library Version:** Is a known-vulnerable merge library being used? (lodash<4.17.21, jQuery.extend)

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "{{\\\"__proto__\\\": {{\\\"polluted\\\": true}}}} or null",
    "merge_type": "deep_merge/assign/spread/manual",
    "key_filter_present": true/false,
    "gadget_available": true/false,
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # Open Redirect
    # -----------------------------------------------------------------
    "OPEN_REDIRECT": """Analyze this **Open Redirect** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**Open Redirect-Specific Analysis:**
1. **Redirect Method:** Is this `window.location`, `location.href`, `location.assign`, `location.replace`, or HTTP 3xx?
2. **URL Validation:** Is the redirect URL validated? (starts with '/', domain check, regex)
3. **Absolute vs Relative:** Can the attacker supply an absolute URL (https://evil.com)?
4. **Bypass Techniques:** Could `//evil.com`, `javascript:`, or `data:` bypass validation?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "https://evil.com or //evil.com or null",
    "redirect_method": "location.href/replace/assign/meta/header",
    "validation_present": true/false,
    "validation_bypassable": true/false,
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # IDOR (Insecure Direct Object Reference)
    # -----------------------------------------------------------------
    "IDOR": """Analyze this **Insecure Direct Object Reference (IDOR)** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**IDOR-Specific Analysis:**
1. **ID Type:** Is the object ID sequential (1, 2, 3), UUID, or hash?
2. **Authorization Check:** Is there an authorization check verifying the user owns the object?
3. **API Pattern:** Is this REST (GET /api/user/123) or GraphQL?
4. **Scope:** Can changing the ID access OTHER users' data?
5. **Read vs Write:** Is this a read (data leak) or write (data modification) IDOR?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "change id=123 to id=124 or null",
    "id_type": "sequential/uuid/hash",
    "auth_check_present": true/false,
    "impact": "read/write/delete",
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # Secrets / Information Disclosure
    # -----------------------------------------------------------------
    "SECRETS": """Analyze this **Secrets Exposure / Information Disclosure** finding.

**Vulnerability Type:** {vuln_type}
**Source:** {source}
**Location:** {sink}
**Context:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**Secrets-Specific Analysis:**
1. **Secret Type:** Is this an API key, token, password, private key, or connection string?
2. **Public vs Private:** Is this a PUBLIC key (Firebase web config, Stripe publishable, reCAPTCHA site key) or a PRIVATE/SECRET key?
3. **Test/Example:** Is this a test value, placeholder, or example from documentation?
4. **Entropy:** Does the value have high entropy (random-looking) or is it a common placeholder?
5. **Scope:** If leaked, what can an attacker do with this key?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": null,
    "secret_type": "api_key/token/password/private_key/connection_string",
    "is_public_key": true/false,
    "is_test_value": true/false,
    "impact": "description of what attacker can do with this",
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",

    # -----------------------------------------------------------------
    # JWT Vulnerabilities
    # -----------------------------------------------------------------
    "JWT": """Analyze this **JWT Security** vulnerability.

**Vulnerability Type:** {vuln_type}
**Source:** {source}
**Sink:** {sink}
**Context:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

**JWT-Specific Analysis:**
1. **Algorithm:** Is `alg: none` accepted? Is there algorithm confusion (RS256 → HS256)?
2. **Verification:** Is the signature actually verified before trusting claims?
3. **Secret Strength:** Is the HMAC secret weak/hardcoded/default?
4. **Expiry:** Are tokens checked for expiration (exp claim)?
5. **Claims Trust:** Are JWT claims used without validation (userId from token used directly in queries)?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "forged JWT token structure or null",
    "algorithm_issue": "none/confusion/weak_secret/no_verify",
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}""",
}

# -----------------------------------------------------------------
# Fallback generic prompt (for vuln types without a specific template)
# -----------------------------------------------------------------
GENERIC_PROMPT = """Analyze this security vulnerability for REAL exploitability.

**Vulnerability Type:** {vuln_type}
**Source (user input):** {source}
**Sink (dangerous op):** {sink}
**Data Flow Path:** {flow_path}

**Code Snippet:**
```javascript
{code_snippet}
```

Think step-by-step like a bug bounty researcher:
1. Is the SOURCE actually user-controllable?
2. Does the data flow UNBROKEN from source to sink?
3. Is there ANY sanitization/encoding/validation in between?
4. Could a real attacker exploit this with a concrete payload?
5. Is this just standard library/framework code doing its normal job?

Respond with ONLY valid JSON:
{{
    "is_exploitable": true/false,
    "confidence": 0.0-1.0,
    "payload": "concrete working exploit payload if exploitable, null if not",
    "explanation": "detailed reasoning",
    "false_positive_reason": "if not exploitable, explain why"
}}"""


# =====================================================================
# Vulnerability type mapping
# =====================================================================

# Map VulnerabilityType enum values to prompt keys
VULN_TYPE_TO_PROMPT_KEY: Dict[str, str] = {
    # XSS variants
    "DOM_XSS": "DOM_XSS",
    "REFLECTED_XSS": "DOM_XSS",
    "STORED_XSS": "DOM_XSS",
    "XSS": "DOM_XSS",
    
    # Injection variants
    "SQL_INJECTION": "SQL_INJECTION",
    "SQLI": "SQL_INJECTION",
    
    # SSRF
    "SSRF": "SSRF",
    "SERVER_SIDE_REQUEST_FORGERY": "SSRF",
    
    # Prototype Pollution
    "PROTOTYPE_POLLUTION": "PROTOTYPE_POLLUTION",
    
    # Open Redirect
    "OPEN_REDIRECT": "OPEN_REDIRECT",
    
    # IDOR
    "IDOR": "IDOR",
    "INSECURE_DIRECT_OBJECT_REFERENCE": "IDOR",
    
    # Secrets
    "SECRETS_EXPOSURE": "SECRETS",
    "INFO_DISCLOSURE": "SECRETS",
    "HARDCODED_SECRET": "SECRETS",
    
    # JWT
    "JWT_VULNERABILITY": "JWT",
    "JWT": "JWT",
}

# Bounty value tiers for prioritization (higher = validate first)
BOUNTY_PRIORITY: Dict[str, int] = {
    "SQL_INJECTION": 100,
    "SSRF": 95,
    "PROTOTYPE_POLLUTION": 90,
    "IDOR": 85,
    "DOM_XSS": 80,
    "JWT": 75,
    "OPEN_REDIRECT": 60,
    "SECRETS": 50,
}


# =====================================================================
# Public API
# =====================================================================

def get_prompt_for_vuln_type(vuln_type: str) -> str:
    """
    Get the best prompt template for a vulnerability type.
    
    Args:
        vuln_type: Vulnerability type string (e.g., "DOM_XSS", "SQL_INJECTION")
    
    Returns:
        Prompt template string with {vuln_type}, {source}, {sink}, etc. placeholders
    """
    # Normalize the vuln type
    normalized = vuln_type.upper().replace("-", "_").replace(" ", "_")
    
    # Look up in mapping
    prompt_key = VULN_TYPE_TO_PROMPT_KEY.get(normalized)
    
    if prompt_key and prompt_key in VULN_PROMPTS:
        return VULN_PROMPTS[prompt_key]
    
    # Try direct match
    if normalized in VULN_PROMPTS:
        return VULN_PROMPTS[normalized]
    
    # Fallback to generic
    return GENERIC_PROMPT


def get_bounty_priority(vuln_type: str) -> int:
    """
    Get the bounty priority for a vulnerability type.
    Higher = more valuable = validate first.
    
    Returns:
        Priority score (0-100)
    """
    normalized = vuln_type.upper().replace("-", "_").replace(" ", "_")
    prompt_key = VULN_TYPE_TO_PROMPT_KEY.get(normalized, normalized)
    return BOUNTY_PRIORITY.get(prompt_key, 40)  # Default 40 for unknown types


def build_prompt(vuln_type: str, source: str, sink: str,
                 flow_path: str, code_snippet: str) -> str:
    """
    Build a complete prompt for AI validation.
    
    Args:
        vuln_type: Vulnerability type string
        source: Source of user input
        sink: Dangerous sink operation
        flow_path: Data flow path description
        code_snippet: Relevant code snippet
    
    Returns:
        Formatted prompt string ready to send to AI
    """
    template = get_prompt_for_vuln_type(vuln_type)
    
    return template.format(
        vuln_type=vuln_type,
        source=source or "unknown",
        sink=sink or "unknown",
        flow_path=flow_path or "unknown",
        code_snippet=code_snippet or "// no code available",
    )
