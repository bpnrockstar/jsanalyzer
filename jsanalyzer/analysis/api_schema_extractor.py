"""
API Schema Extractor.

Extracts REST and GraphQL API schemas from JavaScript code.
Critical for finding IDOR, broken access control, and undocumented endpoints.

Bounty Value: $500-$10,000+ per finding
"""

import logging
import re
import json
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field
from pathlib import Path

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)


@dataclass
class APIEndpoint:
    """Represents a discovered API endpoint."""
    method: str
    path: str
    params: List[str] = field(default_factory=list)
    query_params: List[str] = field(default_factory=list)
    body_params: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    auth_required: bool = False
    admin_only: bool = False
    source_file: str = ""
    line_number: int = 0
    raw_code: str = ""


@dataclass 
class GraphQLOperation:
    """Represents a GraphQL query/mutation."""
    operation_type: str  # query, mutation, subscription
    name: str
    fields: List[str] = field(default_factory=list)
    variables: List[str] = field(default_factory=list)
    source_file: str = ""
    line_number: int = 0
    raw_code: str = ""


class APISchemaExtractor:
    """
    Extracts API schemas from JavaScript bundles.
    
    Discovers:
    - REST endpoints with methods, params, and auth requirements
    - GraphQL queries, mutations, subscriptions
    - API versioning patterns
    - Admin/internal endpoints
    - Parameter types and validation hints
    """
    
    # HTTP method patterns
    HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']
    
    # REST API patterns
    REST_PATTERNS = [
        # Fetch API
        r'fetch\s*\(\s*[`\'"]((?:/api|https?://)[^`\'"]+)[`\'"](?:\s*,\s*\{[^}]*method\s*:\s*[\'"](\w+)[\'"])?',
        # Axios
        r'axios\.(\w+)\s*\(\s*[`\'"]((?:/api|https?://)[^`\'"]+)[`\'"]',
        r'axios\s*\(\s*\{[^}]*url\s*:\s*[`\'"]((?:/api|https?://)[^`\'"]+)[`\'"][^}]*method\s*:\s*[\'"](\w+)[\'"]',
        # jQuery AJAX
        r'\$\.(?:ajax|get|post|put|delete)\s*\(\s*[\'"]([^\'"]+)[\'"]',
        r'\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*[\'"]([^\'"]+)[\'"]',
        # XMLHttpRequest
        r'\.open\s*\(\s*[\'"](\w+)[\'"]\s*,\s*[`\'"]((?:/api|https?://)[^`\'"]+)[`\'"]',
        # Template literals with API paths
        r'`((?:/api|https?://)[^`]*\$\{[^}]+\}[^`]*)`',
        # String concatenation patterns
        r'[\'"](?:/api/v\d+|/api)[\'"](?:\s*\+\s*[^\'"]+)+',
    ]
    
    # GraphQL patterns
    GRAPHQL_PATTERNS = [
        # gql tagged template
        r'gql\s*`\s*(query|mutation|subscription)\s+(\w+)[^`]*`',
        # Plain GraphQL strings
        r'[\'"](?:query|mutation|subscription)\s+(\w+)\s*(?:\([^)]*\))?\s*\{[^\'"]*[\'"]',
        # Apollo/URQL operations
        r'use(?:Query|Mutation|Subscription)\s*\(\s*(\w+)',
        # GraphQL endpoint calls
        r'(?:graphql|gql)(?:Endpoint|Url|Uri)\s*[:=]\s*[\'"]([^\'"]+)[\'"]',
    ]
    
    # Parameter extraction patterns
    PARAM_PATTERNS = [
        r'\$\{(\w+)\}',           # Template literal
        r':(\w+)',                 # Path params like /users/:id
        r'\[(\w+)\]',              # Bracket notation
        r'params\.(\w+)',          # params.id
        r'query\.(\w+)',           # query.param
        r'body\.(\w+)',            # body.field
        r'data\.(\w+)',            # data.field
        r'[\'"](\w+)[\'"]\s*:',    # Object keys
    ]
    
    # Admin/internal indicators
    ADMIN_INDICATORS = [
        r'/admin/', r'/internal/', r'/private/', r'/manage/',
        r'/dashboard/', r'/backoffice/', r'/superuser/',
        r'admin=true', r'role=admin', r'isAdmin',
    ]
    
    def __init__(self):
        self.endpoints: List[APIEndpoint] = []
        self.graphql_ops: List[GraphQLOperation] = []
        self.source_code: str = ""
    
    def extract(self, source_code: Any, file_path: str = "unknown") -> Dict[str, Any]:
        """
        Extract API schema from JavaScript code.
        
        Returns:
            Dict with 'rest_endpoints', 'graphql_operations', 'findings'
        """
        # Handle ParsedFile or string
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
        
        self.endpoints = []
        self.graphql_ops = []
        
        # Extract REST endpoints
        self._extract_rest_endpoints(file_path)
        
        # Extract GraphQL operations
        self._extract_graphql_operations(file_path)
        
        # Generate findings for interesting endpoints
        findings = self._generate_findings(file_path)
        
        return {
            "rest_endpoints": [self._endpoint_to_dict(ep) for ep in self.endpoints],
            "graphql_operations": [self._graphql_to_dict(op) for op in self.graphql_ops],
            "findings": findings,
            "summary": {
                "total_rest_endpoints": len(self.endpoints),
                "total_graphql_ops": len(self.graphql_ops),
                "admin_endpoints": len([e for e in self.endpoints if e.admin_only]),
                "auth_required": len([e for e in self.endpoints if e.auth_required]),
            }
        }
    
    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        """Detector interface - returns findings only."""
        result = self.extract(source_code, file_path)
        return result["findings"]
    
    def _extract_rest_endpoints(self, file_path: str) -> None:
        """Extract REST API endpoints."""
        lines = self.source_code.split('\n')
        seen_endpoints: Set[str] = set()
        
        for pattern in self.REST_PATTERNS:
            try:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE | re.MULTILINE):
                    groups = match.groups()
                    
                    # Parse method and path
                    method = "GET"
                    path = ""
                    
                    if len(groups) >= 2 and groups[1]:
                        # Pattern with method
                        if groups[0].upper() in self.HTTP_METHODS:
                            method = groups[0].upper()
                            path = groups[1]
                        else:
                            path = groups[0]
                            method = groups[1].upper() if groups[1].upper() in self.HTTP_METHODS else "GET"
                    elif len(groups) >= 1:
                        path = groups[0]
                    
                    if not path or 'api' not in path.lower():
                        continue
                    
                    # Deduplicate
                    key = f"{method}:{path}"
                    if key in seen_endpoints:
                        continue
                    seen_endpoints.add(key)
                    
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    start = max(0, line_num - 2)
                    end = min(len(lines), line_num + 3)
                    code_context = '\n'.join(lines[start:end])
                    
                    # Extract parameters
                    params = self._extract_params(path)
                    body_params = self._extract_body_params(code_context)
                    
                    # Check if admin/auth required
                    is_admin = any(re.search(ind, path, re.IGNORECASE) for ind in self.ADMIN_INDICATORS)
                    is_admin = is_admin or any(re.search(ind, code_context, re.IGNORECASE) for ind in self.ADMIN_INDICATORS)
                    
                    auth_required = 'auth' in code_context.lower() or 'token' in code_context.lower()
                    
                    self.endpoints.append(APIEndpoint(
                        method=method,
                        path=path,
                        params=params,
                        body_params=body_params,
                        auth_required=auth_required,
                        admin_only=is_admin,
                        source_file=file_path,
                        line_number=line_num,
                        raw_code=code_context
                    ))
                    
            except re.error as e:
                logger.debug(f"Regex error: {e}")
    
    def _extract_graphql_operations(self, file_path: str) -> None:
        """Extract GraphQL queries and mutations."""
        lines = self.source_code.split('\n')
        seen_ops: Set[str] = set()
        
        for pattern in self.GRAPHQL_PATTERNS:
            try:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE | re.MULTILINE):
                    groups = match.groups()
                    
                    if len(groups) >= 2:
                        op_type = groups[0].lower()
                        name = groups[1]
                    elif len(groups) >= 1:
                        op_type = "query"
                        name = groups[0]
                    else:
                        continue
                    
                    key = f"{op_type}:{name}"
                    if key in seen_ops:
                        continue
                    seen_ops.add(key)
                    
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    start = max(0, line_num - 1)
                    end = min(len(lines), line_num + 10)
                    code_context = '\n'.join(lines[start:end])
                    
                    # Extract fields and variables
                    fields = re.findall(r'\b(\w+)(?:\s*\(|\s*\{|\s*$)', code_context)
                    variables = re.findall(r'\$(\w+)', code_context)
                    
                    self.graphql_ops.append(GraphQLOperation(
                        operation_type=op_type,
                        name=name,
                        fields=list(set(fields))[:20],  # Limit
                        variables=list(set(variables)),
                        source_file=file_path,
                        line_number=line_num,
                        raw_code=code_context[:500]
                    ))
                    
            except re.error as e:
                logger.debug(f"Regex error: {e}")
    
    def _extract_params(self, path: str) -> List[str]:
        """Extract URL parameters from path."""
        params = []
        # Path params like :id or {id}
        params.extend(re.findall(r':(\w+)', path))
        params.extend(re.findall(r'\{(\w+)\}', path))
        params.extend(re.findall(r'\$\{(\w+)\}', path))
        return list(set(params))
    
    def _extract_body_params(self, code: str) -> List[str]:
        """Extract body/data parameters from code context."""
        params = []
        # Look for object properties being sent
        for pattern in [r'body\s*:\s*\{([^}]+)\}', r'data\s*:\s*\{([^}]+)\}']:
            match = re.search(pattern, code)
            if match:
                obj_content = match.group(1)
                params.extend(re.findall(r'(\w+)\s*:', obj_content))
        return list(set(params))[:10]  # Limit
    
    def _generate_findings(self, file_path: str) -> List[Finding]:
        """Generate security findings from discovered endpoints."""
        findings: List[Finding] = []
        
        # Check for IDOR-prone endpoints
        for ep in self.endpoints:
            # Endpoints with ID parameters are IDOR candidates
            id_params = [p for p in ep.params if 'id' in p.lower() or p in ['userId', 'user', 'account', 'order']]
            
            if id_params:
                finding = Finding(
                    vulnerability_type=VulnerabilityType.IDOR,
                    title=f"🎯 IDOR Candidate: {ep.method} {ep.path}",
                    description=f"API endpoint with ID parameter discovered.\n\n**Endpoint:** `{ep.method} {ep.path}`\n**ID Parameters:** {', '.join(id_params)}\n\n**Code:**\n```javascript\n{ep.raw_code}\n```",
                    severity=Severity.HIGH if ep.method in ['DELETE', 'PUT', 'PATCH'] else Severity.MEDIUM,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=ep.line_number,
                        line_end=ep.line_number + 5,
                        code_snippet=ep.raw_code
                    ),
                    metadata={
                        "vuln_subtype": "idor_candidate",
                        "endpoint": f"{ep.method} {ep.path}",
                        "id_params": id_params,
                        "bounty_tip": f"Try accessing other users' resources by changing {id_params[0]} parameter",
                        "estimated_bounty": "$500 - $5,000+"
                    }
                )
                findings.append(finding)
            
            # Admin endpoints
            if ep.admin_only:
                finding = Finding(
                    vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                    title=f"🔐 Admin Endpoint: {ep.method} {ep.path}",
                    description=f"Admin/internal API endpoint discovered.\n\n**Endpoint:** `{ep.method} {ep.path}`\n\n**Code:**\n```javascript\n{ep.raw_code}\n```",
                    severity=Severity.HIGH,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=ep.line_number,
                        line_end=ep.line_number + 5,
                        code_snippet=ep.raw_code
                    ),
                    metadata={
                        "vuln_subtype": "admin_endpoint",
                        "endpoint": f"{ep.method} {ep.path}",
                        "bounty_tip": "Test if this endpoint is accessible without admin privileges",
                        "estimated_bounty": "$1,000 - $10,000+"
                    }
                )
                findings.append(finding)
        
        # GraphQL introspection hints
        for op in self.graphql_ops:
            if op.operation_type == "mutation" and any(kw in op.name.lower() for kw in ['delete', 'update', 'create', 'admin']):
                finding = Finding(
                    vulnerability_type=VulnerabilityType.GRAPHQL_VULN,
                    title=f"📊 Sensitive GraphQL Mutation: {op.name}",
                    description=f"Sensitive GraphQL mutation discovered.\n\n**Operation:** `{op.operation_type} {op.name}`\n**Variables:** {', '.join(op.variables) if op.variables else 'None'}\n\n**Code:**\n```graphql\n{op.raw_code[:300]}\n```",
                    severity=Severity.MEDIUM,
                    source_url=file_path,
                    location=Location(
                        file_path=file_path,
                        line_start=op.line_number,
                        line_end=op.line_number + 5,
                        code_snippet=op.raw_code[:300]
                    ),
                    metadata={
                        "vuln_subtype": "graphql_mutation",
                        "operation": op.name,
                        "bounty_tip": "Test authorization on this mutation",
                    }
                )
                findings.append(finding)
        
        return findings
    
    def _endpoint_to_dict(self, ep: APIEndpoint) -> Dict[str, Any]:
        """Convert endpoint to dictionary."""
        return {
            "method": ep.method,
            "path": ep.path,
            "params": ep.params,
            "body_params": ep.body_params,
            "auth_required": ep.auth_required,
            "admin_only": ep.admin_only,
            "source": f"{ep.source_file}:{ep.line_number}"
        }
    
    def _graphql_to_dict(self, op: GraphQLOperation) -> Dict[str, Any]:
        """Convert GraphQL operation to dictionary."""
        return {
            "type": op.operation_type,
            "name": op.name,
            "fields": op.fields,
            "variables": op.variables,
            "source": f"{op.source_file}:{op.line_number}"
        }
    
    def export_openapi(self, base_url: str = "https://api.example.com") -> Dict[str, Any]:
        """Export discovered endpoints as OpenAPI 3.0 schema."""
        paths = {}
        
        for ep in self.endpoints:
            # Normalize path for OpenAPI
            path = ep.path
            for param in ep.params:
                path = re.sub(rf'[\$:]\{{{param}\}}|:{param}', f'{{{param}}}', path)
            
            if path not in paths:
                paths[path] = {}
            
            paths[path][ep.method.lower()] = {
                "summary": f"Discovered endpoint",
                "parameters": [
                    {"name": p, "in": "path", "required": True, "schema": {"type": "string"}}
                    for p in ep.params
                ],
                "security": [{"bearerAuth": []}] if ep.auth_required else [],
                "tags": ["admin"] if ep.admin_only else ["api"],
            }
        
        return {
            "openapi": "3.0.0",
            "info": {
                "title": "Extracted API Schema",
                "version": "1.0.0",
                "description": "API schema extracted by JSAnalyzer"
            },
            "servers": [{"url": base_url}],
            "paths": paths,
            "components": {
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer"
                    }
                }
            }
        }
