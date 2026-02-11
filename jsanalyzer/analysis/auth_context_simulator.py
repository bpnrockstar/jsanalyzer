"""
Auth Context Simulator
======================

Simulates different authentication contexts to detect privilege escalation.

Tests the application under three contexts:
1. Unauthenticated (user = null)
2. Regular User (user = {role: 'user'})
3. Admin (user = {role: 'admin'})

Compares which code paths execute in each context to identify:
- Features accessible without auth
- User features accessible to unauthenticated
- Admin features accessible to regular users
"""

import logging
from typing import List, Dict, Any, Set
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class AuthContext:
    """Represents an authentication context."""
    name: str
    user_object: Dict[str, Any]
    
    @staticmethod
    def unauthenticated():
        return AuthContext("Unauthenticated", {})
    
    @staticmethod
    def regular_user():
        return AuthContext("Regular User", {"role": "user", "isAdmin": False})
    
    @staticmethod
    def admin():
        return AuthContext("Admin", {"role": "admin", "isAdmin": True})


@dataclass
class AccessibleFeature:
    """A feature accessible in a given context."""
    feature_name: str
    file_path: str
    line: int
    context: str


@dataclass
class AuthContextReport:
    """Report of auth context simulation."""
    contexts: List[AuthContext] = field(default_factory=list)
    features_by_context: Dict[str, List[AccessibleFeature]] = field(default_factory=dict)
    privilege_escalation_risks: List[Dict[str, Any]] = field(default_factory=list)
    
    def save(self, output_path: Path):
        """Save report to markdown file."""
        content = """# Auth Context Simulation Report

## Overview
This report shows which features are accessible under different authentication contexts.

"""
        
        # Create comparison table
        content += "## Feature Access Matrix\n\n"
        content += "| Feature | Unauth | User | Admin |\n"
        content += "|:---|:---:|:---:|:---:|\n"
        
        # Get all unique features
        all_features = set()
        for features in self.features_by_context.values():
            for f in features:
                all_features.add(f.feature_name)
        
        for feature in sorted(all_features):
            unauth = "✅" if any(f.feature_name == feature for f in self.features_by_context.get("Unauthenticated", [])) else "❌"
            user = "✅" if any(f.feature_name == feature for f in self.features_by_context.get("Regular User", [])) else "❌"
            admin = "✅" if any(f.feature_name == feature for f in self.features_by_context.get("Admin", [])) else "❌"
            
            content += f"| `{feature}` | {unauth} | {user} | {admin} |\n"
        
        # Privilege escalation risks
        content += "\n## ⚠️ Privilege Escalation Risks\n\n"
        if self.privilege_escalation_risks:
            for risk in self.privilege_escalation_risks:
                content += f"### {risk['title']}\n\n"
                content += f"**Severity:** {risk['severity']}\n\n"
                content += f"{risk['description']}\n\n"
                content += f"**Location:** `{risk['file']}:{risk['line']}`\n\n"
                content += "---\n\n"
        else:
            content += "*No privilege escalation risks detected.*\n\n"
        
        output_path.write_text(content, encoding='utf-8')
        logger.info(f"Auth context report saved to {output_path}")


class AuthContextSimulator:
    """
    Simulates different authentication contexts.
    
    NOTE: This is a simplified simulation based on static analysis.
    For full accuracy, dynamic testing is required.
    """
    
    def simulate(self, parsed_files: List[Any]) -> AuthContextReport:
        """
        Simulate auth contexts across all files.
        
        Args:
            parsed_files: List of ParsedFile objects
            
        Returns:
            AuthContextReport
        """
        report = AuthContextReport()
        
        # Define contexts
        contexts = [
            AuthContext.unauthenticated(),
            AuthContext.regular_user(),
            AuthContext.admin()
        ]
        
        report.contexts = contexts
        
        # For each context, determine accessible features
        for context in contexts:
            features = self._get_accessible_features(parsed_files, context)
            report.features_by_context[context.name] = features
        
        # Detect privilege escalation risks
        report.privilege_escalation_risks = self._detect_escalation_risks(report)
        
        return report
    
    def _get_accessible_features(
        self, 
        parsed_files: List[Any], 
        context: AuthContext
    ) -> List[AccessibleFeature]:
        """
        Determine which features are accessible in a given context.
        
        This is a simplified heuristic-based approach.
        """
        import re
        
        features = []
        
        for parsed_file in parsed_files:
            if not parsed_file or not parsed_file.content:
                continue
            
            lines = parsed_file.content.split('\n')
            
            for i, line in enumerate(lines, 1):
                # Look for function definitions
                func_match = re.search(r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)', line)
                if func_match:
                    func_name = func_match.group(1)
                    
                    # Check if this function is accessible in this context
                    if self._is_accessible(lines, i - 1, context):
                        features.append(AccessibleFeature(
                            feature_name=func_name,
                            file_path=parsed_file.file_path,
                            line=i,
                            context=context.name
                        ))
        
        return features
    
    def _is_accessible(self, lines: List[str], func_line_idx: int, context: AuthContext) -> bool:
        """
        Check if a function is accessible in the given context.
        
        Looks for auth checks before the function.
        """
        import re
        
        # Look back for auth checks
        for i in range(max(0, func_line_idx - 10), func_line_idx):
            line = lines[i]
            
            # Check for role checks
            if re.search(r'(role|isAdmin|user\.role)', line):
                # If checking for admin
                if 'admin' in line.lower():
                    return context.user_object.get('role') == 'admin'
                # If checking for authenticated user
                if 'user' in line.lower():
                    return bool(context.user_object)
        
        # No auth check found - assume public
        return True
    
    def _detect_escalation_risks(self, report: AuthContextReport) -> List[Dict[str, Any]]:
        """Detect privilege escalation risks by comparing contexts."""
        risks = []
        
        unauth_features = {f.feature_name for f in report.features_by_context.get("Unauthenticated", [])}
        user_features = {f.feature_name for f in report.features_by_context.get("Regular User", [])}
        admin_features = {f.feature_name for f in report.features_by_context.get("Admin", [])}
        
        # Check for admin features accessible to regular users
        admin_only = admin_features - user_features
        user_can_access_admin = user_features & admin_only
        
        if user_can_access_admin:
            for feature in user_can_access_admin:
                # Find the feature object
                feature_obj = next(
                    (f for f in report.features_by_context.get("Regular User", []) if f.feature_name == feature),
                    None
                )
                if feature_obj:
                    risks.append({
                        "title": f"Regular User Can Access Admin Feature: {feature}",
                        "severity": "HIGH",
                        "description": f"The feature `{feature}` appears to be admin-only but is accessible to regular users.",
                        "file": feature_obj.file_path,
                        "line": feature_obj.line
                    })
        
        # Check for authenticated features accessible without auth
        auth_only = (user_features | admin_features) - unauth_features
        unauth_can_access = unauth_features & auth_only
        
        if unauth_can_access:
            for feature in unauth_can_access:
                feature_obj = next(
                    (f for f in report.features_by_context.get("Unauthenticated", []) if f.feature_name == feature),
                    None
                )
                if feature_obj:
                    risks.append({
                        "title": f"Unauthenticated Access to Protected Feature: {feature}",
                        "severity": "CRITICAL",
                        "description": f"The feature `{feature}` requires authentication but is accessible without it.",
                        "file": feature_obj.file_path,
                        "line": feature_obj.line
                    })
        
        return risks


def simulate_auth_contexts(parsed_files: List[Any]) -> AuthContextReport:
    """Convenience function to simulate auth contexts."""
    simulator = AuthContextSimulator()
    return simulator.simulate(parsed_files)
