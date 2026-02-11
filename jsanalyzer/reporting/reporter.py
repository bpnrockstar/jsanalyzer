"""
Enhanced Reporter with JSON, HTML Dashboard, and Excluded Findings.
Generates professional reports with Chart.js visualization.
Includes JS beautification for readable code snippets.
"""

import json
import logging
import re
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity

# JS Beautifier for readable code snippets
try:
    import jsbeautifier
    JSBEAUTIFIER_AVAILABLE = True
except ImportError:
    jsbeautifier = None
    JSBEAUTIFIER_AVAILABLE = False
from jsanalyzer.poc_generator.generator import CVSS_SCORES, CWE_MAPPING, OWASP_MAPPING

logger = logging.getLogger(__name__)


class Reporter:
    """
    Enhanced vulnerability reporter.
    
    Generates:
    - JSON reports with CVSS 3.1, CWE, OWASP mapping
    - HTML dashboards with Chart.js and Prism.js
    - Excluded findings section for transparency
    """
    
    def __init__(self, config=None):
        self.config = config
        # Handle nested config structure
        if config and hasattr(config, 'reporting'):
            self.report_dir = Path(config.reporting.report_dir)
        elif config and hasattr(config, 'report_dir'):
            self.report_dir = Path(config.report_dir)
        else:
            self.report_dir = Path("./reports")
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.excluded_findings: List[Finding] = []
    
    def set_excluded_findings(self, findings: List[Finding]) -> None:
        """Set the list of excluded/discarded findings for transparency."""
        self.excluded_findings = findings
    
    def beautify_code(self, code: str, max_length: int = 2000) -> str:
        """
        Beautify JavaScript code for human readability.
        
        Args:
            code: Minified or ugly JS code
            max_length: Max output length (truncate if larger)
            
        Returns:
            Beautified code string
        """
        if not code or code == "N/A":
            return code
        
        # Skip if already looks readable (has proper indentation)
        if re.search(r'^\s{2,}', code, re.MULTILINE):
            # Already has indentation, likely readable
            return code[:max_length] + ('...' if len(code) > max_length else '')
        
        if not JSBEAUTIFIER_AVAILABLE:
            # Fallback: basic formatting without jsbeautifier
            return self._basic_format(code, max_length)
        
        try:
            opts = jsbeautifier.default_options()
            opts.indent_size = 2
            opts.indent_char = ' '
            opts.max_preserve_newlines = 2
            opts.preserve_newlines = True
            opts.keep_array_indentation = False
            opts.break_chained_methods = True
            opts.indent_empty_lines = False
            opts.wrap_line_length = 100
            
            beautified = jsbeautifier.beautify(code, opts)
            
            # Truncate if too long
            if len(beautified) > max_length:
                beautified = beautified[:max_length] + '\n// ... (truncated)'
            
            return beautified
            
        except Exception as e:
            logger.debug(f"Beautification failed: {e}")
            return self._basic_format(code, max_length)
    
    def _basic_format(self, code: str, max_length: int) -> str:
        """
        Basic code formatting fallback without jsbeautifier.
        
        Adds line breaks after common statement terminators.
        """
        # Add newlines after semicolons and braces
        formatted = re.sub(r';(?!\s*$)', ';\n', code)
        formatted = re.sub(r'\{(?!\s*$)', '{\n', formatted)
        formatted = re.sub(r'\}(?!\s*[,;)])', '}\n', formatted)
        
        # Truncate
        if len(formatted) > max_length:
            formatted = formatted[:max_length] + '\n// ... (truncated)'
        
        return formatted
    
    def generate(
        self,
        findings: List[Finding],
        stats: Dict[str, Any],
        output_format: str = "json",
        output_path: Optional[Path] = None
    ) -> str:
        """Generate report in specified format."""
        
        generators = {
            "json": self._generate_json,
            "html": self._generate_html,
            "markdown": self._generate_markdown
        }
        
        if output_format not in generators:
            raise ValueError(f"Unsupported format: {output_format}")
        
        content = generators[output_format](findings, stats)
        
        # Determine output path
        ext = {"json": ".json", "html": ".html", "markdown": ".md"}[output_format]
        if output_path is None:
            output_path = self.report_dir / f"report_{datetime.now():%Y%m%d_%H%M%S}{ext}"
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(content)
        
        logger.info(f"Report saved: {output_path}")
        return str(output_path)
    
    def _enrich_finding(self, finding: Finding) -> Dict[str, Any]:
        """Enrich finding with CVSS, CWE, OWASP data."""
        vuln_type = finding.vulnerability_type
        base = finding.to_dict()
        
        base["cvss"] = CVSS_SCORES.get(vuln_type, CVSS_SCORES[VulnerabilityType.OTHER])
        base["cwe"] = CWE_MAPPING.get(vuln_type, CWE_MAPPING[VulnerabilityType.OTHER])
        base["owasp"] = OWASP_MAPPING.get(vuln_type, OWASP_MAPPING[VulnerabilityType.OTHER])
        
        return base
    
    def _generate_json(self, findings: List[Finding], stats: Dict[str, Any]) -> str:
        """Generate structured JSON report with CVSS, CWE, OWASP."""
        report = {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "tool": "JSAnalyzer",
                "version": "1.0.0",
                "architecture": "Zero False Positive"
            },
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
                "high": sum(1 for f in findings if f.severity == Severity.HIGH),
                "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
                "low": sum(1 for f in findings if f.severity == Severity.LOW),
                "excluded_count": len(self.excluded_findings)
            },
            "statistics": stats,
            "findings": [self._enrich_finding(f) for f in findings],
            "excluded_findings": {
                "count": len(self.excluded_findings),
                "reason": "Findings excluded due to insufficient confidence, AI validation failure, or context exclusions",
                "findings": [
                    {
                        "id": f.id[:12],
                        "type": f.vulnerability_type.value,
                        "confidence": f.confidence,
                        "reason": self._get_exclusion_reason(f)
                    }
                    for f in self.excluded_findings[:50]  # Limit to 50
                ]
            }
        }
        
        return json.dumps(report, indent=2)
    
    def _get_exclusion_reason(self, finding: Finding) -> str:
        """Determine why a finding was excluded."""
        if finding.confidence < 85:
            return f"Confidence below threshold ({finding.confidence}%)"
        if finding.ast_score < 0.5:
            return "Failed Gate 1: AST Pattern"
        if finding.context_score < 0.5:
            return "Failed Gate 2: Context Check"
        if finding.exploit_score < 0.5:
            return "Failed Gate 3: Exploitability"
        if finding.ai_score < 0.5:
            return "Failed AI Validation"
        return "Unknown"
    
    def _generate_html(self, findings: List[Finding], stats: Dict[str, Any]) -> str:
        """Generate interactive HTML dashboard with Chart.js and Prism.js."""
        
        # Prepare chart data
        severity_data = {
            "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in findings if f.severity == Severity.LOW)
        }
        
        type_counts = {}
        for f in findings:
            t = f.vulnerability_type.value
            type_counts[t] = type_counts.get(t, 0) + 1
        
        findings_html = f'''
        <div class="table-responsive">
            <table class="display" style="width:100%">
                <thead>
                    <tr>
                        <th>Title</th>
                        <th>Severity</th>
                        <th>Type</th>
                        <th>Location</th>
                        <th>Conf.</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    {self._generate_findings_table_rows(findings)}
                </tbody>
            </table>
        </div>
        '''
        excluded_html = self._generate_excluded_html()
        
        return f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>JSAnalyzer Security Report</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/themes/prism-tomorrow.min.css" rel="stylesheet" />
    <script src="https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/prism.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/prism/1.29.0/components/prism-javascript.min.js"></script>
    <link rel="stylesheet" type="text/css" href="https://cdn.datatables.net/1.13.7/css/jquery.dataTables.min.css">
    <link rel="stylesheet" type="text/css" href="https://cdn.datatables.net/buttons/2.4.2/css/buttons.dataTables.min.css">
    <script src="https://code.jquery.com/jquery-3.7.0.min.js"></script>
    <script src="https://cdn.datatables.net/1.13.7/js/jquery.dataTables.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/2.4.2/js/dataTables.buttons.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdfmake/0.1.53/pdfmake.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdfmake/0.1.53/vfs_fonts.js"></script>
    <script src="https://cdn.datatables.net/buttons/2.4.2/js/buttons.html5.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/2.4.2/js/buttons.print.min.js"></script>
    <style>
        :root {{
            --bg-primary: #0d1117;
            --bg-secondary: #161b22;
            --bg-tertiary: #21262d;
            --text-primary: #f0f6fc;
            --text-secondary: #8b949e;
            --border: #30363d;
            --critical: #f85149;
            --high: #f0883e;
            --medium: #d29922;
            --low: #3fb950;
            --accent: #58a6ff;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; padding: 2rem; }}
        header {{
            background: linear-gradient(135deg, var(--bg-secondary) 0%, var(--bg-tertiary) 100%);
            padding: 2rem;
            border-radius: 12px;
            margin-bottom: 2rem;
            border: 1px solid var(--border);
        }}
        h1 {{ font-size: 2rem; margin-bottom: 0.5rem; }}
        .subtitle {{ color: var(--text-secondary); }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin: 2rem 0;
        }}
        .stat-card {{
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            text-align: center;
        }}
        .stat-value {{ font-size: 2.5rem; font-weight: bold; }}
        .stat-label {{ color: var(--text-secondary); font-size: 0.875rem; text-transform: uppercase; }}
        .critical .stat-value {{ color: var(--critical); }}
        .high .stat-value {{ color: var(--high); }}
        .medium .stat-value {{ color: var(--medium); }}
        .low .stat-value {{ color: var(--low); }}
        .charts-row {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 2rem;
            margin: 2rem 0;
        }}
        .chart-card {{
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
        }}
        .chart-title {{ margin-bottom: 1rem; font-size: 1.125rem; }}
        .findings-section {{ margin-top: 2rem; }}
        .section-title {{
            font-size: 1.5rem;
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid var(--border);
        }}
        .finding {{
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 8px;
            margin-bottom: 1rem;
            overflow: hidden;
        }}
        .finding-header {{
            padding: 1rem 1.5rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            transition: background 0.2s;
        }}
        .finding-header:hover {{ background: var(--bg-tertiary); }}
        .finding-title {{ font-weight: 600; }}
        .finding-badges {{ display: flex; gap: 0.5rem; }}
        .badge {{
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .badge-critical {{ background: var(--critical); color: white; }}
        .badge-high {{ background: var(--high); color: white; }}
        .badge-medium {{ background: var(--medium); color: black; }}
        .badge-low {{ background: var(--low); color: black; }}
        .badge-confidence {{ background: var(--accent); color: white; }}
        .badge-verified {{ background: #238636; color: white; border: 1px solid #2ea043; }}
        .badge-blind {{ background: #ff0055; color: white; border: 1px solid #cc0044; animation: pulse 1.5s infinite; }}
        @keyframes pulse {{
            0%, 100% {{ opacity: 1; }}
            50% {{ opacity: 0.7; }}
        }}
        .finding-body {{ padding: 1.5rem; border-top: 1px solid var(--border); display: none; }}
        .finding.open .finding-body {{ display: block; }}
        .finding-meta {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 1rem;
        }}
        .meta-item {{ background: var(--bg-tertiary); padding: 0.75rem; border-radius: 6px; }}
        .meta-label {{ color: var(--text-secondary); font-size: 0.75rem; text-transform: uppercase; }}
        .meta-value {{ margin-top: 0.25rem; }}
        pre[class*="language-"] {{
            background: var(--bg-primary) !important;
            border-radius: 6px;
            margin: 1rem 0;
        }}
        .excluded-section {{
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            margin-top: 2rem;
        }}
        .excluded-list {{
            max-height: 300px;
            overflow-y: auto;
        }}
        .excluded-item {{
            display: flex;
            justify-content: space-between;
            padding: 0.5rem 0;
            border-bottom: 1px solid var(--border);
            font-size: 0.875rem;
        }}
        .excluded-reason {{ color: var(--text-secondary); }}
        footer {{
            text-align: center;
            padding: 2rem;
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🔒 JSAnalyzer Security Report</h1>
            <p class="subtitle">Generated: {datetime.now():%Y-%m-%d %H:%M:%S} | Zero False Positive Architecture</p>
        </header>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{len(findings)}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-value">{severity_data['critical']}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card high">
                <div class="stat-value">{severity_data['high']}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-value">{severity_data['medium']}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card low">
                <div class="stat-value">{severity_data['low']}</div>
                <div class="stat-label">Low</div>
            </div>
        </div>

        <div class="charts-row">
            <div class="chart-card">
                <h3 class="chart-title">Findings by Severity</h3>
                <canvas id="severityChart"></canvas>
            </div>
            <div class="chart-card">
                <h3 class="chart-title">Findings by Type</h3>
                <canvas id="typeChart"></canvas>
            </div>
        </div>

        <div class="findings-section">
            <h2 class="section-title">Validated Findings</h2>
            {findings_html}
        </div>

        {excluded_html}

        <footer>
            <p>Generated by JSAnalyzer • Zero False Positive JavaScript Security Scanner</p>
        </footer>
    </div>

    <script>
        // Severity Chart
        new Chart(document.getElementById('severityChart'), {{
            type: 'doughnut',
            data: {{
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{{
                    data: [{severity_data['critical']}, {severity_data['high']}, {severity_data['medium']}, {severity_data['low']}],
                    backgroundColor: ['#f85149', '#f0883e', '#d29922', '#3fb950'],
                    borderWidth: 0
                }}]
            }},
            options: {{
                responsive: true,
                plugins: {{ legend: {{ position: 'bottom', labels: {{ color: '#f0f6fc' }} }} }}
            }}
        }});

        // Type Chart
        new Chart(document.getElementById('typeChart'), {{
            type: 'bar',
            data: {{
                labels: {json.dumps([self._escape_html(k) for k in type_counts.keys()])},
                datasets: [{{
                    label: 'Count',
                    data: {json.dumps(list(type_counts.values()))},
                    backgroundColor: '#58a6ff',
                    borderRadius: 4
                }}]
            }},
            options: {{
                responsive: true,
                indexAxis: 'y',
                plugins: {{ legend: {{ display: false }} }},
                scales: {{
                    x: {{ grid: {{ color: '#30363d' }}, ticks: {{ color: '#8b949e' }} }},
                    y: {{ grid: {{ display: false }}, ticks: {{ color: '#f0f6fc' }} }}
                }}
            }}
        }});

        // Initialize DataTable with Export Buttons
        $(document).ready(function() {{
            var table = $('table').DataTable({{
                dom: 'Bfrtip',
                buttons: [
                    'copy', 'csv', 'excel', 'pdf', 'print'
                ],
                pageLength: 25
            }});
            
            // Link custom search if we want (for now default search is fine)
        }});

        // Toggle findings
        function toggleDetails(id) {{
            var row = document.getElementById(id);
            if (row.style.display === 'none') {{
                row.style.display = 'table-row';
            }} else {{
                row.style.display = 'none';
            }}
        }}
    </script>
</body>
</html>'''
    
    def _generate_findings_table_rows(self, findings: List[Finding]) -> str:
        """Generate HTML rows for DataTables."""
        html = ""
        for i, f in enumerate(findings):
            severity_class = f.severity.value.lower()
            
            try:
                code_snippet = f.location.code_snippet if (f.location and f.location.code_snippet) else "N/A"
                if not isinstance(code_snippet, str):
                    code_snippet = str(code_snippet)
                
                # Beautify code snippet for readability
                code_snippet = self.beautify_code(code_snippet)
            except Exception as e:
                logger.warning(f"Error processing code snippet for finding {i}: {e}")
                code_snippet = "Error processing snippet"

            # Check for verification badges
            verified_badge = ''
            metadata = getattr(f, 'metadata', {}) or {}
            
            if metadata.get('blind_verified'):
                # Blind vulnerability confirmed via OOB callback - highest priority
                verified_badge = '<span class="badge badge-blind">🔴 BLIND CONFIRMED</span>'
            elif f.severity == Severity.CRITICAL and 'VERIFIED' in str(metadata):
                verified_badge = '<span class="badge badge-verified">✅ VERIFIED</span>'
            elif metadata.get('badge'):
                badge_text = self._escape_html(str(metadata.get('badge')))
                verified_badge = f'<span class="badge badge-verified">{badge_text}</span>'
            
            row_id = f"finding-{i}"
            
            # Hidden details for expansion (using DataTables child rows logic or custom modal)
            # For simplicity with DataTables, we'll keep the table structure clean and perhaps
            # use a modal or detailed view.
            # actually, let's just make the title clickable to a modal or detail section.
            
            # Simple approach: Searchable columns, and a "Details" button that toggles a row? 
            # DataTables supports child rows but improved HTML structure is needed.
            # Let's stick to a standard table that is searchable, and maybe expandable.
            
            html += f'''
            <tr>
                <td>{self._escape_html(f.title)}</td>
                <td><span class="badge badge-{severity_class}">{f.severity.value}</span></td>
                <td>{self._escape_html(f.vulnerability_type.value)}</td>
                <td>{self._escape_html(f.location.file_path if f.location else 'N/A')}:{f.location.line_start if f.location else ''}</td>
                <td>{f.confidence}% {verified_badge}</td>
                <td><button onclick="toggleDetails('{row_id}')">View Code</button></td>
            </tr>
            <tr id="{row_id}" style="display:none;">
                <td colspan="6">
                    <div class="finding-body" style="display:block;">
                       <p>{self._escape_html(f.description)}</p>
                       {self._generate_blind_verification_details(metadata)}
                       <pre><code class="language-javascript">{self._escape_html(code_snippet)}</code></pre>
                    </div>
                </td>
            </tr>
            '''
        return html
    
    def _generate_blind_verification_details(self, metadata: dict) -> str:
        """Generate HTML for blind/OOB verification details."""
        if not metadata.get('blind_verified'):
            return ""
        
        canary_url = self._escape_html(str(metadata.get('oob_canary_url', 'N/A')))
        interaction_time = self._escape_html(str(metadata.get('oob_interaction_time', 'N/A')))
        
        return f'''
        <div style="background: rgba(255, 0, 85, 0.1); border: 1px solid #ff0055; border-radius: 8px; padding: 1rem; margin: 1rem 0;">
            <h4 style="color: #ff0055; margin: 0 0 0.5rem 0;">🔴 Blind Vulnerability Confirmed via OOB Callback</h4>
            <p style="margin: 0.25rem 0;"><strong>Canary URL:</strong> <code>{canary_url}</code></p>
            <p style="margin: 0.25rem 0;"><strong>Callback Received:</strong> {interaction_time}</p>
            <p style="margin: 0.5rem 0 0 0; color: #ff6b6b; font-size: 0.9rem;">
                ⚠️ This vulnerability was confirmed by receiving an out-of-band HTTP callback, 
                proving the payload was executed on the target.
            </p>
        </div>
        '''
    
    def _generate_excluded_html(self) -> str:
        """Generate HTML for excluded findings section."""
        if not self.excluded_findings:
            return ""
        
        items = ""
        for f in self.excluded_findings[:30]:
            reason = self._get_exclusion_reason(f)
            # SECURITY: Escape user-controlled content
            vuln_type = self._escape_html(f.vulnerability_type.value)
            safe_reason = self._escape_html(reason)
            safe_id = self._escape_html(f.id[:8])
            items += f'''
            <div class="excluded-item">
                <span>{vuln_type} - {safe_id}</span>
                <span class="excluded-reason">{safe_reason}</span>
            </div>'''
        
        return f'''
        <div class="excluded-section">
            <h2 class="section-title">Excluded Findings ({len(self.excluded_findings)})</h2>
            <p style="color: var(--text-secondary); margin-bottom: 1rem;">
                These findings were excluded for transparency. They did not meet confidence thresholds or failed validation.
            </p>
            <div class="excluded-list">{items}</div>
        </div>'''
    
    def _generate_markdown(self, findings: List[Finding], stats: Dict[str, Any]) -> str:
        """Generate markdown report."""
        md = f"""# JSAnalyzer Security Report

**Generated:** {datetime.now():%Y-%m-%d %H:%M:%S}

## Summary
| Metric | Value |
|--------|-------|
| Total Findings | {len(findings)} |
| Critical | {sum(1 for f in findings if f.severity == Severity.CRITICAL)} |
| High | {sum(1 for f in findings if f.severity == Severity.HIGH)} |
| Medium | {sum(1 for f in findings if f.severity == Severity.MEDIUM)} |
| Low | {sum(1 for f in findings if f.severity == Severity.LOW)} |
| Excluded | {len(self.excluded_findings)} |

---

## Findings

"""
        for f in findings:
            cvss = CVSS_SCORES.get(f.vulnerability_type, CVSS_SCORES[VulnerabilityType.OTHER])
            cwe = CWE_MAPPING.get(f.vulnerability_type, CWE_MAPPING[VulnerabilityType.OTHER])
            
            # Beautify code snippet for readability
            code_snippet = f.location.code_snippet if f.location else 'N/A'
            code_snippet = self.beautify_code(code_snippet)
            
            md += f"""### {f.title}

- **Severity:** {f.severity.value}
- **Confidence:** {f.confidence}%
- **CVSS:** {cvss['score']} ({cvss['severity']})
- **CWE:** [{cwe['id']}]({cwe['url']})

{f.description}

```javascript
{code_snippet}
```

---

"""
        
        if self.excluded_findings:
            md += f"""## Excluded Findings

{len(self.excluded_findings)} findings were excluded for not meeting validation thresholds.

| Type | Confidence | Reason |
|------|------------|--------|
"""
            for f in self.excluded_findings[:20]:
                md += f"| {f.vulnerability_type.value} | {f.confidence}% | {self._get_exclusion_reason(f)} |\n"
        
        return md
    
    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters."""
        return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;"))
