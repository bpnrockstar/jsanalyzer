# JSAnalyzer: Enterprise-Grade JavaScript Security Scanner

## Overview
JSAnalyzer is a next-generation static analysis tool for JavaScript and TypeScript. It combines constraint-based symbolic execution, business logic reasoning, and AI-level semantic understanding to detect vulnerabilities and logic flaws in modern web applications.

---

## Key Features
- **46+ Security Detectors**: DOM XSS, SSRF, IDOR, Auth Bypass, Prototype Pollution, and more
- **Constraint-Based Symbolic Execution**: Tracks complex conditions, taint, and data flows
- **Workflow & Business Logic Analysis**: Detects payment bypass, auth skips, race conditions, IDOR
- **Rich Taint Tracking**: Multi-engine taint analysis with origin labeling (URL, DOM, STORAGE, API)
- **AI-Enhanced Validation**: Integrates with Groq, Gemini, OpenAI for advanced validation
- **Unified Reasoning Layer**: Correlates findings, builds exploit chains, and prioritizes vulnerabilities
- **Performance Optimized**: Multi-level caching, parallel execution, incremental analysis

---

## Architecture
```
Input (JS/TS files)
  ↓
AST Parsing (tree-sitter)
  ↓
Pre-Analysis (symbolic execution, taint tracking)
  ↓
46+ Detectors (parallel)
  ↓
Workflow Analysis (business logic)
  ↓
AI Semantic Analysis (Claude-style engine)
  ↓
Unified Reasoning (exploit chains, correlation)
  ↓
Validation & FP Filtering
  ↓
Output (JSON, HTML, PDF, Burp hooks)
```

---

## Getting Started
### 1. Install
```bash
git clone https://github.com/your-org/jsanalyzer.git
cd jsanalyzer
pip install -r requirements.txt
```

### 2. Basic Usage
```bash
python -m jsanalyzer scan <target.js> -o <output_dir>
```

### 3. Advanced Usage
- Scan a directory: `python -m jsanalyzer scan ./src -o ./output`
- Enable AI validation: `python -m jsanalyzer scan <target.js> -o <output_dir> --ai --api-key <YOUR_API_KEY>`
- Deep analysis: `--deep` (enables symbolic execution, business logic)
- Minimum confidence: `--min-confidence 80`
- PDF report: `--pdf`

---

## Example: Detecting Business Logic Bugs
```javascript
async function quickCheckout() {
   const cart = getCart();
   cart.total = 0.01; // Attacker controlled!
   await processPayment(cart); // Workflow violation detected!
}
```

---

## Output
- **JSON/HTML Reports**: Detailed findings, exploit chains, remediation advice
- **Burp Suite Hooks**: For live pentesting
- **PDF Reports**: For compliance and executive review

---

## Documentation & Support
- See [DOCUMENTATION.md](DOCUMENTATION.md) for full usage, API, and extension guide
- [GitHub Issues](https://github.com/your-org/jsanalyzer/issues)
- Email: security@your-org.com

---

## License
See [LICENSE](LICENSE)

```
┌─────────────────────────────────────────────────────────────────────┐
│                        JSAnalyzer Pipeline                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐        │
│  │ Recon    │ → │Collection│ → │ Analysis │ → │Validation│        │
│  └──────────┘   └──────────┘   └──────────┘   └──────────┘        │
│       │              │              │              │                │
│       ▼              ▼              ▼              ▼                │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐        │
│  │Subdomains│   │ Passive  │   │30 Detec- │   │ 7-Gate   │        │
│  │JS URLs   │   │ Active   │   │   tors   │   │ Pipeline │        │
│  │Source    │   │ Dynamic  │   │ Semantic │   │ Cross-   │        │
│  │  Maps    │   │Collection│   │ Analysis │   │   File   │        │
│  └──────────┘   └──────────┘   └──────────┘   └──────────┘        │
│                                                     │               │
│                                                     ▼               │
│                                            ┌──────────────┐        │
│                                            │  Reporting   │        │
│                                            ├──────────────┤        │
│                                            │ • HTML       │        │
│                                            │ • SARIF      │        │
│                                            │ • Bug Bounty │        │
│                                            │ • POCs       │        │
│                                            └──────────────┘        │
└─────────────────────────────────────────────────────────────────────┘
```

## 📈 Confidence Scoring

Every finding goes through a sophisticated confidence calculation:

```
Confidence = (AST × 0.25) + (Context × 0.25) + (Exploit × 0.30) + (AI × 0.20)

Where:
- AST Score: Pattern match quality and precision
- Context Score: Code location and execution context
- Exploit Score: Exploitability assessment
- AI Score: Semantic analysis and validation
```

### Confidence Signals

| Signal | Effect | Description |
|--------|--------|-------------|
| Taint Flow Complete | +25% | Source to sink data flow confirmed |
| User Input Confirmed | +20% | User-controlled input verified |
| No Sanitization | +10% | No encoding/escaping detected |
| Dangerous Sink | +15% | Known dangerous function |
| Dynamic Confirmed | +30% | Runtime verification |
| Test File | -40% | Located in test directory |
| Framework Internal | -35% | Part of framework code |
| Sanitizer Present | -45% | Encoding/escaping found |

## 🔒 Security Hardening

JSAnalyzer itself is security-hardened:

- ✅ Path traversal protection in all file operations
- ✅ SSRF protection for URL validation
- ✅ Secret redaction in logs
- ✅ HTML escaping in reports
- ✅ Input validation on all user data
- ✅ Secure temp file handling

## 📁 Project Structure

```
jsanalyzer/
├── core/
│   ├── finding.py          # Finding data structures
│   ├── security.py         # Security controls (PathJail, SSRF protection)
│   ├── detector_registry.py # Detector metadata and registry
│   └── validation_pipeline.py # 7-gate validation
├── analysis/
│   ├── dom_xss_detector.py
│   ├── secrets_detector.py
│   ├── semantic_analyzer.py # Deep code analysis
│   ├── inter_file_taint.py  # Cross-file tracking
│   └── ... (30 detectors)
├── validation/
│   ├── playbooks.py        # Verification playbooks
│   └── manager.py          # Validation orchestration
├── reporting/
│   ├── reporter.py         # HTML/JSON/Markdown
│   ├── sarif_exporter.py   # SARIF format
│   └── bugbounty_report.py # Bug bounty formatting
└── poc_generator/          # Exploit generation
```

## 🎖️ Bug Bounty Optimization

JSAnalyzer is optimized for bug bounty hunting:

### Estimated Bounty Ranges

| Vulnerability | Typical Range |
|--------------|---------------|
| Command Injection | $5,000 - $50,000 |
| Server-Side JS Injection | $10,000 - $50,000 |
| SSRF | $1,000 - $25,000 |
| Prototype Pollution | $500 - $10,000 |
| DOM XSS | $500 - $5,000 |
| Hardcoded Secrets | $500 - $15,000 |
| IDOR | $500 - $10,000 |

### Bug Bounty Report Generation

```python
from jsanalyzer.reporting import BugBountyReportGenerator

generator = BugBountyReportGenerator(program_name="Target")
reports = generator.generate_batch(findings)

# Export HackerOne-ready reports
for report in reports:
    print(report.to_markdown())
```

## 🔌 CI/CD Integration

### GitHub Actions

```yaml
- name: Run JSAnalyzer
  run: |
    python -m jsanalyzer scan ./src --format sarif -o results.sarif
    
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: results.sarif
```

## 📊 Sample Output

```
╔════════════════════════════════════════════════════════════════════╗
║              Ultimate JavaScript Security Scanner v1.0.0            ║
║                    Zero False Positive Architecture                 ║
║                          30 Vulnerability Detectors                 ║
╚════════════════════════════════════════════════════════════════════╝

[+] Scanning: https://target.com
[+] Collected: 47 JavaScript files
[+] Analysis complete: 12 findings

┌─────────────────────────────────────────────────────────────────────┐
│ Finding #1: DOM-Based XSS via innerHTML                             │
├─────────────────────────────────────────────────────────────────────┤
│ Severity:   CRITICAL                                                │
│ Confidence: 94%                                                     │
│ Location:   main.bundle.js:1247                                     │
│ CWE:        CWE-79                                                  │
│ Bounty:     $500 - $5,000 (typical: $1,500)                        │
│                                                                     │
│ Taint Flow: location.hash → innerHTML                               │
│ Validation: ✓ AST | ✓ Taint | ✓ Context | ✓ Exploitable           │
└─────────────────────────────────────────────────────────────────────┘
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new detectors
4. Ensure all tests pass
5. Submit a pull request

## 📜 License

MIT License - See LICENSE file

## 🙏 Acknowledgments

- Built for the bug bounty community
- Inspired by real-world security research
- Designed with zero false positives as the primary goal

---

<div align="center">

**Made with ❤️ for Security Researchers**

[Report Issue](https://github.com/jsanalyzer/issues) • [Request Feature](https://github.com/jsanalyzer/issues)

</div>
