# JSAnalyzer - Usage & Demonstration

JSAnalyzer is an enterprise-grade JavaScript security scanner for static and dynamic analysis, vulnerability detection, and automated reporting.

## Installation

1. Clone the repository:
	```sh
	git clone https://github.com/bpnrockstar/jsanalyzer.git
	cd jsanalyzer
	```
2. Install Python dependencies:
	```sh
	pip install -r requirements.txt
	```
3. (Optional) Install recommended external tools for full recon:
	```sh
	go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
	go install github.com/tomnomnom/assetfinder@latest
	go install github.com/lc/gau/v2/cmd/gau@latest
	go install github.com/tomnomnom/waybackurls@latest
	go install github.com/projectdiscovery/katana/cmd/katana@latest
	go install github.com/projectdiscovery/httpx/cmd/httpx@latest
	pip install playwright aiohttp esprima
	playwright install
	```

## Basic Usage

### 1. Reconnaissance & Deep Analysis (Domain)
```sh
python -m jsanalyzer example.com
```
- Performs full recon, crawling, and deep vulnerability analysis on the target domain.
- Output is saved to the `output/` directory by default.

#### With Authentication
```sh
python -m jsanalyzer example.com --cookies c.json
```

#### With AI Validation (Groq/Gemini)
```sh
python -m jsanalyzer example.com --ai --api-key <YOUR_API_KEY>
```

#### Active Verification
```sh
python -m jsanalyzer example.com --verify
```

### 2. Scan Local Files or Directories
```sh
python -m jsanalyzer scan ./app.js
python -m jsanalyzer scan ./src/ --verify --base-url https://target.com
```

### 3. Scan from a List of URLs
```sh
python -m jsanalyzer urls js_urls.txt
```

### 4. List All Vulnerability Detectors
```sh
python -m jsanalyzer list
```

### 5. Check Required Tools
```sh
python -m jsanalyzer tools
```

## Advanced Options
- `--deep` : Enable deep analysis mode
- `--resume` : Resume from previous scan state
- `--pdf` : Generate PDF security report
- `--webhook <url>` : Send notifications to Slack/Discord/Teams
- `--blind-detect` : Enable blind/OOB vulnerability detection
- `--single-thread` : Run in single-threaded mode (Linux/debug)
- `--min-confidence <score>` : Set minimum confidence threshold

## Output
- Results are saved in the `output/` directory by default.
- Reports can be exported as PDF with `--pdf`.

## Example: Full Recon with AI and PDF Report
```sh
python -m jsanalyzer example.com --ai --api-key <YOUR_API_KEY> --pdf
```

---
For more details, see the CLI help:
```sh
python -m jsanalyzer --help
```
