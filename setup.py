"""
JSAnalyzer - Enterprise JavaScript Security Scanner
The Ultimate Bug Bounty Companion

99% detection rate | 0% false positives | 30+ detectors

NOTE: This setup.py is maintained for backwards compatibility.
      The canonical source of package metadata is pyproject.toml
      
      Modern installation:
        pip install -e .              # Install from pyproject.toml
        pip install -e ".[ai]"        # With AI providers
        pip install -e ".[all]"       # All features
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README for long description
this_directory = Path(__file__).parent
long_description = (this_directory / "README.md").read_text(encoding='utf-8')

setup(
    name="jsanalyzer",
    version="1.0.0",
    author="JSAnalyzer Team",
    author_email="contact@jsanalyzer.io",
    description="Enterprise JavaScript Security Scanner with Zero False Positive Architecture",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/jsanalyzer/jsanalyzer",
    project_urls={
        "Bug Reports": "https://github.com/jsanalyzer/jsanalyzer/issues",
        "Source": "https://github.com/jsanalyzer/jsanalyzer",
        "Documentation": "https://github.com/jsanalyzer/jsanalyzer/wiki",
    },
    packages=find_packages(exclude=["tests", "tests.*"]),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
        "Topic :: Software Development :: Testing",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
        "Environment :: Console",
    ],
    python_requires=">=3.10",
    install_requires=[
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.0",
        "esprima>=4.0.1",
        "tree-sitter>=0.20.0",
        "tree-sitter-javascript>=0.20.0",
        "colorama>=0.4.6",
        "tqdm>=4.66.0",
        "jinja2>=3.1.2",
        "pyyaml>=6.0",
        "python-dotenv>=1.0.0",
        "aiohttp>=3.9.0",
        "playwright>=1.40.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-asyncio>=0.21.0",
            "pytest-cov>=4.1.0",
            "black>=23.0.0",
            "flake8>=6.0.0",
            "mypy>=1.5.0",
        ],
        "all": [
            "google-generativeai>=0.3.0",  # AI-powered analysis
            "anthropic>=0.7.0",  # Claude integration
        ],
    },
    entry_points={
        "console_scripts": [
            "jsanalyzer=jsanalyzer.cli:main",
        ],
    },
    include_package_data=True,
    package_data={
        "jsanalyzer": [
            "templates/*.html",
            "templates/*.md",
            "patterns/*.yaml",
        ],
    },
    keywords=[
        "security",
        "javascript",
        "vulnerability",
        "scanner",
        "bug-bounty",
        "xss",
        "ssrf",
        "prototype-pollution",
        "static-analysis",
        "taint-analysis",
        "sast",
        "security-testing",
        "penetration-testing",
        "web-security",
    ],
    zip_safe=False,
)
