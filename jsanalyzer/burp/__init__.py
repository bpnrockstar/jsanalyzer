"""
JSAnalyzer Burp Suite Extension Package

This package contains the Burp Suite extension for integrating
JSAnalyzer with Burp's proxy and scanner functionality.

Installation:
1. Download Jython standalone JAR from: https://www.jython.org/download
2. In Burp Suite: Extender -> Options -> Python Environment
3. Set the path to jython-standalone-2.7.x.jar
4. Extender -> Extensions -> Add
5. Extension Type: Python
6. Extension File: Select extension.py from this folder

Features:
- Right-click context menu for JS scanning
- Real-time analysis of intercepted JS files
- Results displayed in dedicated Burp tab
- Export findings to JSON
- Automatic severity highlighting
"""

__version__ = "1.0.0"
__author__ = "JSAnalyzer Team"
