"""
JSAnalyzer Ultimate Bridge - Burp Suite Extension

A Jython-compatible Burp Suite extension that bridges Burp with the
JSAnalyzer CLI for real-time JavaScript security analysis.

Installation:
1. Open Burp Suite -> Extender -> Extensions
2. Click "Add" -> Extension Type: Python
3. Select this file (extension.py)
4. Ensure Jython standalone JAR is configured in Options

Requirements:
- Burp Suite Professional or Community
- Jython 2.7 standalone JAR
- JSAnalyzer installed and accessible via: python3 -m jsanalyzer

Author: JSAnalyzer Team
Version: 1.0.0
"""

# Jython 2.7 compatible imports
from burp import IBurpExtender
from burp import IContextMenuFactory
from burp import ITab
from burp import IHttpRequestResponse
from burp import IMessageEditorController

from javax.swing import JPanel
from javax.swing import JScrollPane
from javax.swing import JTextArea
from javax.swing import JTable
from javax.swing import JLabel
from javax.swing import JButton
from javax.swing import JSplitPane
from javax.swing import JMenuItem
from javax.swing import SwingUtilities
from javax.swing import BoxLayout
from javax.swing import BorderFactory
from javax.swing.table import DefaultTableModel

from java.awt import BorderLayout
from java.awt import Font
from java.awt import Color
from java.awt import Dimension
from java.awt.event import ActionListener

from java.lang import Runnable
from java.util import ArrayList

import json
import os
import threading
import time

# Jython-compatible subprocess handling
try:
    import subprocess
    HAS_SUBPROCESS = True
except ImportError:
    HAS_SUBPROCESS = False

# For Jython, use Runtime.exec as fallback
from java.lang import Runtime
from java.io import BufferedReader, InputStreamReader


class BurpExtender(IBurpExtender, IContextMenuFactory, ITab):
    """
    Main Burp Suite Extension class.
    
    Implements:
    - IBurpExtender: Core extension interface
    - IContextMenuFactory: Right-click context menu
    - ITab: Custom UI tab in Burp
    """
    
    EXTENSION_NAME = "JSAnalyzer Ultimate Bridge"
    VERSION = "1.0.0"
    
    # Content types that indicate JavaScript
    JS_CONTENT_TYPES = [
        "application/javascript",
        "application/x-javascript",
        "text/javascript",
        "application/ecmascript",
        "text/ecmascript"
    ]
    
    def registerExtenderCallbacks(self, callbacks):
        """
        Called by Burp when the extension is loaded.
        
        Args:
            callbacks: IBurpExtenderCallbacks instance
        """
        # Store callbacks and helpers
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        
        # Set extension name
        callbacks.setExtensionName(self.EXTENSION_NAME)
        
        # Register context menu factory
        callbacks.registerContextMenuFactory(self)
        
        # Initialize UI components
        self._initUI()
        
        # Add custom tab to Burp UI
        callbacks.addSuiteTab(self)
        
        # Print banner to Extender output
        self._printBanner()
        
        self._log("Extension loaded successfully!")
    
    def _printBanner(self):
        """Print a startup banner to the Extender output."""
        banner = """
+===============================================================+
|           JSAnalyzer Ultimate Bridge v{version}                  |
|                                                               |
|   [*] JavaScript Security Scanner for Bug Bounty Hunters      |
|                                                               |
|   Usage:                                                      |
|   1. Right-click on any JS response                           |
|   2. Select "[>] Scan with JSAnalyzer"                        |
|   3. View results in the "JSAnalyzer Results" tab             |
|                                                               |
|   Detects: XSS, Prototype Pollution, Open Redirect,           |
|            Hardcoded Secrets, SSRF, and more!                 |
+===============================================================+
        """.format(version=self.VERSION)
        
        self._callbacks.printOutput(banner)
    
    def _log(self, message):
        """Log a message to Burp's Extender output."""
        timestamp = time.strftime("%H:%M:%S")
        self._callbacks.printOutput("[{time}] {msg}".format(time=timestamp, msg=message))
    
    def _logError(self, message):
        """Log an error message to Burp's Extender errors."""
        timestamp = time.strftime("%H:%M:%S")
        self._callbacks.printError("[{time}] ERROR: {msg}".format(time=timestamp, msg=message))
    
    # =========================================================================
    # IContextMenuFactory Implementation
    # =========================================================================
    
    def createMenuItems(self, invocation):
        """
        Create context menu items for right-click actions.
        
        Args:
            invocation: IContextMenuInvocation with request/response data
            
        Returns:
            List of JMenuItem or None
        """
        # Only show menu for responses
        context = invocation.getInvocationContext()
        
        # Check if this is a response context
        valid_contexts = [
            invocation.CONTEXT_MESSAGE_EDITOR_RESPONSE,
            invocation.CONTEXT_MESSAGE_VIEWER_RESPONSE,
            invocation.CONTEXT_PROXY_HISTORY,
            invocation.CONTEXT_TARGET_SITE_MAP_TABLE,
            invocation.CONTEXT_TARGET_SITE_MAP_TREE
        ]
        
        if context not in valid_contexts:
            return None
        
        # Get selected messages
        messages = invocation.getSelectedMessages()
        if not messages or len(messages) == 0:
            return None
        
        # Check if any message contains JavaScript
        has_js = False
        for message in messages:
            if self._isJavaScriptResponse(message):
                has_js = True
                break
        
        if not has_js:
            return None
        
        # Create menu item
        menu_list = ArrayList()
        
        scan_item = JMenuItem("[>] Scan with JSAnalyzer")
        scan_item.addActionListener(ScanMenuListener(self, invocation))
        menu_list.add(scan_item)
        
        return menu_list
    
    def _isJavaScriptResponse(self, message):
        """
        Check if an HTTP message contains JavaScript.
        
        Args:
            message: IHttpRequestResponse
            
        Returns:
            bool: True if response is JavaScript
        """
        if message is None:
            return False
        
        response = message.getResponse()
        if response is None:
            return False
        
        # Analyze response
        response_info = self._helpers.analyzeResponse(response)
        
        # Check Content-Type header
        headers = response_info.getHeaders()
        for header in headers:
            header_lower = header.lower()
            if header_lower.startswith("content-type:"):
                for js_type in self.JS_CONTENT_TYPES:
                    if js_type in header_lower:
                        return True
        
        # Check URL for .js extension
        request = message.getRequest()
        if request:
            request_info = self._helpers.analyzeRequest(message)
            url = request_info.getUrl()
            if url:
                path = url.getPath()
                if path and path.lower().endswith(".js"):
                    return True
        
        return False
    
    def _onScanClicked(self, invocation):
        """
        Handle the "Scan with JSAnalyzer" menu click.
        
        Args:
            invocation: IContextMenuInvocation
        """
        messages = invocation.getSelectedMessages()
        
        # Run in background thread to avoid blocking Burp UI
        scanner_thread = threading.Thread(
            target=self._scanMessages,
            args=(messages,)
        )
        scanner_thread.daemon = True
        scanner_thread.start()
    
    def _scanMessages(self, messages):
        """
        Scan multiple messages for vulnerabilities.
        
        Args:
            messages: List of IHttpRequestResponse
        """
        total_findings = []
        
        for message in messages:
            if self._isJavaScriptResponse(message):
                findings = self._scanSingleMessage(message)
                if findings:
                    total_findings.extend(findings)
        
        # Update UI with results
        if total_findings:
            self._updateResultsUI(total_findings)
            self._log("Scan complete: {count} findings".format(count=len(total_findings)))
        else:
            self._log("Scan complete: No vulnerabilities found")
            self._appendResult("[OK] Scan complete - No vulnerabilities found\n")
    
    def _scanSingleMessage(self, message):
        """
        Scan a single HTTP message with JSAnalyzer.
        
        Args:
            message: IHttpRequestResponse
            
        Returns:
            List of findings or None
        """
        try:
            # Get response body
            response = message.getResponse()
            if not response:
                return None
            
            response_info = self._helpers.analyzeResponse(response)
            body_offset = response_info.getBodyOffset()
            body_bytes = response[body_offset:]
            
            # Convert to string
            js_content = self._helpers.bytesToString(body_bytes)
            
            if not js_content or len(js_content.strip()) == 0:
                return None
            
            # Get URL for logging
            request_info = self._helpers.analyzeRequest(message)
            url = request_info.getUrl()
            url_str = str(url) if url else "unknown"
            
            self._log("Scanning: {url}".format(url=url_str[:80]))
            self._appendResult("\n" + "=" * 60 + "\n")
            self._appendResult("[*] Scanning: {url}\n".format(url=url_str))
            self._appendResult("=" * 60 + "\n")
            
            # Save to temp file
            temp_file = self._saveTempFile(js_content)
            if not temp_file:
                return None
            
            # Run JSAnalyzer CLI
            findings = self._runJSAnalyzer(temp_file, url_str)
            
            # Clean up temp file
            try:
                os.remove(temp_file)
            except:
                pass
            
            return findings
            
        except Exception as e:
            self._logError("Scan failed: {err}".format(err=str(e)))
            return None
    
    def _saveTempFile(self, content):
        """
        Save JavaScript content to a temporary file.
        
        Args:
            content: JavaScript code string
            
        Returns:
            str: Path to temp file or None
        """
        try:
            # Use /tmp on Unix, temp folder on Windows
            if os.name == 'nt':
                temp_dir = os.environ.get('TEMP', 'C:\\Temp')
            else:
                temp_dir = '/tmp'
            
            temp_path = os.path.join(temp_dir, 'burp_scan.js')
            
            with open(temp_path, 'w') as f:
                f.write(content)
            
            return temp_path
            
        except Exception as e:
            self._logError("Failed to save temp file: {err}".format(err=str(e)))
            return None
    
    def _runJSAnalyzer(self, file_path, source_url):
        """
        Execute JSAnalyzer CLI and parse results.
        
        Args:
            file_path: Path to JS file to scan
            source_url: Original URL of the JS file
            
        Returns:
            List of findings or None
        """
        try:
            # Build command
            cmd = [
                "python3", "-m", "jsanalyzer",
                "scan", file_path,
                "--output-format", "json"
            ]
            
            self._log("Running: {cmd}".format(cmd=" ".join(cmd)))
            
            # Execute command using Java Runtime (Jython compatible)
            stdout_str = self._executeCommand(cmd)
            
            if stdout_str is None:
                return None
            
            if not stdout_str.strip():
                return []
            
            try:
                result = json.loads(stdout_str)
            except ValueError as e:
                # Try to find JSON in output
                json_start = stdout_str.find('{')
                json_end = stdout_str.rfind('}')
                if json_start >= 0 and json_end > json_start:
                    result = json.loads(stdout_str[json_start:json_end+1])
                else:
                    self._logError("Failed to parse JSON output")
                    return None
            
            # Extract findings
            findings = result.get('findings', [])
            
            # Add source URL to each finding
            for finding in findings:
                finding['source_url'] = source_url
            
            return findings
            
        except Exception as e:
            self._logError("Failed to run JSAnalyzer: {err}".format(err=str(e)))
            return None
    
    def _executeCommand(self, cmd):
        """
        Execute command in a Jython-compatible way using Java Runtime.
        
        Args:
            cmd: List of command arguments
            
        Returns:
            stdout as string or None on error
        """
        try:
            # Join command for shell execution
            cmd_str = " ".join(cmd)
            
            # Use Java Runtime.exec()
            runtime = Runtime.getRuntime()
            process = runtime.exec(cmd_str)
            
            # Read stdout
            stdout_reader = BufferedReader(InputStreamReader(process.getInputStream()))
            stderr_reader = BufferedReader(InputStreamReader(process.getErrorStream()))
            
            stdout_lines = []
            line = stdout_reader.readLine()
            while line is not None:
                stdout_lines.append(line)
                line = stdout_reader.readLine()
            
            # Read stderr for logging
            stderr_lines = []
            line = stderr_reader.readLine()
            while line is not None:
                stderr_lines.append(line)
                line = stderr_reader.readLine()
            
            # Wait for process
            exit_code = process.waitFor()
            
            # Close readers
            stdout_reader.close()
            stderr_reader.close()
            
            if stderr_lines:
                stderr_str = "\n".join(stderr_lines)
                if stderr_str.strip():
                    self._log("CLI stderr: {err}".format(err=stderr_str[:200]))
            
            if exit_code != 0:
                self._logError("CLI exited with code {code}".format(code=exit_code))
                return None
            
            return "\n".join(stdout_lines)
            
        except Exception as e:
            self._logError("Command execution failed: {err}".format(err=str(e)))
            return None
    
    # =========================================================================
    # ITab Implementation
    # =========================================================================
    
    def getTabCaption(self):
        """Return the tab caption for Burp UI."""
        return "JSAnalyzer Results"
    
    def getUiComponent(self):
        """Return the main UI component for the tab."""
        return self._mainPanel
    
    def _initUI(self):
        """Initialize the UI components."""
        # Create main panel
        self._mainPanel = JPanel(BorderLayout())
        self._mainPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))
        
        # Create header panel
        header_panel = JPanel()
        header_panel.setLayout(BoxLayout(header_panel, BoxLayout.Y_AXIS))
        
        title_label = JLabel("[*] JSAnalyzer Ultimate - Scan Results")
        title_label.setFont(Font("Dialog", Font.BOLD, 16))
        header_panel.add(title_label)
        
        subtitle_label = JLabel("Right-click on JavaScript responses and select 'Scan with JSAnalyzer'")
        subtitle_label.setFont(Font("Dialog", Font.PLAIN, 12))
        header_panel.add(subtitle_label)
        
        self._mainPanel.add(header_panel, BorderLayout.NORTH)
        
        # Create results table
        columns = ["Severity", "Type", "Title", "Location", "Confidence", "URL"]
        self._tableModel = DefaultTableModel(columns, 0)
        self._resultsTable = JTable(self._tableModel)
        self._resultsTable.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS)
        self._resultsTable.setRowHeight(25)
        
        # Set column widths
        column_model = self._resultsTable.getColumnModel()
        column_model.getColumn(0).setPreferredWidth(80)   # Severity
        column_model.getColumn(1).setPreferredWidth(120)  # Type
        column_model.getColumn(2).setPreferredWidth(250)  # Title
        column_model.getColumn(3).setPreferredWidth(150)  # Location
        column_model.getColumn(4).setPreferredWidth(80)   # Confidence
        column_model.getColumn(5).setPreferredWidth(200)  # URL
        
        table_scroll = JScrollPane(self._resultsTable)
        table_scroll.setPreferredSize(Dimension(800, 300))
        
        # Create details text area
        self._detailsArea = JTextArea()
        self._detailsArea.setEditable(False)
        self._detailsArea.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._detailsArea.setLineWrap(True)
        self._detailsArea.setWrapStyleWord(True)
        details_scroll = JScrollPane(self._detailsArea)
        details_scroll.setPreferredSize(Dimension(800, 200))
        
        # Create split pane
        split_pane = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, details_scroll)
        split_pane.setDividerLocation(300)
        split_pane.setResizeWeight(0.6)
        
        self._mainPanel.add(split_pane, BorderLayout.CENTER)
        
        # Create button panel
        button_panel = JPanel()
        
        clear_button = JButton("Clear Results")
        clear_button.addActionListener(ClearButtonListener(self))
        button_panel.add(clear_button)
        
        export_button = JButton("Export to File")
        export_button.addActionListener(ExportButtonListener(self))
        button_panel.add(export_button)
        
        self._mainPanel.add(button_panel, BorderLayout.SOUTH)
        
        # Store findings for export
        self._allFindings = []
    
    def _updateResultsUI(self, findings):
        """
        Update the results table with new findings.
        
        Args:
            findings: List of finding dictionaries
        """
        # Run on Swing EDT
        SwingUtilities.invokeLater(UpdateUIRunnable(self, findings))
    
    def _addFindingsToTable(self, findings):
        """
        Add findings to the results table (must run on EDT).
        
        Args:
            findings: List of finding dictionaries
        """
        for finding in findings:
            severity = finding.get('severity', 'unknown').upper()
            vuln_type = finding.get('vulnerability_type', finding.get('type', 'unknown'))
            title = finding.get('title', 'Untitled Finding')
            
            # Get location info
            location = finding.get('location', {})
            if isinstance(location, dict):
                loc_str = "{file}:{line}".format(
                    file=location.get('file_path', 'unknown')[-30:],
                    line=location.get('line_start', '?')
                )
            else:
                loc_str = str(location)[:30]
            
            confidence = finding.get('confidence', 0)
            if isinstance(confidence, float):
                conf_str = "{conf:.0f}%".format(conf=confidence)
            else:
                conf_str = str(confidence)
            
            source_url = finding.get('source_url', 'unknown')
            if len(source_url) > 50:
                source_url = source_url[:50] + "..."
            
            # Add row to table
            row = [severity, vuln_type, title, loc_str, conf_str, source_url]
            self._tableModel.addRow(row)
            
            # Log high severity findings
            if severity in ['CRITICAL', 'HIGH']:
                self._callbacks.printOutput(
                    "[!] HIGH SEVERITY: {type} - {title}".format(
                        type=vuln_type,
                        title=title
                    )
                )
            
            # Add to details area
            self._appendFindingDetails(finding)
            
            # Store for export
            self._allFindings.append(finding)
    
    def _appendFindingDetails(self, finding):
        """
        Append finding details to the details text area.
        
        Args:
            finding: Finding dictionary
        """
        severity = finding.get('severity', 'unknown').upper()
        vuln_type = finding.get('vulnerability_type', finding.get('type', 'unknown'))
        title = finding.get('title', 'Untitled')
        description = finding.get('description', 'No description')
        poc = finding.get('poc', finding.get('proof_of_concept', ''))
        remediation = finding.get('remediation', '')
        
        # Severity indicator
        if severity == 'CRITICAL':
            emoji = "[!!!]"
        elif severity == 'HIGH':
            emoji = "[!!]"
        elif severity == 'MEDIUM':
            emoji = "[!]"
        else:
            emoji = "[i]"
        
        details = """
{emoji} [{severity}] {type}
Title: {title}
Description: {description}
""".format(
            emoji=emoji,
            severity=severity,
            type=vuln_type,
            title=title,
            description=description
        )
        
        if poc:
            details += "PoC: {poc}\n".format(poc=poc[:500])
        
        if remediation:
            details += "Remediation: {rem}\n".format(rem=remediation[:300])
        
        details += "-" * 60 + "\n"
        
        self._appendResult(details)
    
    def _appendResult(self, text):
        """
        Append text to the details area (thread-safe).
        
        Args:
            text: Text to append
        """
        SwingUtilities.invokeLater(AppendTextRunnable(self._detailsArea, text))
    
    def _clearResults(self):
        """Clear all results from the UI."""
        # Clear table
        while self._tableModel.getRowCount() > 0:
            self._tableModel.removeRow(0)
        
        # Clear details
        self._detailsArea.setText("")
        
        # Clear stored findings
        self._allFindings = []
        
        self._log("Results cleared")
    
    def _exportResults(self):
        """Export results to a JSON file."""
        if not self._allFindings:
            self._log("No findings to export")
            return
        
        try:
            # Generate filename with timestamp
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = "jsanalyzer_burp_export_{ts}.json".format(ts=timestamp)
            
            # Determine output path
            if os.name == 'nt':
                export_dir = os.environ.get('USERPROFILE', 'C:\\')
            else:
                export_dir = os.environ.get('HOME', '/tmp')
            
            export_path = os.path.join(export_dir, filename)
            
            # Write JSON
            with open(export_path, 'w') as f:
                json.dump({
                    'extension': self.EXTENSION_NAME,
                    'version': self.VERSION,
                    'export_time': time.strftime("%Y-%m-%d %H:%M:%S"),
                    'total_findings': len(self._allFindings),
                    'findings': self._allFindings
                }, f, indent=2)
            
            self._log("Exported {count} findings to: {path}".format(
                count=len(self._allFindings),
                path=export_path
            ))
            
            self._appendResult("\n[OK] Exported to: {path}\n".format(path=export_path))
            
        except Exception as e:
            self._logError("Export failed: {err}".format(err=str(e)))


# =============================================================================
# Swing Runnables (for thread-safe UI updates)
# =============================================================================

class UpdateUIRunnable(Runnable):
    """Runnable to update UI with findings."""
    
    def __init__(self, extender, findings):
        self.extender = extender
        self.findings = findings
    
    def run(self):
        self.extender._addFindingsToTable(self.findings)


class AppendTextRunnable(Runnable):
    """Runnable to append text to a text area."""
    
    def __init__(self, text_area, text):
        self.text_area = text_area
        self.text = text
    
    def run(self):
        self.text_area.append(self.text)
        # Scroll to bottom
        self.text_area.setCaretPosition(self.text_area.getDocument().getLength())


class ClearButtonListener(ActionListener):
    """Listener for the Clear button."""
    
    def __init__(self, extender):
        self.extender = extender
    
    def actionPerformed(self, event):
        self.extender._clearResults()


class ExportButtonListener(ActionListener):
    """Listener for the Export button."""
    
    def __init__(self, extender):
        self.extender = extender
    
    def actionPerformed(self, event):
        self.extender._exportResults()


class ScanMenuListener(ActionListener):
    """Listener for the Scan context menu item."""
    
    def __init__(self, extender, invocation):
        self.extender = extender
        self.invocation = invocation
    
    def actionPerformed(self, event):
        self.extender._onScanClicked(self.invocation)
