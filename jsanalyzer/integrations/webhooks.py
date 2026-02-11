"""
Webhook Notifications for JSAnalyzer.
Sends real-time alerts to Slack, Discord, and Microsoft Teams.
"""

import aiohttp
import asyncio
import logging
from typing import Optional, Dict, Any
from datetime import datetime

from jsanalyzer.core.finding import Finding, Severity

logger = logging.getLogger(__name__)


class WebhookNotifier:
    """Send real-time notifications to Slack, Discord, Teams."""

    def __init__(self, webhook_url: str, platform: str = "slack"):
        """
        Initialize webhook notifier.

        Args:
            webhook_url: Webhook URL for the platform
            platform: Platform type (slack, discord, teams)
        """
        self.webhook_url = webhook_url
        self.platform = platform.lower()
        self._session: Optional[aiohttp.ClientSession] = None

    async def notify_finding(self, finding: Finding) -> bool:
        """
        Send notification for a single finding.

        Args:
            finding: Finding object to notify about

        Returns:
            True if notification sent successfully, False otherwise
        """
        # Only notify on high-severity findings
        if finding.severity not in [Severity.CRITICAL, Severity.HIGH]:
            logger.debug(f"Skipping notification for {finding.severity.value} finding")
            return False

        payload = self._format_payload(finding)

        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.webhook_url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as response:
                    if response.status == 200:
                        logger.info(f"Webhook notification sent for: {finding.title}")
                        return True
                    else:
                        logger.warning(f"Webhook failed with status {response.status}")
                        return False
        except Exception as e:
            logger.error(f"Failed to send webhook notification: {e}")
            return False

    def _format_payload(self, finding: Finding) -> Dict[str, Any]:
        """Format payload for platform."""
        if self.platform == "slack":
            return self._slack_format(finding)
        elif self.platform == "discord":
            return self._discord_format(finding)
        elif self.platform == "teams":
            return self._teams_format(finding)
        else:
            # Default to Slack format
            return self._slack_format(finding)

    def _slack_format(self, finding: Finding) -> Dict[str, Any]:
        """Slack-compatible webhook payload."""
        color = {
            Severity.CRITICAL: "#FF0000",  # Red
            Severity.HIGH: "#FF6600",      # Orange
            Severity.MEDIUM: "#FFAA00",    # Yellow
            Severity.LOW: "#FFDD00"        # Light yellow
        }.get(finding.severity, "#CCCCCC")

        # Build fields list
        fields = [
            {
                "title": "Type",
                "value": finding.vulnerability_type.value,
                "short": True
            },
            {
                "title": "Confidence",
                "value": f"{finding.confidence}%",
                "short": True
            }
        ]

        # Add CWE if available
        if finding.cwe_ids:
            fields.append({
                "title": "CWE",
                "value": ", ".join(finding.cwe_ids),
                "short": True
            })

        # Add CVSS if available
        if finding.cvss_score:
            fields.append({
                "title": "CVSS Score",
                "value": f"{finding.cvss_score}/10",
                "short": True
            })

        # Add location
        if finding.location:
            fields.append({
                "title": "Location",
                "value": f"{finding.location.file_path}:{finding.location.line_start}"
            })

        # Add bounty estimate
        bounty_estimate = self._get_bounty_estimate(finding)
        if bounty_estimate:
            fields.append({
                "title": "Bounty Estimate",
                "value": bounty_estimate,
                "short": True
            })

        return {
            "text": f"🚨 New {finding.severity.value.upper()} Finding",
            "attachments": [{
                "color": color,
                "title": finding.title,
                "text": finding.description[:500] + "..." if len(finding.description) > 500 else finding.description,
                "fields": fields,
                "footer": "JSAnalyzer",
                "ts": int(finding.detected_at.timestamp()) if finding.detected_at else int(datetime.now().timestamp())
            }]
        }

    def _discord_format(self, finding: Finding) -> Dict[str, Any]:
        """Discord-compatible webhook payload."""
        color = {
            Severity.CRITICAL: 16711680,   # Red
            Severity.HIGH: 16744192,       # Orange
            Severity.MEDIUM: 16755200,     # Yellow
            Severity.LOW: 16776960         # Light yellow
        }.get(finding.severity, 13421772)

        # Build fields list
        fields = [
            {
                "name": "Type",
                "value": finding.vulnerability_type.value,
                "inline": True
            },
            {
                "name": "Confidence",
                "value": f"{finding.confidence}%",
                "inline": True
            }
        ]

        # Add CWE
        if finding.cwe_ids:
            fields.append({
                "name": "CWE",
                "value": ", ".join(finding.cwe_ids) or "N/A",
                "inline": True
            })

        # Add CVSS
        if finding.cvss_score:
            fields.append({
                "name": "CVSS Score",
                "value": f"{finding.cvss_score}/10",
                "inline": True
            })

        # Add location
        if finding.location:
            fields.append({
                "name": "Location",
                "value": f"`{finding.location.file_path}:{finding.location.line_start}`"
            })

        # Add bounty estimate
        bounty_estimate = self._get_bounty_estimate(finding)
        if bounty_estimate:
            fields.append({
                "name": "Bounty Estimate",
                "value": bounty_estimate,
                "inline": True
            })

        return {
            "embeds": [{
                "title": f"🚨 {finding.severity.value.upper()}: {finding.title}",
                "description": finding.description[:2000] + "..." if len(finding.description) > 2000 else finding.description,
                "color": color,
                "fields": fields,
                "footer": {
                    "text": "JSAnalyzer"
                },
                "timestamp": finding.detected_at.isoformat() if finding.detected_at else datetime.now().isoformat()
            }]
        }

    def _teams_format(self, finding: Finding) -> Dict[str, Any]:
        """Microsoft Teams webhook format."""
        theme_color = {
            Severity.CRITICAL: "FF0000",
            Severity.HIGH: "FF6600",
            Severity.MEDIUM: "FFAA00",
            Severity.LOW: "FFDD00"
        }.get(finding.severity, "CCCCCC")

        # Build facts list
        facts = [
            {
                "name": "Severity",
                "value": finding.severity.value.upper()
            },
            {
                "name": "Confidence",
                "value": f"{finding.confidence}%"
            }
        ]

        # Add CWE
        if finding.cwe_ids:
            facts.append({
                "name": "CWE",
                "value": ", ".join(finding.cwe_ids)
            })

        # Add CVSS
        if finding.cvss_score:
            facts.append({
                "name": "CVSS Score",
                "value": f"{finding.cvss_score}/10"
            })

        # Add location
        if finding.location:
            facts.append({
                "name": "Location",
                "value": f"{finding.location.file_path}:{finding.location.line_start}"
            })

        # Add bounty estimate
        bounty_estimate = self._get_bounty_estimate(finding)
        if bounty_estimate:
            facts.append({
                "name": "Bounty Estimate",
                "value": bounty_estimate
            })

        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": f"New {finding.severity.value} finding",
            "themeColor": theme_color,
            "title": f"🚨 {finding.title}",
            "sections": [{
                "facts": facts,
                "text": finding.description[:500] + "..." if len(finding.description) > 500 else finding.description
            }]
        }

    def _get_bounty_estimate(self, finding: Finding) -> Optional[str]:
        """Get estimated bug bounty value."""
        # Mapping based on severity and vulnerability type
        estimates = {
            (Severity.CRITICAL, "stored_xss"): "$2,000-$15,000",
            (Severity.CRITICAL, "dom_xss"): "$1,500-$10,000",
            (Severity.CRITICAL, "sqli"): "$3,000-$25,000",
            (Severity.CRITICAL, "ssrf"): "$2,000-$20,000",
            (Severity.CRITICAL, "rce"): "$5,000-$50,000",
            (Severity.CRITICAL, "xxe"): "$1,000-$15,000",
            (Severity.HIGH, "stored_xss"): "$1,000-$8,000",
            (Severity.HIGH, "dom_xss"): "$500-$5,000",
            (Severity.HIGH, "sqli"): "$1,500-$15,000",
            (Severity.HIGH, "ssrf"): "$1,000-$10,000",
            (Severity.HIGH, "secrets"): "$500-$10,000",
            (Severity.HIGH, "prototype_pollution"): "$800-$8,000",
            (Severity.MEDIUM, "reflected_xss"): "$300-$2,000",
            (Severity.MEDIUM, "open_redirect"): "$200-$1,500",
        }

        key = (finding.severity, finding.vulnerability_type.value)
        return estimates.get(key, None)


async def notify_findings(findings: list, webhook_url: str, platform: str = "slack"):
    """
    Convenience function to notify multiple findings.

    Args:
        findings: List of Finding objects
        webhook_url: Webhook URL
        platform: Platform type (slack, discord, teams)
    """
    if not webhook_url:
        return

    notifier = WebhookNotifier(webhook_url, platform)

    for finding in findings:
        try:
            await notifier.notify_finding(finding)
            # Small delay to avoid rate limiting
            await asyncio.sleep(0.5)
        except Exception as e:
            logger.error(f"Failed to notify finding {finding.id}: {e}")
