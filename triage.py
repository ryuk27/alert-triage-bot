import csv
from datetime import datetime
import os
import requests
from dotenv import load_dotenv

load_dotenv()
API_KEY = os.getenv("ABUSEIPDB_KEY")


def check_ip_reputation(ip):
    """Ask AbuseIPDB if this IP has a bad history. Returns 0-100 score or None."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        r = requests.get(url, headers=headers, params=params, timeout=10)
        return r.json()["data"]["abuseConfidenceScore"]
    except Exception as e:
        print(f"Lookup failed for {ip}: {e}")
        return None


def rule_based_triage(alert, reputation):
    """The deterministic fallback layer. Always returns a decision even if AI is unavailable."""
    if alert["type"] == "failed_logins":
        if reputation is not None and reputation > 50:
            return (
                "P1",
                f"Source IP has {reputation}% abuse score - likely brute force.",
                "SOC L2 / Security on-call",
            )
        elif alert.get("count", 0) > 30:
            return (
                "P2",
                f"{alert['count']} failed logins, clean IP - possible misconfiguration.",
                "NOC Shift Lead",
            )
        else:
            return "P3", "Failed login count within normal range.", "Log only"

    elif alert["type"] == "host_down":
        return (
            "P2",
            f"{alert.get('host')} unreachable - verify no planned maintenance.",
            "NOC Shift Lead",
        )

    elif alert["type"] == "disk_space":
        pct = alert.get("percent_used", 0)
        if pct > 90:
            return "P2", f"Disk at {pct}% - risk of disruption.", "System Owner"
        return "P4", "Disk usage elevated but not critical.", "Monitor only"

    elif alert["type"] == "beaconing":
        return (
            "P1",
            "Regular-interval connections to external IP - possible C2 beacon.",
            "SOC L2 / Security on-call",
        )

    return (
        "P3",
        "Unrecognized alert type - manual review needed.",
        "NOC Shift Lead",
    )


def log_decision(alert, result, source="rule"):
    file_exists = os.path.isfile("triage_log.csv")
    with open("triage_log.csv", "a", newline="") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow([
                "timestamp",
                "alert_type",
                "host",
                "severity",
                "reason",
                "escalate_to",
                "source",
            ])
        writer.writerow([
            datetime.now().isoformat(),
            alert["type"],
            alert.get("host", ""),
            result["severity"],
            result["reason"],
            result["escalate_to"],
            source,
        ])


def triage_alert(alert):
    reputation = check_ip_reputation(alert["ip"]) if "ip" in alert else None
    severity, reason, escalate_to = rule_based_triage(alert, reputation)
    result = {
        "severity": severity,
        "reason": reason,
        "escalate_to": escalate_to,
        "ip_reputation_score": reputation,
    }
    log_decision(alert, result, source="rule")
    return result


if __name__ == "__main__":
    test_alerts = [
        {
            "type": "failed_logins",
            "host": "10.0.0.5",
            "count": 47,
            "ip": "185.220.101.4",
        },
        {"type": "host_down", "host": "web-server-02"},
        {"type": "disk_space", "host": "db-server-01", "percent_used": 94},
        {"type": "failed_logins", "host": "10.0.0.9", "count": 3, "ip": "8.8.8.8"},
    ]

    for alert in test_alerts:
        result = triage_alert(alert)
        print(f"\nALERT: {alert}")
        print(f" -> Severity: {result['severity']}")
        print(f" -> Reason: {result['reason']}")
        print(f" -> Escalate to: {result['escalate_to']}")
