import json
import random

# A small set of known-bad IPs (public, well-documented malicious ranges used for testing/demo purposes)
KNOWN_BAD_IPS = [
    "185.220.101.4",
    "185.220.101.5",
    "45.155.205.20",
    "89.248.165.52",
]
KNOWN_CLEAN_IPS = ["8.8.8.8", "1.1.1.1", "142.250.66.14", "13.107.42.14"]
HOSTS = [
    "web-server-01",
    "web-server-02",
    "db-server-01",
    "db-server-02",
    "app-server-03",
    "vpn-gateway-01",
]


def random_ip(malicious=False):
    return random.choice(KNOWN_BAD_IPS if malicious else KNOWN_CLEAN_IPS)


def generate_alert():
    alert_type = random.choice([
        "failed_logins",
        "host_down",
        "disk_space",
        "beaconing",
    ])
    host = random.choice(HOSTS)

    if alert_type == "failed_logins":
        malicious = random.random() < 0.35  # 35% of these are from a bad IP
        count = random.randint(2, 80)
        ip = random_ip(malicious)

        # Ground truth logic: matches what we WANT a correct triage system to conclude
        if malicious:
            expected = "P1"
        elif count > 30:
            expected = "P2"
        else:
            expected = "P3"
        return {"type": alert_type, "host": host, "count": count, "ip": ip}, expected

    elif alert_type == "host_down":
        return {"type": alert_type, "host": host}, "P2"

    elif alert_type == "disk_space":
        pct = random.randint(40, 99)
        expected = "P2" if pct > 90 else "P4"
        return {"type": alert_type, "host": host, "percent_used": pct}, expected

    else:  # beaconing
        return {"type": alert_type, "host": host, "ip": random_ip(True)}, "P1"


def generate_dataset(n=100):
    dataset = []
    for _ in range(n):
        alert, expected = generate_alert()
        dataset.append({"alert": alert, "expected_severity": expected})
    return dataset


if __name__ == "__main__":
    dataset = generate_dataset(100)
    with open("synthetic_alerts.json", "w") as f:
        json.dump(dataset, f, indent=2)
    print(
        f"Generated {len(dataset)} synthetic alerts -> synthetic_alerts.json"
    )
