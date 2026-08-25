import json
from ai_triage import ai_triage_alert
from triage import check_ip_reputation, rule_based_triage

with open("synthetic_alerts.json") as f:
    dataset = json.load(f)

rule_correct = 0
ai_correct = 0
results_rows = []

for item in dataset:
    alert = item["alert"]
    expected = item["expected_severity"]

    reputation = check_ip_reputation(alert["ip"]) if "ip" in alert else None
    rule_sev, _, _ = rule_based_triage(alert, reputation)

    ai_result = ai_triage_alert(alert)
    ai_sev = ai_result["severity"]

    rule_match = rule_sev == expected
    ai_match = ai_sev == expected

    rule_correct += rule_match
    ai_correct += ai_match

    results_rows.append({
        "alert_type": alert["type"],
        "expected": expected,
        "rule_result": rule_sev,
        "rule_correct": rule_match,
        "ai_result": ai_sev,
        "ai_correct": ai_match,
    })

total = len(dataset)
rule_accuracy = round(100 * rule_correct / total, 1)
ai_accuracy = round(100 * ai_correct / total, 1)

print(f"\nEvaluated {total} synthetic alerts")
print(f"Rule-based accuracy: {rule_accuracy}% ({rule_correct}/{total})")
print(f"AI-assisted accuracy: {ai_accuracy}% ({ai_correct}/{total})")

with open("evaluation_results.json", "w") as f:
    json.dump(
        {
            "total_alerts": total,
            "rule_accuracy_pct": rule_accuracy,
            "ai_accuracy_pct": ai_accuracy,
            "rows": results_rows,
        },
        f,
        indent=2,
    )

print("Full breakdown saved -> evaluation_results.json")
