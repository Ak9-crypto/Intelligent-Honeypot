
import json
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent.parent

RULES_FILE = PROJECT_DIR / "recommendations" / "rules.json"


def load_rules():

    with RULES_FILE.open("r", encoding="utf-8") as file:
        return json.load(file)


def generate_recommendation(activity, pattern_count=1):

    rules = load_rules()

    rule = rules.get(activity)

    if rule is None:
        rule = rules["Unknown Activity"]

    recommendation = rule["recommendation"]
    priority = rule["priority"]

    # Increase attention for recurring failed logins
    if activity == "Failed Login" and pattern_count >= 3:
        recommendation = (
            "Repeated failed logins detected. "
            "Apply login rate limiting, review authentication "
            "policies and monitor the source."
        )
        priority = "High"

    return {
        "activity": activity,
        "recommendation": recommendation,
        "action": rule["action"],
        "priority": priority
    }


def main():

    print("========== DEFENSIVE RECOMMENDATION TEST ==========")

    test_cases = [
        ("Failed Login", 1),
        ("Failed Login", 5),
        ("Successful Login", 1),
        ("Command Input", 2),
        ("New Connection", 1),
        ("Unknown Activity", 1)
    ]

    for number, (activity, count) in enumerate(
        test_cases, start=1
    ):

        result = generate_recommendation(activity, count)

        print(f"\nTest #{number}")
        print(f"Activity: {result['activity']}")
        print(f"Pattern Count: {count}")
        print(f"Priority: {result['priority']}")
        print(f"Action: {result['action']}")
        print(f"Recommendation: {result['recommendation']}")

    print("\n========== RECOMMENDATION TEST COMPLETED ==========")


if __name__ == "__main__":
    main()
