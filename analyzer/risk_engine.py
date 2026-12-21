
def calculate_risk(event, classification):
    """
    Calculate an explainable heuristic risk score.
    Score range: 0 to 100.
    """

    activity = classification.get("activity", "")

    risk_points = {
        "Failed Login": 10,
        "Successful Login": 30,
        "Command Input": 20,
        "New Connection": 5,
        "Session Closed": 0,
        "Unknown Activity": 0
    }

    points = risk_points.get(activity, 0)

    reasons = []

    if activity == "Failed Login":
        reasons.append("Failed authentication attempt detected.")

    elif activity == "Successful Login":
        reasons.append("Successful authentication detected.")

    elif activity == "Command Input":
        reasons.append("Command execution activity detected.")

    elif activity == "New Connection":
        reasons.append("New connection established.")

    elif activity == "Unknown Activity":
        reasons.append("Unrecognized event type.")

    score = max(0, min(points, 100))

    if score >= 70:
        risk_level = "Critical"
    elif score >= 40:
        risk_level = "High"
    elif score >= 20:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons
    }


def main():
    print("========== RISK ENGINE TEST ==========")

    test_cases = [
        {
            "event": {"event_type": "cowrie.login.failed"},
            "classification": {
                "activity": "Failed Login"
            }
        },
        {
            "event": {"event_type": "cowrie.login.success"},
            "classification": {
                "activity": "Successful Login"
            }
        },
        {
            "event": {"event_type": "cowrie.command.input"},
            "classification": {
                "activity": "Command Input"
            }
        },
        {
            "event": {"event_type": "cowrie.session.connect"},
            "classification": {
                "activity": "New Connection"
            }
        }
    ]

    for number, test in enumerate(test_cases, start=1):
        result = calculate_risk(
            test["event"],
            test["classification"]
        )

        print(f"\nTest #{number}")
        print(f"Activity:   {test['classification']['activity']}")
        print(f"Risk Score: {result['risk_score']}/100")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Reason:     {', '.join(result['reasons'])}")

    print("\n========== RISK ENGINE TEST COMPLETED ==========")


if __name__ == "__main__":
    main()
