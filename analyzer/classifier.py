
def classify_event(event):
    """
    Identify the category of a honeypot event.
    """

    event_type = event.get("event_type", "unknown")

    if event_type == "cowrie.login.failed":
        return {
            "category": "Authentication",
            "activity": "Failed Login",
            "severity": "Medium"
        }

    elif event_type == "cowrie.login.success":
        return {
            "category": "Authentication",
            "activity": "Successful Login",
            "severity": "High"
        }

    elif event_type == "cowrie.command.input":
        return {
            "category": "Command Execution",
            "activity": "Command Input",
            "severity": "High"
        }

    elif event_type == "cowrie.session.connect":
        return {
            "category": "Connection",
            "activity": "New Connection",
            "severity": "Low"
        }

    elif event_type == "cowrie.session.closed":
        return {
            "category": "Connection",
            "activity": "Session Closed",
            "severity": "Low"
        }

    else:
        return {
            "category": "Unknown",
            "activity": "Unknown Activity",
            "severity": "Low"
        }


def main():
    print("========== ATTACK CLASSIFIER TEST ==========")

    test_events = [
        {"event_type": "cowrie.login.failed"},
        {"event_type": "cowrie.login.success"},
        {"event_type": "cowrie.command.input"},
        {"event_type": "cowrie.session.connect"},
        {"event_type": "cowrie.session.closed"},
        {"event_type": "unknown.event"}
    ]

    for number, event in enumerate(test_events, start=1):
        result = classify_event(event)

        print(f"\nTest #{number}")
        print(f"Event:     {event['event_type']}")
        print(f"Category:  {result['category']}")
        print(f"Activity:  {result['activity']}")
        print(f"Severity:  {result['severity']}")

    print("\n========== CLASSIFIER TEST COMPLETED ==========")


if __name__ == "__main__":
    main()
