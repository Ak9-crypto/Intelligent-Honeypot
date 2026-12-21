
from datetime import datetime, timezone


class PatternEngine:

    def __init__(self):
        self.patterns = {}

    def process_event(self, event, classification):

        source_ip = event.get("source_ip", "unknown")
        activity = classification.get(
            "activity", "Unknown Activity"
        )

        # Build a pattern identifier
        pattern_id = f"{source_ip}|{activity}"

        current_time = datetime.now(
            timezone.utc
        ).isoformat()

        if pattern_id not in self.patterns:

            self.patterns[pattern_id] = {
                "source_ip": source_ip,
                "activity": activity,
                "count": 1,
                "first_seen": current_time,
                "last_seen": current_time,
                "status": "New Pattern"
            }

        else:

            pattern = self.patterns[pattern_id]

            pattern["count"] += 1
            pattern["last_seen"] = current_time
            pattern["status"] = "Repeated Pattern"

        return self.patterns[pattern_id]

    def get_all_patterns(self):
        return list(self.patterns.values())


def main():

    engine = PatternEngine()

    print("========== PATTERN ENGINE TEST ==========")

    test_events = [
        {
            "source_ip": "192.0.2.10"
        },
        {
            "source_ip": "192.0.2.10"
        },
        {
            "source_ip": "192.0.2.20"
        }
    ]

    classifications = [
        {"activity": "Failed Login"},
        {"activity": "Failed Login"},
        {"activity": "Command Input"}
    ]

    for number, event in enumerate(
        test_events, start=1
    ):

        result = engine.process_event(
            event,
            classifications[number - 1]
        )

        print(f"\nEvent #{number}")
        print(f"Source IP: {result['source_ip']}")
        print(f"Activity:  {result['activity']}")
        print(f"Count:     {result['count']}")
        print(f"Status:    {result['status']}")

    print("\n========== ALL STORED PATTERNS ==========")

    for pattern in engine.get_all_patterns():
        print(pattern)

    print("\n========== PATTERN TEST COMPLETED ==========")


if __name__ == "__main__":
    main()
