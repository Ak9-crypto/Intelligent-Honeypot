
import json
import sys
from pathlib import Path


def parse_event(event):
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    normalized = {
        "event_type": event.get("eventid", "unknown"),
        "timestamp": event.get("timestamp"),
        "source_ip": event.get("src_ip"),
        "session_id": event.get("session"),
        "username": event.get("username"),
        "command": event.get("input"),
        "message": event.get("message"),
        "sensor": event.get("sensor"),
    }

    return {
        key: value
        for key, value in normalized.items()
        if value is not None
    }


def parse_jsonl(file_path):
    results = []
    errors = 0

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
                results.append(parse_event(event))

            except (json.JSONDecodeError, ValueError) as error:
                errors += 1
                print(
                    f"Warning: Line {line_number}: {error}",
                    file=sys.stderr
                )

    return results, errors


def main():
    if len(sys.argv) != 2:
        print("Usage: python parser.py <jsonl_log_file>")
        return

    try:
        events, errors = parse_jsonl(sys.argv[1])

        print("\n========== HONEYPOT EVENT PARSER ==========")

        for number, event in enumerate(events, start=1):
            print(f"\nEvent #{number}")
            print(json.dumps(event, indent=4))

        print("\n============== SUMMARY ===================")
        print(f"Successfully parsed: {len(events)}")
        print(f"Invalid records:     {errors}")
        print("===========================================")

    except (FileNotFoundError, PermissionError) as error:
        print(f"File error: {error}")


if __name__ == "__main__":
    main()
