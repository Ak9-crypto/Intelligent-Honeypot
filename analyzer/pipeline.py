
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from parser import parse_jsonl
from classifier import classify_event
from risk_engine import calculate_risk
from pattern_engine import PatternEngine

from recommendations.engine import generate_recommendation

from database.database import (
    initialize_database,
    save_event,
    save_pattern,
    get_database_summary,
    is_event_processed,
    register_processed_event
)


def run_pipeline(log_file, data_source="simulated"):

    if data_source not in ("simulated", "cowrie"):
        raise ValueError(
            "Data source must be 'simulated' or 'cowrie'"
        )

    print("\n========== INTELLIGENT HONEYPOT PIPELINE ==========")
    print(f"Data source: {data_source}")

    events, errors = parse_jsonl(log_file)

    print(f"\nRaw events loaded: {len(events)}")
    print(f"Invalid records:   {errors}")

    connection = initialize_database()
    pattern_engine = PatternEngine()

    processed = 0
    skipped = 0

    try:

        for number, event in enumerate(events, start=1):

            if is_event_processed(connection, event):

                print(f"\n---------- EVENT {number} ----------")
                print("Status: Duplicate event skipped")

                skipped += 1
                continue

            classification = classify_event(event)
            risk = calculate_risk(event, classification)

            temporary_pattern = pattern_engine.process_event(
                event,
                classification
            )

            pattern = save_pattern(
                connection,
                temporary_pattern
            )

            recommendation = generate_recommendation(
                classification["activity"],
                pattern.get("count", 1)
            )

            event_id = save_event(
                connection,
                event,
                classification,
                risk,
                recommendation=recommendation,
                data_source=data_source
            )

            register_processed_event(
                connection,
                event,
                event_id
            )

            processed += 1

            print(f"\n---------- EVENT {number} ----------")
            print(f"Database ID:   {event_id}")
            print(f"Data Source:   {data_source}")
            print(f"Source IP:     {event.get('source_ip')}")
            print(f"Activity:      {classification['activity']}")
            print(f"Risk Score:    {risk['risk_score']}/100")
            print(f"Risk Level:    {risk['risk_level']}")
            print(f"Pattern:       {pattern['status']}")
            print(f"Pattern Count: {pattern['count']}")
            print(f"First Seen:    {pattern['first_seen']}")
            print(f"Last Seen:     {pattern['last_seen']}")

            print("\n--- DEFENSIVE RECOMMENDATION ---")
            print(f"Priority: {recommendation['priority']}")
            print(f"Action: {recommendation['action']}")
            print(
                f"Recommendation: "
                f"{recommendation['recommendation']}"
            )

        summary = get_database_summary(connection)

        print("\n========== PIPELINE SUMMARY ==========")
        print(f"Data source:        {data_source}")
        print(f"Raw events:         {len(events)}")
        print(f"New events saved:   {processed}")
        print(f"Duplicates skipped: {skipped}")
        print(f"Invalid records:    {errors}")
        print(f"Database events:    {summary['events']}")
        print(f"Stored patterns:    {summary['patterns']}")

        print("\nPipeline execution completed!")

    finally:
        connection.close()


if __name__ == "__main__":

    sample_file = (
        PROJECT_DIR / "data" / "raw" / "sample_events.jsonl"
    )

    data_source = "simulated"

    if len(sys.argv) > 1:
        sample_file = Path(sys.argv[1])

    if len(sys.argv) > 2:
        data_source = sys.argv[2].lower()

    if len(sys.argv) > 3:
        print(
            "Usage: python analyzer/pipeline.py "
            "[log_file] [simulated|cowrie]"
        )
        sys.exit(1)

    try:
        run_pipeline(sample_file, data_source)

    except (FileNotFoundError, PermissionError) as error:
        print(f"\nFile error: {error}")

    except Exception as error:
        print(f"\nPipeline error: {error}")
        raise
