
import sys
import tempfile
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from database.database import initialize_database, save_pattern


def main():

    print("========== PERSISTENT PATTERN TEST ==========")

    with tempfile.TemporaryDirectory() as temp_dir:

        test_db = Path(temp_dir) / "pattern_test.db"

        # First execution: create a new pattern
        connection = initialize_database(test_db)

        first_pattern = {
            "source_ip": "192.0.2.50",
            "activity": "Failed Login",
            "count": 1,
            "first_seen": "2026-12-16T10:00:00+00:00",
            "last_seen": "2026-12-16T10:00:00+00:00",
            "status": "New Pattern"
        }

        result1 = save_pattern(connection, first_pattern)

        print("\nFirst execution:")
        print("Count:", result1["count"])
        print("Status:", result1["status"])
        print("First Seen:", result1["first_seen"])

        connection.close()

        # Second execution: reopen database
        connection = initialize_database(test_db)

        second_pattern = {
            "source_ip": "192.0.2.50",
            "activity": "Failed Login",
            "count": 1,
            "first_seen": "2026-12-16T10:05:00+00:00",
            "last_seen": "2026-12-16T10:05:00+00:00",
            "status": "New Pattern"
        }

        result2 = save_pattern(connection, second_pattern)

        print("\nSecond execution:")
        print("Count:", result2["count"])
        print("Status:", result2["status"])
        print("First Seen:", result2["first_seen"])
        print("Last Seen:", result2["last_seen"])

        # Verify persistent memory
        assert result2["count"] == 2
        assert result2["status"] == "Repeated Pattern"
        assert result2["first_seen"] == first_pattern["first_seen"]
        assert result2["last_seen"] == second_pattern["last_seen"]

        connection.close()

        print("\nSUCCESS: Persistent pattern memory works!")
        print("All four checks passed.")


if __name__ == "__main__":
    main()
