
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_DIR))

from database.database import initialize_database


def main():

    connection = initialize_database()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            source_ip,
            activity,
            count,
            first_seen,
            last_seen,
            status
        FROM attack_patterns
        ORDER BY count DESC
    """)

    patterns = cursor.fetchall()

    print("\n========== MAIN DATABASE: ATTACK PATTERNS ==========")

    if not patterns:
        print("No attack patterns found.")

    for number, pattern in enumerate(patterns, start=1):

        print(f"\nPattern #{number}")
        print("Source IP:  ", pattern[0])
        print("Activity:   ", pattern[1])
        print("Count:      ", pattern[2])
        print("First Seen: ", pattern[3])
        print("Last Seen:  ", pattern[4])
        print("Status:     ", pattern[5])

    print("\n========== VERIFICATION COMPLETED ==========")

    connection.close()


if __name__ == "__main__":
    main()
