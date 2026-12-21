
import sqlite3
import json
import hashlib
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent.parent

DATABASE_PATH = (
    PROJECT_DIR / "data" / "processed" / "honeypot.db"
)


def event_fingerprint(event):
    """Generate a stable SHA-256 fingerprint for an event."""

    fields = [
        "event_type",
        "timestamp",
        "source_ip",
        "session_id",
        "username",
        "command"
    ]

    event_data = {
        field: event.get(field)
        for field in fields
    }

    event_json = json.dumps(
        event_data,
        sort_keys=True,
        ensure_ascii=False
    )

    return hashlib.sha256(
        event_json.encode("utf-8")
    ).hexdigest()


def initialize_database(db_path=DATABASE_PATH):

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT,
            timestamp TEXT,
            source_ip TEXT,
            session_id TEXT,
            username TEXT,
            command TEXT,
            category TEXT,
            activity TEXT,
            severity TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            reasons TEXT,
            data_source TEXT DEFAULT 'simulated',
            recommendation TEXT,
            recommended_action TEXT,
            recommendation_priority TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS attack_patterns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern_key TEXT UNIQUE,
            source_ip TEXT,
            activity TEXT,
            count INTEGER DEFAULT 1,
            first_seen TEXT,
            last_seen TEXT,
            status TEXT
        )
    """)

    # Create duplicate-tracking table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS processed_event_fingerprints (
            fingerprint TEXT PRIMARY KEY,
            event_id INTEGER,
            processed_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Safely migrate older event tables
    cursor.execute("PRAGMA table_info(events)")
    existing_columns = {
        row[1] for row in cursor.fetchall()
    }

    new_columns = {
        "recommendation": "TEXT",
        "recommended_action": "TEXT",
        "recommendation_priority": "TEXT"
    }

    for column, data_type in new_columns.items():
        if column not in existing_columns:
            cursor.execute(
                f"ALTER TABLE events ADD COLUMN {column} {data_type}"
            )

    # Register fingerprints for existing events.
    # INSERT OR IGNORE preserves historical records and
    # handles duplicates already present in the database.
    cursor.execute("""
        SELECT
            id,
            event_type,
            timestamp,
            source_ip,
            session_id,
            username,
            command
        FROM events
        ORDER BY id
    """)

    existing_events = cursor.fetchall()

    for row in existing_events:

        event = {
            "event_type": row[1],
            "timestamp": row[2],
            "source_ip": row[3],
            "session_id": row[4],
            "username": row[5],
            "command": row[6]
        }

        fingerprint = event_fingerprint(event)

        cursor.execute("""
            INSERT OR IGNORE INTO processed_event_fingerprints
            (fingerprint, event_id)
            VALUES (?, ?)
        """, (fingerprint, row[0]))

    connection.commit()

    return connection


def is_event_processed(connection, event):

    fingerprint = event_fingerprint(event)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT 1
        FROM processed_event_fingerprints
        WHERE fingerprint = ?
    """, (fingerprint,))

    return cursor.fetchone() is not None


def register_processed_event(connection, event, event_id):

    fingerprint = event_fingerprint(event)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO processed_event_fingerprints
        (fingerprint, event_id)
        VALUES (?, ?)
    """, (fingerprint, event_id))

    connection.commit()


def save_event(
    connection,
    event,
    classification,
    risk,
    recommendation=None,
    data_source="simulated"
):

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO events (
            event_type,
            timestamp,
            source_ip,
            session_id,
            username,
            command,
            category,
            activity,
            severity,
            risk_score,
            risk_level,
            reasons,
            data_source,
            recommendation,
            recommended_action,
            recommendation_priority
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event.get("event_type"),
        event.get("timestamp"),
        event.get("source_ip"),
        event.get("session_id"),
        event.get("username"),
        event.get("command"),
        classification.get("category"),
        classification.get("activity"),
        classification.get("severity"),
        risk.get("risk_score"),
        risk.get("risk_level"),
        json.dumps(risk.get("reasons", [])),
        data_source,
        recommendation.get("recommendation") if recommendation else None,
        recommendation.get("action") if recommendation else None,
        recommendation.get("priority") if recommendation else None
    ))

    connection.commit()

    return cursor.lastrowid


    
def save_pattern(connection, pattern):

    cursor = connection.cursor()

    pattern_key = (
        f"{pattern.get('source_ip', 'unknown')}|"
        f"{pattern.get('activity', 'Unknown Activity')}"
    )

    cursor.execute("""
        INSERT INTO attack_patterns (
            pattern_key,
            source_ip,
            activity,
            count,
            first_seen,
            last_seen,
            status
        )
        VALUES (?, ?, ?, 1, ?, ?, 'New Pattern')

        ON CONFLICT(pattern_key)
        DO UPDATE SET
            count = attack_patterns.count + 1,
            last_seen = excluded.last_seen,
            status = 'Repeated Pattern'
    """, (
        pattern_key,
        pattern.get("source_ip"),
        pattern.get("activity"),
        pattern.get("first_seen"),
        pattern.get("last_seen")
    ))

    cursor.execute("""
        SELECT
            pattern_key,
            source_ip,
            activity,
            count,
            first_seen,
            last_seen,
            status
        FROM attack_patterns
        WHERE pattern_key = ?
    """, (pattern_key,))

    row = cursor.fetchone()

    connection.commit()

    return {
        "pattern_key": row[0],
        "source_ip": row[1],
        "activity": row[2],
        "count": row[3],
        "first_seen": row[4],
        "last_seen": row[5],
        "status": row[6]
    }



def get_database_summary(connection):

    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM events")
    event_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM attack_patterns")
    pattern_count = cursor.fetchone()[0]

    return {
        "events": event_count,
        "patterns": pattern_count
    }


def main():

    print("========== DATABASE INITIALIZATION ==========")

    connection = initialize_database()

    print("\nDatabase initialized successfully!")
    print(f"Database location: {DATABASE_PATH}")

    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*)
        FROM processed_event_fingerprints
    """)

    fingerprint_count = cursor.fetchone()[0]

    summary = get_database_summary(connection)

    print("\nDatabase Summary:")
    print(f"Stored events:       {summary['events']}")
    print(f"Stored patterns:     {summary['patterns']}")
    print(f"Tracked fingerprints: {fingerprint_count}")

    connection.close()

    print("\n========== DATABASE TEST COMPLETED ==========")


if __name__ == "__main__":
    main()
