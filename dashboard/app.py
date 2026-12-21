
import sqlite3
from pathlib import Path

from flask import Flask, render_template


PROJECT_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_DIR / "data" / "processed" / "honeypot.db"

app = Flask(__name__)


def get_dashboard_data():

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.cursor()

        # Total events
        cursor.execute("SELECT COUNT(*) FROM events")
        total_events = cursor.fetchone()[0]

        # Activity counts
        cursor.execute("""
            SELECT activity, COUNT(*) AS total
            FROM events
            GROUP BY activity
        """)

        activity_counts = {
            row["activity"]: row["total"]
            for row in cursor.fetchall()
        }

        # Risk counts
        cursor.execute("""
            SELECT risk_level, COUNT(*) AS total
            FROM events
            GROUP BY risk_level
        """)

        risk_counts = {
            row["risk_level"]: row["total"]
            for row in cursor.fetchall()
        }

        # Recent security events
        cursor.execute("""
            SELECT *
            FROM events
            ORDER BY id DESC
            LIMIT 10
        """)

        recent_events = [
            dict(row) for row in cursor.fetchall()
        ]

        # Attack patterns
        cursor.execute("""
            SELECT *
            FROM attack_patterns
            ORDER BY count DESC
        """)

        patterns = [
            dict(row) for row in cursor.fetchall()
        ]

        # Latest defensive recommendations
        cursor.execute("""
            SELECT
                id,
                timestamp,
                source_ip,
                activity,
                recommendation_priority,
                recommended_action,
                recommendation
            FROM events
            WHERE recommendation IS NOT NULL
            ORDER BY id DESC
            LIMIT 10
        """)

        recommendations = [
            dict(row) for row in cursor.fetchall()
        ]

        return {
            "total_events": total_events,
            "activity_counts": activity_counts,
            "risk_counts": risk_counts,
            "recent_events": recent_events,
            "patterns": patterns,
            "recommendations": recommendations
        }

    finally:
        connection.close()


@app.route("/")
def dashboard():

    data = get_dashboard_data()

    return render_template(
        "index.html",
        data=data
    )


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
