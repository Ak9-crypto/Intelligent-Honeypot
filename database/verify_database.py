
from database import initialize_database

connection = initialize_database()
cursor = connection.cursor()

cursor.execute("""
    SELECT
        id,
        activity,
        recommendation_priority,
        recommended_action,
        recommendation
    FROM events
    ORDER BY id DESC
    LIMIT 4
""")

print("\n========== STORED DEFENSIVE RECOMMENDATIONS ==========")

for row in cursor.fetchall():
    print("\nDatabase ID:", row[0])
    print("Activity:", row[1])
    print("Priority:", row[2])
    print("Action:", row[3])
    print("Recommendation:", row[4])

connection.close()
