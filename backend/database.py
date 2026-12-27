import os
from pathlib import Path

import mysql.connector
from dotenv import load_dotenv


# =============================================
# 1. LOAD DATABASE CONFIGURATION
# =============================================

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env")


# =============================================
# 2. ESTABLISH MYSQL CONNECTION
# =============================================

def get_db_connection():

    connection = mysql.connector.connect(

        host=os.getenv("DB_HOST", "localhost"),

        port=int(os.getenv("DB_PORT", "3306")),

        database=os.getenv("DB_NAME"),

        user=os.getenv("DB_USER"),

        password=os.getenv("DB_PASSWORD")

    )

    return connection


# =============================================
# 3. TEST DATABASE CONNECTION
# =============================================

def test_connection():

    connection = get_db_connection()

    cursor = connection.cursor()

    try:

        cursor.execute(
            "SELECT DATABASE(), VERSION(), CURRENT_USER()"
        )

        database, version, user = cursor.fetchone()

        print("=" * 45)
        print("MYSQL CONNECTION SUCCESSFUL")
        print("=" * 45)

        print("Database:", database)
        print("MySQL Version:", version)
        print("Connected User:", user)

    finally:

        cursor.close()
        connection.close()

        print("\nDatabase connection closed successfully!")


# =============================================
# 4. MAIN EXECUTION
# =============================================

if __name__ == "__main__":

    test_connection()