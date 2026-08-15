import sqlite3
from pathlib import Path
import sys

DB_PATH = "db/dockermock.sqlite3"
SCHEMA_PATH = "db/schema.sql"
GID = sys.argv[1]


def main():
    conn = sqlite3.connect(DB_PATH)

    try:
        # 1. Create tables from schema.sql
        schema = Path(SCHEMA_PATH).read_text()
        conn.executescript(schema)

        # 2. Insert FreeBSD image
        conn.execute(
            """
                INSERT INTO images (
                    name,
                    tag,
                    json_data,
                    gid
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name, tag) DO UPDATE SET
                    json_data= excluded.json_data,
                    gid=excluded.gid;
            """,
            (
                "freebsd",
                "current",
                """{
                    "env": {},
                    "PATH": [
                        "/bin",
                        "/sbin",
                        "/usr/bin",
                        "/usr/sbin",
                        "/usr/local/bin",
                        "/usr/local/sbin"
                    ],
                    "entrypoint": null,
                    "command": [
                        "tail",
                        "-f",
                        "/dev/null"
                    ],
                    "volumes": {},
                    "workingDir": "/"
                }""",
                GID,
            ),
        )

        # add host network
        conn.execute(
            """
                INSERT INTO networks (
                    name,
                    driver
                )
                VALUES ('host', 'host')
                ON CONFLICT(name) DO UPDATE SET
                    driver= excluded.driver;
            """)

        conn.commit()

    finally:
        conn.close()


if __name__ == "__main__":
    main()