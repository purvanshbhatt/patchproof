import sqlite3

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

app = FastAPI()

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    """
    CREATE TABLE users (id TEXT, name TEXT, note TEXT);
    INSERT INTO users VALUES ('1', 'guest', 'hello');
    INSERT INTO users VALUES ('2', 'admin', 'admin_password=supersecret');
    """
)


@app.get("/")
def root(id: str = "1"):
    # VULNERABLE: user input is concatenated into the SQL statement.
    rows = db.execute(f"SELECT name, note FROM users WHERE id = '{id}'").fetchall()
    return PlainTextResponse("\n".join(f"{name}: {note}" for name, note in rows) or "not found")
