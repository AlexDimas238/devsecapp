import sqlite3

from fastapi import FastAPI, Query

app = FastAPI()
db = sqlite3.connect("app.db", check_same_thread=False)


@app.get("/products")
def products(q: str = Query("", max_length=100), limit: int = Query(20, ge=1, le=100)):
    return db.execute("SELECT id, name FROM products WHERE name LIKE ? LIMIT ?", (f"%{q}%", limit)).fetchall()
