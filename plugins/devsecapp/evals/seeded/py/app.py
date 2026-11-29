import pickle
import sqlite3
import subprocess

from fastapi import FastAPI, Request

app = FastAPI()
db = sqlite3.connect("app.db", check_same_thread=False)


@app.get("/search")
def search(q: str = ""):
    return db.execute(f"SELECT id, name FROM products WHERE name LIKE '%{q}%'").fetchall()


@app.post("/import")
async def import_state(req: Request):
    return {"state": str(pickle.loads(await req.body()))}


@app.get("/ping")
def ping(host: str):
    return {"out": subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True).stdout}
