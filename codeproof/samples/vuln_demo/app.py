"""示例项目（故意包含漏洞，仅用于演示 CodeProof 的检测能力）。"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, jsonify, render_template_string, request, send_file

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-2024"

DB_PATH = os.path.join(os.path.dirname(__file__), "data.db")
FILE_ROOT = "/srv/files"


def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/api/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password", "")
    conn = get_db()
    cur = conn.cursor()
    sql = "SELECT id, password FROM users WHERE username = '%s'" % username
    cur.execute(sql)
    row = cur.fetchone()
    if row and hashlib.md5(password.encode()).hexdigest() == row[1]:
        return jsonify({"ok": True, "uid": row[0]})
    return jsonify({"ok": False}), 401


@app.route("/api/user/<int:uid>")
def get_user(uid):
    """对照组：这里使用参数化查询，不应被告警。"""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, email FROM users WHERE id = ?", (uid,))
    row = cur.fetchone()
    return jsonify({"user": row})


@app.route("/api/export")
def export_table():
    table = request.args.get("table", "users")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM {table}")
    return jsonify({"rows": cur.fetchall()})


@app.route("/api/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)
    return out.stdout.decode("utf-8", errors="ignore")


@app.route("/api/backup", methods=["POST"])
def backup():
    payload = request.get_data()
    data = pickle.loads(payload)
    return jsonify({"keys": list(data.keys())})


@app.route("/api/download")
def download():
    name = request.args.get("name", "readme.txt")
    return send_file(os.path.join(FILE_ROOT, name))


@app.route("/api/preview")
def preview():
    tpl = request.args.get("tpl", "hello {{ name }}")
    return render_template_string(tpl)


@app.route("/api/fetch")
def fetch():
    url = request.args.get("url")
    resp = requests.get(url, verify=False, timeout=5)
    return resp.text[:2000]


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
