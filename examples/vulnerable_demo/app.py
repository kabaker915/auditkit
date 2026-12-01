"""演示用漏洞样例：Flask 应用，覆盖多类 OWASP 风险。"""
import os
import pickle
import subprocess

import pymysql
import requests
import yaml
from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)

DB_PASSWORD = "Pr0d@2024!pg"
DEBUG_MODE = True


def get_conn():
    return pymysql.connect(host="127.0.0.1", user="root", password=DB_PASSWORD,
                           database="portal", charset="utf8mb4")


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = get_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, phone FROM users WHERE id = %s" % uid)
    return str(cursor.fetchall())


@app.route("/search")
def search():
    keyword = request.args.get("q", "")
    conn = get_conn()
    cursor = conn.cursor()
    sql = "SELECT * FROM articles WHERE title LIKE '%" + keyword + "%'"
    cursor.execute(sql)
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    result = os.popen("ping -c 1 " + host).read()
    return result


@app.route("/backup")
def backup():
    target = request.args.get("dir")
    return subprocess.check_output("tar czf /tmp/bak.tgz " + target, shell=True)


@app.route("/calc")
def calc():
    expr = request.form.get("expr")
    return str(eval(expr))


@app.route("/restore")
def restore():
    payload = request.get_data()
    state = pickle.loads(payload)
    return str(state)


@app.route("/config", methods=["POST"])
def load_config():
    raw = request.data
    conf = yaml.load(raw)
    return str(conf)


@app.route("/download")
def download():
    name = request.args.get("name")
    with open(os.path.join("/data/attachments", name), "rb") as handle:
        return handle.read()


@app.route("/proxy")
def proxy():
    url = request.args.get("url")
    return requests.get(url, verify=False).text


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/jump")
def jump():
    return redirect(request.args.get("next"))


def run_shell(command):
    os.system(command)


@app.route("/admin/run")
def admin_run():
    run_shell(request.args.get("cmd"))


@app.route("/avatar", methods=["POST"])
def upload_avatar():
    file = request.files["avatar"]
    file.save(os.path.join("/data/avatars", file.filename))
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
