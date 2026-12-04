"""数据访问层（示例：包含 SQL 拼接与硬编码口令）。"""
import sqlite3

DB_FILE = "app.db"
DB_PASSWORD = "Root@123456"


def query(sql, params=None):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute(sql, params) if params else cur.execute(sql)
    return cur.fetchall()


def find_user(username):
    # 拼接：username 来自表单
    return query("SELECT * FROM users WHERE username = '" + username + "'")


def find_order(order_id):
    # 对照：参数化查询
    return query("SELECT * FROM orders WHERE id = ?", (order_id,))
