"""数据访问层：演示跨函数污点传播。"""
import sqlite3

CONN_STR = "mysql://portal_app:EXAMPLE_DB_PASSWORD@10.0.0.12:3306/portal"


def run_query(conn, sql):
    cursor = conn.execute(sql)
    return cursor.fetchall()


def fetch_user(conn, name):
    sql = "SELECT * FROM users WHERE name = '" + name + "'"
    return run_query(conn, sql)


def list_orders(conn, user_id):
    sql = "SELECT * FROM orders WHERE user_id = %s" % user_id
    return run_query(conn, sql)


def safe_fetch(conn, raw_id):
    user_id = int(raw_id)
    sql = "SELECT * FROM users WHERE id = %s" % user_id
    return conn.execute(sql)


def purge(conn, table):
    conn.executescript("DELETE FROM " + table)


def handle_request(conn, request):
    """路由层把外部输入交给 DAO，跨函数追踪应在此处报出。"""
    name = request.args.get("name")
    return fetch_user(conn, name)
