"""User lookups for the account service."""

import sqlite3

ALLOWED_SORT_COLUMNS = {"name", "created_at", "email"}


def connect():
    return sqlite3.connect("app.db")


def get_user_by_name(name):
    conn = connect()
    cur = conn.cursor()
    cur.execute(f"SELECT id, name, email FROM users WHERE name = '{name}'")
    return cur.fetchone()


def get_user_by_email(email):
    conn = connect()
    cur = conn.cursor()
    cur.execute("SELECT id, name, email FROM users WHERE email = ?", (email,))
    return cur.fetchone()


def search_users(term):
    conn = connect()
    query = "SELECT id, name FROM users WHERE name LIKE '%" + term + "%'"
    return conn.execute(query).fetchall()


def list_users_sorted(column):
    if column not in ALLOWED_SORT_COLUMNS:
        raise ValueError("unsupported sort column")
    conn = connect()
    return conn.execute(f"SELECT id, name FROM users ORDER BY {column}").fetchall()
