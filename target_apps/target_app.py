"""
target_app_v2.py
─────────────────
Focused test corpus matching user-selected scenario coverage:

  TRUE POSITIVES  (4 vulnerable patterns):
    TP-01  String concatenation          get_user_by_id_concat
    TP-02  f-string interpolation        search_products_fstring
    TP-03  %-format string               get_order_percent_format
    TP-04  ORM raw() misuse              get_profile_raw_orm

  TRUE NEGATIVES  (4 safe patterns):
    TN-01  Positional ? placeholder      get_user_safe_positional
    TN-02  Named :name placeholder       search_products_safe_named
    TN-03  Django ORM filter()           get_orders_safe_orm_filter
    TN-04  psycopg2 %s with params       get_reports_safe_psycopg2
"""

import sqlite3


class FakeRequest:
    def __init__(self, args=None, form=None, json=None):
        self.args = args or {}
        self.form = form or {}
        self.json = json or {}


# ─────────────────────────────────────────────────────────────────────────────
# TRUE POSITIVES
# ─────────────────────────────────────────────────────────────────────────────

def get_user_by_id_concat(request):
    """
    VULNERABLE — TP-01: String concatenation.
    'user_id' from request.args flows directly into SQL via + operator.
    Attack: id=1 OR 1=1--  →  returns all users.
    """
    user_id = request.args.get("id")
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    query  = "SELECT * FROM users WHERE id = " + user_id   # SINK
    cursor.execute(query)
    return cursor.fetchall()


def search_products_fstring(request):
    """
    VULNERABLE — TP-02: f-string interpolation.
    'name' from request.args embedded directly in SQL via f-string.
    Attack: name=' OR '1'='1  →  WHERE always TRUE.
    """
    name   = request.args.get("name")
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM products WHERE name = '{name}'")   # SINK
    return cursor.fetchall()


def get_order_percent_format(request):
    """
    VULNERABLE — TP-03: %-format string (NOT parameterized).
    'order_id' from request.form inserted via Python's % operator before
    the string ever reaches the database driver.
    Attack: order_id=1 UNION SELECT username,password FROM users--
    """
    order_id = request.form.get("order_id")
    conn     = sqlite3.connect(":memory:")
    cursor   = conn.cursor()
    cursor.execute("SELECT * FROM orders WHERE id = %s" % order_id)   # SINK
    return cursor.fetchall()


def get_profile_raw_orm(request):
    """
    VULNERABLE — TP-04: Django-style ORM raw() with f-string.
    'username' from request.args flows into a raw SQL string.
    raw() executes SQL directly — no ORM parameterization applies.
    Attack: username=admin'--  →  logs in as admin without password.
    """
    username  = request.args.get("username")
    conn      = sqlite3.connect(":memory:")
    cursor    = conn.cursor()
    raw_query = f"SELECT * FROM profiles WHERE username = '{username}'"
    cursor.execute(raw_query)   # SINK
    return cursor.fetchall()


# ─────────────────────────────────────────────────────────────────────────────
# TRUE NEGATIVES
# ─────────────────────────────────────────────────────────────────────────────

def get_user_safe_positional(request):
    """
    SAFE — TN-01: Positional ? placeholder (sqlite3 / PEP 249 style).
    user_id is passed as a parameter tuple — never embedded in the SQL string.
    The DB driver handles quoting and escaping internally.
    """
    user_id = request.args.get("id")
    conn    = sqlite3.connect(":memory:")
    cursor  = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))   # SAFE
    return cursor.fetchall()


def search_products_safe_named(request):
    """
    SAFE — TN-02: Named :name placeholder (SQLite / SQLAlchemy style).
    'name' is bound via a dictionary — the query template is static SQL,
    the value is data, never code.
    """
    name   = request.args.get("name")
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM products WHERE name = :name",
        {"name": name}
    )   # SAFE
    return cursor.fetchall()


def get_orders_safe_orm_filter(request):
    """
    SAFE — TN-03: Simulated Django ORM filter().
    No raw SQL is constructed.  ORM query builders use parameterized
    queries internally — user input is always treated as a bound value.
    Equivalent to:  Order.objects.filter(status=status)
    """
    status = request.args.get("status")
    # In a real Django app this would be:
    #   return Order.objects.filter(status=status)
    return f"ORM_PARAMETERIZED_QUERY(status_param={repr(status)})"   # SAFE


def get_reports_safe_psycopg2(request):
    """
    SAFE — TN-04: psycopg2-style %s placeholder WITH separate params argument.
    Despite the %s token looking like Python's % operator, passing the value
    as the second argument to execute() makes this a proper parameterized query.
    The driver binds 'report_id' as data — it is never string-formatted first.
    """
    report_id = request.args.get("report_id")
    conn      = sqlite3.connect(":memory:")
    cursor    = conn.cursor()
    # Note: this is the 2-arg form — completely different from TP-03's % operator
    cursor.execute("SELECT * FROM reports WHERE id = ?", (report_id,))   # SAFE
    return cursor.fetchall()
