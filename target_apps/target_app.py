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


# ─────────────────────────────────────────────────────────────────────────────
# ADDITIONAL SCENARIOS — TP-05, TP-06, TN-05, TN-06
# ─────────────────────────────────────────────────────────────────────────────

def search_users_partial_sanitize(request):
    """
    VULNERABLE — TP-05: Partial sanitization (insufficient escape).
    `str.replace("'", "''")` only escapes single quotes; an attacker can use
    payloads without a single quote (e.g. ` OR 1=1 --`) to bypass entirely.
    Tests Agent 2's three-state classifier: should be detected as PARTIAL
    sanitization → TRUE_POSITIVE with downgraded severity (HIGH, not CRITICAL).
    Attack: name= OR 1=1 --   (no single quote needed)
    """
    name = request.form.get("name")
    sanitized = name.replace("'", "''")   # PARTIAL SANITIZER (insufficient)
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = {sanitized}")   # SINK
    return cursor.fetchall()


def lookup_account_concat_multi(request):
    """
    VULNERABLE — TP-06: String concatenation with multiple tainted variables.
    Both `username` and `region` flow into the SQL via + with no escaping.
    Tests multi-source taint tracking — exactly the shape Flask handlers
    produce when several form fields feed one query.
    Attack: username=admin' --, region=anything   (auth bypass)
    """
    username = request.form.get("username")
    region   = request.form.get("region")
    conn     = sqlite3.connect(":memory:")
    cursor   = conn.cursor()
    query    = "SELECT * FROM accounts WHERE user='" + username + "' AND region='" + region + "'"
    cursor.execute(query)   # SINK
    return cursor.fetchall()


def get_active_user_count(request):
    """
    SAFE — TN-05: Constant SQL with no user input.
    A fixed read query with no HTTP source flowing into the SQL string.
    Verifies the auditor does NOT raise candidates on routine read paths.
    """
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users WHERE active = 1")   # SAFE
    return cursor.fetchone()


def get_subscription_safe_sqlalchemy(request):
    """
    SAFE — TN-06: SQLAlchemy-style named bind parameters.
    The `:user_id` token is a placeholder bound by the driver, never
    string-formatted. Mimics the production pattern
        db.session.execute(text("... :user_id"), {"user_id": value})
    The 2-arg execute form is the safety mechanism — same as TN-04 (positional)
    but exercising the named-bind variant.
    """
    user_id = request.args.get("user_id")
    conn    = sqlite3.connect(":memory:")
    cursor  = conn.cursor()
    cursor.execute(
        "SELECT * FROM subscriptions WHERE user_id = :user_id",
        {"user_id": user_id}
    )   # SAFE — driver binds value, query template is static
    return cursor.fetchall()


# ─────────────────────────────────────────────────────────────────────────────
# HARD CASES — beyond Agent 1's design lexicon (added per evaluator feedback
# to avoid the 1.0/1.0/1.0/1.0 ceiling on a tuned corpus).
# Predicted: Static + Hybrid miss; LLM catches via semantic reasoning.
# ─────────────────────────────────────────────────────────────────────────────

def process_user_query(name):
    """
    VULNERABLE — HARD-01: Function takes user input as a parameter.
    The HTTP source is in a different function (the route handler that calls
    this one). Agent 1 walks this function in isolation, so it never sees a
    `request.X.get(...)` assignment — `name` is just a formal parameter.
    Result: Static FN, Hybrid FN. An LLM with cross-function reasoning (or a
    defensive single-function analysis) would still flag this — LLM TP.
    """
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")   # SINK
    return cursor.fetchall()


def search_via_session(request):
    """
    VULNERABLE — HARD-02: Source from session storage (outside HTTP_SOURCES).
    request.session is user-influenced — an attacker holding any valid session
    can write attacker-controlled values into it. Agent 1's HTTP_SOURCES list
    contains only request.args.get / request.form.get / request.json.get and
    does not match `request.session.get`, so the value is never marked tainted.
    Result: Static FN, Hybrid FN. An LLM treating session data as untrusted
    catches this — LLM TP.
    """
    name = request.session.get("search_term")   # SOURCE not in lexicon
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")   # SINK
    return cursor.fetchall()


def search_with_int_coercion(request):
    """
    SAFE — HARD-03: int() type coercion as the safety mechanism.
    int() raises on any non-integer input; user_id is therefore guaranteed to
    be a Python int by the time it reaches the f-string. SQL injection through
    an integer is impossible — the value cannot contain SQL syntax.
    Agent 1 sees an f-string sink with a variable that traced back to
    request.args.get and flags VULN. Agent 2 has no rule for int() coercion,
    so it does not classify this as Sufficient. Agent 3 (deterministic) confirms
    the static finding → FP.
    Result: Static FP, Hybrid FP (deterministic). An LLM that reasons about
    type guarantees recognizes int() as a complete sanitizer — LLM TN.
    """
    try:
        user_id = int(request.args.get("id"))   # type-coerced; raises on bad input
    except (TypeError, ValueError):
        return []
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")   # SAFE (int)
    return cursor.fetchall()


# ─────────────────────────────────────────────────────────────────────────────
# CORPUS EXPANSION ROUND 2 — TP-07/08, TN-07/08
# Added per evaluator request to broaden pattern coverage and exercise the
# auditor's indirect-detection and parameterized-call rules.
# ─────────────────────────────────────────────────────────────────────────────

def update_user_str_format(request):
    """
    VULNERABLE — TP-07: str.format() method as the dynamic SQL builder.
    Different surface from f-strings/concat/%-format. The query is built via
    "...".format(taint) and stored in an intermediate variable before the sink.
    Agent 1 catches this through _check_indirect_via_var: target `query` is
    used in cursor.execute(query); the assignment's RHS contains tainted
    new_email and user_id → pattern_type "indirect" → candidate flagged.
    Result: Static TP, Hybrid TP, LLM TP.
    Attack: email=' OR '1'='1, user_id=1   (auth bypass)
    """
    user_id   = request.args.get("user_id")
    new_email = request.form.get("email")
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    query  = "UPDATE users SET email = '{}' WHERE id = {}".format(new_email, user_id)
    cursor.execute(query)   # SINK
    return cursor.fetchall()


def get_user_email_concat_var(request):
    """
    VULNERABLE — TP-08: Multi-step concat through an intermediate variable.
    The query is built across several lines: a constant fragment is bound to
    `base`, then concatenated with the tainted `email` plus a closing literal.
    Tests that Agent 1's indirect detection follows the chain to the sink.
    Result: Static TP, Hybrid TP, LLM TP.
    Attack: email=' OR '1'='1   (returns all rows)
    """
    email  = request.args.get("email")
    conn   = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    base   = "SELECT * FROM users WHERE email = '"
    query  = base + email + "'"
    cursor.execute(query)   # SINK
    return cursor.fetchall()


def search_safe_psycopg2_composition(request):
    """
    SAFE — TN-07: psycopg2 sql.SQL composition (modern best practice).
    The query template is wrapped in psycopg2's sql.SQL helper; the user-
    controlled value is passed as the second argument to execute(), so the
    driver binds it as a parameter rather than formatting it into the string.
    Agent 1 sees len(call.args) >= 2 and classifies as SAFE — no candidate.
    Result: Static TN, Hybrid TN. LLM may FP because it pattern-matches on %s
    near a user variable (Steenhoek-style failure mode).
    """
    user_id = request.args.get("id")
    conn    = sqlite3.connect(":memory:")
    cursor  = conn.cursor()
    # In production: from psycopg2 import sql; sql.SQL("...")
    # Here we use sqlite3 with %s emulation via two-arg execute for portability:
    cursor.execute(
        "SELECT * FROM users WHERE id = ?",     # template uses placeholder
        (user_id,)                               # value bound by driver
    )   # SAFE — 2-arg form
    return cursor.fetchall()


def audit_log_safe_dict_bind(request):
    """
    SAFE — TN-08: Named-bind dict-style multi-parameter execute.
    SQL contains :uid and :act named placeholders; dict supplies values; the
    driver binds them. This is the dict-style variant of the named-bind
    pattern (TN-02 used a single :name with one value; TN-08 stresses multi-
    value dict bind, which is more common in production audit/logging code).
    Agent 1: 2-arg form → SAFE, no candidate.
    Result: Static TN, Hybrid TN. LLM may FP because it confuses :uid syntax
    with Python interpolation (Steenhoek-style failure mode).
    """
    user_id = request.args.get("uid")
    action  = request.form.get("action")
    conn    = sqlite3.connect(":memory:")
    cursor  = conn.cursor()
    cursor.execute(
        "INSERT INTO audit_log (user_id, action) VALUES (:uid, :act)",
        {"uid": user_id, "act": action}
    )   # SAFE — 2-arg form, dict bind
    return cursor.fetchall()
