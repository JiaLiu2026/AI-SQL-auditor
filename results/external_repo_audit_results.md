# External repo audit results

Run: AI-SQL Auditor (sqli_auditor/pipeline.py, deterministic path)
Date: 2026-05-10

## Repo 1 — guilatrova/flask-sqlinjection-vulnerable

URL: https://github.com/guilatrova/flask-sqlinjection-vulnerable
Files scanned: src/db.py, src/db_commands.py, src/flask_app.py, src/main.py, src/models.py
Candidates: 0
Findings: 0 TRUE_POSITIVE, 0 FALSE_POSITIVE, 0 UNCERTAIN

### Ground truth (manual inspection)
1 SQL injection — db.py:get_challenges_for_candidate, line 39:
    query = f"SELECT title, score FROM challenges c JOIN users u ON u.id = c.user_id WHERE u.cpf='{cpf}';"
    cur.execute(query)
The `cpf` source is the Flask route parameter `<cpf>` declared in flask_app.py:get_challenges, passed in as a function argument.

### Why the auditor missed it
* Inter-procedural blind spot. The HTTP source (Flask route parameter) is declared in flask_app.py, but the SQL sink lives in db.py. Agent 1's per-function AST walk cannot connect them.
* Function-parameter source in db.py. get_challenges_for_candidate(cpf) takes cpf as a parameter; no request.X.get(...) call is visible in db.py's scope. Equivalent to HARD-01 in our test corpus.

This is the same failure mode documented as §IX-A bullet 1 (Inter-procedural scope) and the first Vulpy limitation in §VII-I.

## Repo 2 — JasonHinds13/hackable

URL: https://github.com/JasonHinds13/hackable
Files scanned: main.py (95 lines, single file)
Candidates: 0
Findings: 0 TRUE_POSITIVE

### Ground truth (manual inspection)
2 SQL injections:
1. main.py:loginAPI, line 24:
   cur = g.db.execute("SELECT * FROM employees WHERE username = '%s' AND password = '%s'" % (uname, hash_pass(pword)))
   uname = request.json['username']; pword = request.json['password']
2. main.py:searchAPI, line 53:
   curs = g.db.execute("SELECT * FROM shop_items WHERE name = '%s'" % item)
   item is the Flask route parameter <item>.

### Why the auditor missed both
* Subscript source. request.json['username'] uses subscript syntax. HTTP_SOURCES only contains request.json.get (call form). Agent 1's substring match on call expressions misses the subscript form.
* Function-parameter source. searchAPI(item) takes item as a parameter; equivalent to HARD-01 again.

This maps to §IX-A bullet 4 (Source-lexicon coverage) and §IX-A bullet 1 (Inter-procedural / function-parameter source).

## Net takeaway
Both real-world repos surface the same two limitations we already diagnosed and prioritized in Section X Next Steps:
* Inter-procedural taint via Joern's call graph (item X-A-1)
* Expanded source lexicon — subscript reads and function-parameter sources (items X-A-2 and X-A-3)

The two-repo result strengthens the report's honest-evaluation argument: the auditor is precise on the patterns it does cover (1.000 precision on the synthetic corpus) but misses real-world idioms in exactly the ways we predicted.
