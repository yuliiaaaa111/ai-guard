from flask import Flask
import sqlite3
from datetime import datetime, timezone

app = Flask(__name__)


DATABASE = "ai_guard.db"


def init_db():
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                findings TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def save_scan(scan_type, risk_level, findings):
    with sqlite3.connect(DATABASE) as conn:
        conn.execute(
            """
            INSERT INTO scan_history
            (scan_type, risk_level, findings, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                scan_type,
                risk_level,
                ", ".join(findings) if findings else "None",
                datetime.now(timezone.utc).isoformat()
            )
        )


init_db()



@app.route("/")
def home():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>AI Guard Dashboard</title>
        <style>
            * { box-sizing: border-box; }

            body {
                margin: 0;
                font-family: Arial, sans-serif;
                background: #0b1220;
                color: white;
            }

            nav {
                display: flex;
                justify-content: space-between;
                align-items: center;
                background: #111d30;
                padding: 22px 7%;
            }

            .logo {
                font-size: 24px;
                font-weight: bold;
                color: #38bdf8;
            }

            nav a {
                color: white;
                text-decoration: none;
            }

            .hero {
                text-align: center;
                padding: 85px 20px 55px;
            }

            .hero h1 {
                font-size: 42px;
                margin-bottom: 15px;
            }

            .hero p {
                color: #a8b8cc;
                font-size: 18px;
                line-height: 1.6;
                max-width: 600px;
                margin: 0 auto 30px;
            }

            .button {
                display: inline-block;
                background: #38bdf8;
                color: #071523;
                padding: 16px 30px;
                border-radius: 10px;
                font-weight: bold;
                text-decoration: none;
            }

            .features {
                display: grid;
                grid-template-columns:
                    repeat(auto-fit, minmax(230px, 1fr));
                gap: 20px;
                max-width: 1100px;
                margin: 20px auto 80px;
                padding: 20px;
            }

            .card {
                background: #172338;
                border: 1px solid #293750;
                border-radius: 16px;
                padding: 28px;
            }

            .card h3 {
                color: #38bdf8;
            }

            .card p {
                color: #a8b8cc;
                line-height: 1.6;
            }

            footer {
                text-align: center;
                padding: 25px;
                color: #8b9bb1;
            }
        </style>
    </head>
    <body>

        <nav>
            <div class="logo">🛡 AI Guard</div>
            <a href="/check">Prompt Checker</a>
        </nav>

        <section class="hero">
            <h1>Protect Your Data Before Using AI</h1>
            <p>
                AI Guard helps identify sensitive
                information, evaluate potential risks,
                and create safer AI prompts.
            </p>

            <a class="button" href="/check">
                Scan Your Prompt
            </a>
            <a href="/policy" style="display:inline-block; padding:14px 24px; margin:10px; background:#223149; color:white; border:1px solid #38bdf8; border-radius:8px; text-decoration:none; font-weight:bold;">
            Check AI Policy
            </a>
            <a href="/stats"
            style="display:inline-block; padding:14px 24px;
            margin:10px; background:#223149; color:white;
            border:1px solid #38bdf8; border-radius:8px;
            text-decoration:none; font-weight:bold;">
            View Security Statistics
            </a>
            
            <a href="/history"
            style="display:inline-block; padding:14px 24px;
            margin:10px; background:#223149; color:white;
            border:1px solid #38bdf8; border-radius:8px;
            text-decoration:none; font-weight:bold;">
            View Scan History
            </a>


        </section>

        <section class="features">
            <div class="card">
                <h3>🔍 Sensitive Data Detection</h3>
                <p>
                    Detect email addresses, phone numbers,
                    passwords, and possible API keys.
                </p>
            </div>

            <div class="card">
                <h3>⚠️ Risk Assessment</h3>
                <p>
                    Identify low, medium, and high
                    risk prompts.
                </p>
            </div>

            <div class="card">
                <h3>🔒 Prompt Protection</h3>
                <p>
                    Automatically redact detected
                    sensitive information.
                </p>
            </div>
        </section>

        <footer>
            AI Guard | Cybersecurity Project
        </footer>

    </body>
    </html>
    """

import re
from flask import request
from markupsafe import escape


@app.route("/check", methods=["GET", "POST"])
def check():
    import re
    import json
    from flask import request
    from markupsafe import escape

    result_html = ""
    prompt = ""

    if request.method == "POST":
        prompt = request.form.get("prompt", "")
        safe_prompt = prompt
        findings = []

        patterns = {
            "Email address":
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "Phone number":
                r"(?<!\d)\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b(?!\d)",
            "Password":
                r"(?i)\bpassword\s*(?:is|:|=)\s*[^\s,;]+",
            "Possible API key":
                r"\bsk-[A-Za-z0-9_-]{16,}\b"
        }

        for name, pattern in patterns.items():
            if re.search(pattern, prompt):
                findings.append(name)
                safe_prompt = re.sub(
                    pattern, "[REDACTED]", safe_prompt
                )

        if "Password" in findings or "Possible API key" in findings:
            risk = "HIGH"
            risk_color = "#ef4444"
        elif findings:
            risk = "MEDIUM"
            risk_color = "#f59e0b"
        else:
            risk = "LOW"
            risk_color = "#22c55e"

        save_scan("Prompt Security", risk, findings)
        findings_html = "".join(
            f"<p>⚠️ {escape(item)}</p>"
            for item in findings
        ) or "<p>No sensitive data detected by current rules.</p>"

        safe_json = json.dumps(safe_prompt).replace(
            "<", "\\u003c"
        ).replace(">", "\\u003e").replace("&", "\\u0026")

        result_html = f"""
        <div class="panel">
            <div class="risk-row">
                <h2>Security Analysis</h2>
                <span class="risk" style="color:{risk_color};
                      border-color:{risk_color}">
                    {risk} RISK
                </span>
            </div>

            <h3>Detected Information</h3>
            {findings_html}

            <h3>Protected Prompt</h3>
            <div class="safe-prompt">{escape(safe_prompt)}</div>

            <button type="button" onclick="copySafe()">
                Copy Safe Prompt
            </button>

            <button type="button" class="secondary"
                    onclick="window.location.href='/check'">
                Scan Another
            </button>
        </div>

        <script>
            const safePrompt = {safe_json};

            async function copySafe() {{
                try {{
                    await navigator.clipboard.writeText(safePrompt);
                    alert("Protected prompt copied!");
                }} catch (error) {{
                    alert("Copy failed. Please select the text manually.");
                }}
            }}
        </script>
        """

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>AI Guard | Prompt Checker</title>
        <style>
            * {{ box-sizing: border-box; }}

            body {{
                margin: 0;
                background: #0b1220;
                color: #f8fafc;
                font-family: Arial, sans-serif;
            }}

            nav {{
                background: #111d30;
                padding: 22px 7%;
                display: flex;
                justify-content: space-between;
                align-items: center;
            }}

            nav a {{
                color: #38bdf8;
                text-decoration: none;
            }}

            main {{
                max-width: 850px;
                margin: 45px auto;
                padding: 0 20px;
            }}

            h1 {{ font-size: 34px; }}
            h2 {{ font-size: 22px; }}
            h3 {{ font-size: 16px; margin-top: 25px; }}

            .description {{
                color: #a8b8cc;
                line-height: 1.6;
            }}

            .panel {{
                background: #172338;
                border: 1px solid #293750;
                border-radius: 16px;
                padding: 25px;
                margin-top: 25px;
            }}

            textarea {{
                width: 100%;
                min-height: 170px;
                padding: 16px;
                background: #223149;
                color: white;
                border: 1px solid #40516a;
                border-radius: 10px;
                font: 16px Arial, sans-serif;
                resize: vertical;
            }}

            button {{
                background: #38bdf8;
                color: #071523;
                padding: 14px 22px;
                border: none;
                border-radius: 9px;
                font-weight: bold;
                cursor: pointer;
                margin-top: 15px;
                margin-right: 8px;
            }}

            .secondary {{
                background: #34445d;
                color: white;
            }}

            .risk-row {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                flex-wrap: wrap;
                gap: 10px;
            }}

            .risk {{
                border: 1px solid;
                border-radius: 20px;
                padding: 8px 12px;
                font-weight: bold;
                font-size: 13px;
            }}

            .safe-prompt {{
                background: #223149;
                padding: 18px;
                border-radius: 10px;
                white-space: pre-wrap;
                overflow-wrap: anywhere;
                line-height: 1.6;
            }}

            .note {{
                color: #94a3b8;
                font-size: 13px;
                line-height: 1.5;
            }}
        </style>
    </head>

    <body>
        <nav>
            <strong>🛡 AI Guard</strong>
            <a href="/">Home</a>
        </nav>

        <main>
            <h1>Prompt Security Scanner</h1>
            <p class="description">
                Check for potentially sensitive information
                before sharing prompts with AI tools.
            </p>

            <div class="panel">
                <form method="POST">
                    <h3>Enter Your Prompt</h3>

                    <textarea name="prompt" required
                        placeholder="Type your AI prompt here...">{escape(prompt)}</textarea>

                    <button type="submit">
                        Analyze Prompt
                    </button>
                </form>
            </div>

            {result_html}

            <p class="note">
                AI Guard is a rule-based educational prototype.
                It may miss sensitive information.
                Do not enter real passwords, API keys,
                or confidential data.
            </p>
        </main>
    </body>
    </html>
    """

@app.route("/policy", methods=["GET", "POST"])
def policy_checker():
    import re
    from flask import request
    from markupsafe import escape

    result = ""
    prompt = ""

    policies = {
        "Confidential company information": {
            "pattern": r"\b(confidential|internal only|trade secret|proprietary)\b",
            "recommendation": "Remove confidential business information before using AI."
        },
        "Financial information": {
            "pattern": r"\b(bank account|routing number|credit card|salary details)\b",
            "recommendation": "Do not share financial information with unapproved AI tools."
        },
        "Personal information": {
            "pattern": r"\b(social security number|SSN|date of birth|passport number)\b",
            "recommendation": "Remove personal identifiers before submitting prompts."
        },
        "Unauthorized AI usage": {
            "pattern": r"\b(bypass approval|ignore company policy|unapproved AI)\b",
            "recommendation": "Use only AI tools approved by your organization."
        }
    }

    if request.method == "POST":
        prompt = request.form.get("prompt", "")
        violations = []

        for name, rule in policies.items():
            if re.search(rule["pattern"], prompt, re.IGNORECASE):
                violations.append((name, rule["recommendation"]))
        save_scan(
            "AI Policy",
            "HIGH" if violations else "LOW",
            [name for name, recommendation in violations]
        )

        if violations:
            result = "<h2 style='color:#ef4444'>Policy Review: FLAGGED</h2>"
            for name, recommendation in violations:
                result += (
                    f"<p><strong>{escape(name)}</strong></p>"
                    f"<p>{escape(recommendation)}</p>"
                )
        else:
            result = (
                "<h2 style='color:#22c55e'>"
                "Policy Review: No Issues Detected</h2>"
                "<p>No violations were found by the current rules.</p>"
            )

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>AI Guard | Policy Checker</title>
        <style>
            * {{ box-sizing: border-box; }}
            body {{
                background: #0b1220;
                color: white;
                font-family: Arial, sans-serif;
                margin: 0;
                padding: 30px 15px;
            }}
            main {{
                max-width: 800px;
                margin: auto;
            }}
            .panel {{
                background: #172338;
                padding: 25px;
                border-radius: 15px;
                margin-top: 25px;
            }}
            textarea {{
                width: 100%;
                min-height: 160px;
                padding: 15px;
                background: #223149;
                color: white;
                border: 1px solid #40516a;
                border-radius: 8px;
                font-size: 16px;
            }}
            button {{
                background: #38bdf8;
                color: #071523;
                padding: 14px 24px;
                border: none;
                border-radius: 8px;
                font-weight: bold;
                margin-top: 15px;
            }}
            a {{ color: #38bdf8; }}
        </style>
    </head>
    <body>
        <main>
            <h1>AI Governance Policy Checker</h1>
            <p>Review prompts against basic AI security policies.</p>

            <div class="panel">
                <form method="POST">
                    <textarea name="prompt" required
                        placeholder="Enter your AI prompt...">{escape(prompt)}</textarea>
                    <button type="submit">Check Policy</button>
                </form>
            </div>

            <div class="panel">
                {result if result else "<p>Enter a prompt to begin.</p>"}
            </div>

            <p><a href="/">Back to Dashboard</a></p>
            <p style="color:#94a3b8;font-size:13px">
                Educational prototype. This checker uses keyword
                rules and cannot certify policy compliance.
                Use fictional test data only.
            </p>
        </main>
    </body>
    </html>
    """


@app.route("/stats")
def stats():

    with sqlite3.connect(DATABASE) as conn:
        total_scans = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE scan_type = 'Prompt Security'"
        ).fetchone()[0]

        high_risk = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE scan_type = 'Prompt Security' AND risk_level = 'HIGH'"
        ).fetchone()[0]

        policy_violations = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE scan_type = 'AI Policy' AND risk_level = 'HIGH'"
        ).fetchone()[0]

        safe_prompts = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE scan_type = 'Prompt Security' AND risk_level = 'LOW'"
        ).fetchone()[0]
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>AI Guard | Security Statistics</title>
        <style>
            * {{ box-sizing: border-box; }}

        
            body {{
                margin: 0;
                background: #0b1220;
                color: white;
                font-family: Arial, sans-serif;
            }}
            nav {{
                background: #111d30;
                padding: 22px 7%;
                display: flex;
                justify-content: space-between;
            }}
            a {{
                color: #38bdf8;
                text-decoration: none;
            }}
            main {{
                max-width: 1100px;
                margin: 50px auto;
                padding: 20px;
            }}
            .grid {{
                display: grid;
                grid-template-columns:
                    repeat(auto-fit, minmax(200px, 1fr));
                gap: 20px;
                margin-top: 30px;
            }}
            .card {{
                background: #172338;
                border: 1px solid #293750;
                border-radius: 16px;
                padding: 28px;
            }}
            .card h2 {{
                font-size: 38px;
                color: #38bdf8;
            }}
            .card p {{
                color: #a8b8cc;
            }}
        </style>
    </head>
    <body>
        <nav>
            <strong>🛡 AI Guard</strong>
            <a href="/">Home</a>
        </nav>
        <main>
            <h1>Security Statistics Dashboard</h1>
            <p>Monitor AI prompt security and policy reviews.</p>

            
<div class="grid">
    <div class="card">
        <h2>{total_scans}</h2>
        <p>Total Prompt Scans</p>
    </div>
    <div class="card">
        <h2>{high_risk}</h2>
        <p>High-Risk Prompts</p>
    </div>
    <div class="card">
        <h2>{policy_violations}</h2>
        <p>Policy Violations</p>
    </div>
    <div class="card">
        <h2>{safe_prompts}</h2>
        <p>Safe Prompts</p>
    </div>
</div>

<p style="color:#94a3b8;margin-top:30px">
    Statistics are calculated from saved security scans
    and AI policy reviews.
</p>
        </main>
    </body>
    </html>
    """


@app.route("/history")
def history():
    from markupsafe import escape

    with sqlite3.connect(DATABASE) as conn:
        records = conn.execute("""
            SELECT id, scan_type, risk_level, findings, created_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    rows = ""

    for record in records:
        scan_id, scan_type, risk, findings, date = record

        color = {
            "HIGH": "#ef4444",
            "MEDIUM": "#f59e0b",
            "LOW": "#22c55e"
        }.get(risk, "#94a3b8")

        rows += f"""
        <tr>
            <td>{escape(date[:19].replace("T", " "))} UTC</td>
            <td>{escape(scan_type)}</td>
            <td style="color:{color};font-weight:bold">
                {escape(risk)}
            </td>
            <td>{escape(findings)}</td>
        </tr>
        """

    if not records:
        rows = """
        <tr>
            <td colspan="4">
                No scans yet. Try the Prompt Checker!
            </td>
        </tr>
        """

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>AI Guard | Scan History</title>
        <style>
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                background: #0b1220;
                color: white;
                font-family: Arial, sans-serif;
            }}
            nav {{
                background: #111d30;
                padding: 22px 7%;
                display: flex;
                justify-content: space-between;
                align-items: center;
            }}
            a {{
                color: #38bdf8;
                text-decoration: none;
            }}
            main {{
                max-width: 1100px;
                margin: 40px auto;
                padding: 20px;
            }}
            .panel {{
                background: #172338;
                border: 1px solid #293750;
                border-radius: 15px;
                padding: 20px;
                overflow-x: auto;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                min-width: 600px;
            }}
            th, td {{
                padding: 16px;
                text-align: left;
                border-bottom: 1px solid #293750;
            }}
            th {{
                color: #38bdf8;
            }}
            p {{
                color: #a8b8cc;
                line-height: 1.6;
            }}
        </style>
    </head>
    <body>
        <nav>
            <strong>🛡 AI Guard</strong>
            <a href="/">Home</a>
        </nav>

        <main>
            <h1>Security Scan History</h1>
            <p>
                Review the latest 100 security scans and
                AI policy checks. Original prompts are not stored.
            </p>

            <div class="panel">
                <table>
                    <thead>
                        <tr>
                            <th>Date (UTC)</th>
                            <th>Scan Type</th>
                            <th>Risk Level</th>
                            <th>Detected Categories</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>

<form action="/clear-history" method="POST"
      onsubmit="return confirm('Delete all scan history? This cannot be undone.');">

    <button type="submit"
            style="background:#ef4444;
                   color:white;
                   border:none;
                   padding:14px 24px;
                   border-radius:8px;
                   margin-top:20px;
                   font-weight:bold;
                   cursor:pointer;">
        Clear Scan History
    </button>
</form>

        </main>
    </body>
    </html>
    """

@app.route("/clear-history", methods=["POST"])
def clear_history():
    from flask import redirect, url_for

    with sqlite3.connect(DATABASE) as conn:
        conn.execute("DELETE FROM scan_history")

    return redirect(url_for("history"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
