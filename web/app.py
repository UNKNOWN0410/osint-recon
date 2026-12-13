"""osint-recon dashboard: browse results and start scans from a browser.

Meant to run on the Pi and be reached over Tailscale only (see deploy/). It still has its
own password, CSRF tokens on every form and a login lockout, because "only on the tailnet"
is a network setting that can change.
"""

from __future__ import annotations

import hmac
import os
import secrets
import time
from collections import defaultdict
from typing import Any, Dict

from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash

from core import monitor
from database.handler import DatabaseHandler
from web.jobs import ACTIVE, SCAN_TYPES, JobError, Jobs, valid_domain

RISKS = ("critical", "high", "medium", "low")
MAX_FAILS, LOCK_SECONDS = 5, 300


def create_app(cfg: Dict[str, Any], password_hash: str, secret: str, workdir: str = ".") -> Flask:
    if not password_hash:
        raise SystemExit("Set OSINT_WEB_PASSWORD_HASH (osint-recon web --hash-password) before starting the dashboard")
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secret or secrets.token_hex(32), SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=7 * 86400,
                      MAX_CONTENT_LENGTH=64 * 1024)
    workdir = os.path.abspath(workdir)
    db_path = os.path.join(workdir, cfg["database"]["path"])
    db = DatabaseHandler(db_path)
    public_url = os.environ.get("OSINT_WEB_URL", "").rstrip("/")

    def notify(job: Dict[str, Any]) -> None:
        """Telegram message when a dashboard job ends: status, new findings, link back."""
        if not (cfg.get("telegram", {}).get("bot_token") and cfg.get("telegram", {}).get("chat_id")):
            return
        new = [f for f in db.get_findings(target_domain=job["domain"], limit=1000)
               if (f.get("timestamp") or "") >= (job["started_at"] or "")]
        new.sort(key=lambda f: -(f.get("risk_score") or 0))
        high = sum(f["risk_level"] in ("high", "critical") for f in new)
        icon = "✅" if job["status"] == "done" else "❌"
        lines = [f"{icon} osint-recon {job['argv']}: {job['status']}",
                 f"{len(new)} new finding(s), {high} high/critical"]
        lines += [f"[{f['risk_level']}] {f['summary']}" for f in new[:8]]
        if public_url:
            lines.append(f"{public_url}/jobs/{job['id']}")
        monitor.telegram_send(cfg, "\n".join(lines))

    jobs = Jobs(db_path, os.path.join(workdir, "logs", "web-jobs"), workdir, notify=notify)
    shot_root = os.path.realpath(os.path.join(workdir, cfg.get("active", {}).get("screenshot_dir", "screenshots")))
    report_dir = os.path.join(workdir, cfg["reporting"]["output_dir"])
    fails: Dict[str, list] = defaultdict(list)  # shortcut: in-memory lockout, resets on restart; fine for one user

    @app.context_processor
    def globals_():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return {"csrf": session["csrf"], "RISKS": RISKS, "SCAN_TYPES": SCAN_TYPES}

    @app.before_request
    def guard():
        if request.endpoint in ("login", "static"):
            return None
        if not session.get("auth"):
            return redirect(url_for("login", next=request.path))
        token = session.get("csrf", "")
        # an empty session token must never match an empty form field
        if request.method == "POST" and not (token and hmac.compare_digest(request.form.get("csrf", ""), token)):
            abort(400, "bad CSRF token: reload the page")
        return None

    @app.after_request
    def headers(resp):
        resp.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                             "Content-Security-Policy": "default-src 'self'; img-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                        "script-src 'none'; form-action 'self'; frame-ancestors 'none'"})
        return resp

    @app.route("/login", methods=["GET", "POST"])
    def login():
        ip = request.remote_addr or "?"
        recent = [t for t in fails[ip] if time.time() - t < LOCK_SECONDS]
        fails[ip] = recent
        if request.method == "POST":
            if len(recent) >= MAX_FAILS:
                flash(f"Too many failed attempts. Try again in {LOCK_SECONDS // 60} minutes.", "error")
            elif check_password_hash(password_hash, request.form.get("password", "")):
                session.clear()
                session.permanent = True
                session["auth"] = True
                nxt = request.args.get("next", "/")
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
            else:
                fails[ip].append(time.time())
                time.sleep(1)
                flash("Wrong password.", "error")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    def overview():
        tg = cfg.get("telegram", {})
        return render_template("overview.html", domains=db.get_domains(), stats=db.get_stats(),
                               jobs=jobs.list(limit=8), live=len(db.get_live_hosts()),
                               telegram=bool(tg.get("bot_token") and tg.get("chat_id")))

    @app.get("/d/<domain>")
    def domain_page(domain):
        domain = _domain_or_404(domain)
        findings = db.get_findings(target_domain=domain, limit=500)
        findings.sort(key=lambda f: -(f.get("risk_score") or 0))
        return render_template("domain.html", domain=domain, findings=findings,
                               live=db.get_live_hosts(domain), stats=db.get_stats(domain),
                               subdomains=db.get_subdomains(domain, limit=300),
                               urls=db.get_archived_urls(domain, interesting_only=True, limit=200),
                               jobs=jobs.list(limit=20, domain=domain),
                               has_report=os.path.isfile(_report_path(domain)), active=ACTIVE)

    @app.get("/d/<domain>/report")
    def report(domain):
        domain = _domain_or_404(domain)
        path = _report_path(domain)
        if not os.path.isfile(path):
            abort(404)
        with open(path, encoding="utf-8", errors="replace") as f:
            return render_template("report.html", domain=domain, text=f.read())

    @app.get("/findings")
    def findings_page():
        risk = request.args.get("risk") if request.args.get("risk") in RISKS else None
        dom = request.args.get("domain") or None
        rows = db.get_findings(target_domain=dom, risk_level=risk, limit=1000)
        rows.sort(key=lambda f: -(f.get("risk_score") or 0))
        return render_template("findings.html", findings=rows, risk=risk, domain=dom, domains=db.get_domains())

    @app.get("/finding/<int:fid>")
    def finding(fid):
        f = db.get_finding_with_details(fid)
        if not f:
            abort(404)
        return render_template("finding.html", f=f)

    @app.get("/screenshots")
    def screenshots():
        return render_template("screenshots.html", hosts=[h for h in db.get_live_hosts() if h.get("screenshot")])

    @app.get("/shot/<int:host_id>")
    def shot(host_id):
        row = next((h for h in db.get_live_hosts() if h["id"] == host_id), None)
        path = os.path.realpath(row["screenshot"]) if row and row.get("screenshot") else ""
        # only serve files inside the screenshot folder, whatever the DB says
        if not path or os.path.commonpath([path, shot_root]) != shot_root or not os.path.isfile(path):
            abort(404)
        return send_file(path, mimetype="image/png")

    @app.get("/jobs")
    def jobs_page():
        return render_template("jobs.html", jobs=jobs.list(limit=200))

    @app.get("/jobs/<int:job_id>")
    def job(job_id):
        j = jobs.get(job_id)
        if not j:
            abort(404)
        return render_template("job.html", j=j, log=jobs.read_log(job_id))

    @app.post("/run")
    def run():
        f = request.form
        opts = {"type": f.get("type", "full"), "authorized": f.get("authorized") == "on",
                "allow_private": f.get("allow_private") == "on", "screenshots": f.get("screenshots") == "on",
                "hosts": f.get("hosts", "")}
        try:
            job_id = jobs.start(f.get("tool", ""), f.get("domain", ""), opts)
        except JobError as e:
            flash(str(e), "error")
            return redirect(request.referrer if (request.referrer or "").startswith(request.host_url) else "/")
        return redirect(url_for("job", job_id=job_id))

    def _domain_or_404(domain: str) -> str:
        try:
            return valid_domain(domain)
        except JobError:
            abort(404)

    def _report_path(domain: str) -> str:
        return os.path.join(report_dir, f"{domain.replace('.', '_')}_report.md")

    app.extensions["osint"] = (jobs, db)
    return app


def serve(cfg: Dict[str, Any], listen: str) -> None:
    from waitress import serve as waitress_serve
    app = create_app(cfg, os.environ.get("OSINT_WEB_PASSWORD_HASH", ""), os.environ.get("OSINT_WEB_SECRET", ""))
    from web import telegram_bot
    if telegram_bot.start(cfg, *app.extensions["osint"]):
        print("Telegram bot commands on (/help)")
    print(f"osint-recon dashboard on http://{listen.replace(' ', ' and http://')}")
    waitress_serve(app, listen=listen, threads=8)
