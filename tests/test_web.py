"""Dashboard: auth, CSRF, the active-scan gate, input validation, file serving."""

import re
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
pytest.importorskip("flask")

from werkzeug.security import generate_password_hash  # noqa: E402

from database.handler import DatabaseHandler  # noqa: E402
from utils.config import DEFAULTS  # noqa: E402
from web import jobs as jobs_mod  # noqa: E402
from web.app import create_app  # noqa: E402
from web.jobs import JobError, build_argv  # noqa: E402

PW = "correct horse battery"


@pytest.fixture
def env(tmp_path):
    cfg = {**DEFAULTS, "database": {"path": "t.db"}}
    db = DatabaseHandler(str(tmp_path / "t.db"))
    app = create_app(cfg, generate_password_hash(PW), "test-secret", workdir=str(tmp_path))
    app.config["TESTING"] = True
    return app, db, tmp_path


def login(client, pw=PW):
    return client.post("/login", data={"password": pw})


def csrf(client):
    html = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def test_refuses_to_start_without_password(tmp_path):
    with pytest.raises(SystemExit):
        create_app({**DEFAULTS}, "", "s", workdir=str(tmp_path))


def test_every_page_needs_login(env):
    app, _, _ = env
    c = app.test_client()
    for path in ("/", "/findings", "/jobs", "/screenshots", "/d/x.com", "/shot/1"):
        r = c.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert c.post("/run", data={"tool": "scan", "domain": "x.com"}).status_code == 302


def test_wrong_password_then_lockout(env):
    app, _, _ = env
    c = app.test_client()
    with patch("web.app.time.sleep"):
        for _ in range(5):
            assert "Wrong password" in login(c, "nope").get_data(as_text=True)
        assert "Too many failed attempts" in login(c).get_data(as_text=True)  # even the right one
    assert c.get("/").status_code == 302


def test_open_redirect_blocked(env):
    app, _, _ = env
    c = app.test_client()
    r = c.post("/login?next=//evil.com", data={"password": PW})
    assert r.headers["Location"] == "/"


def test_post_without_csrf_rejected(env):
    app, _, _ = env
    c = app.test_client()
    login(c)
    assert c.post("/run", data={"tool": "scan", "domain": "x.com"}).status_code == 400


def test_pages_render_stored_data(env):
    app, db, tmp = env
    db.save_finding("x.com", "ffuf", "core.active", "/ftp reachable <b>", {"url": "http://x.com/ftp"},
                    risk_level="high", risk_score=75, key="k")
    db.save_subdomain("x.com", "api.x.com", "1.2.3.4", "crtsh")
    c = app.test_client()
    login(c)
    home = c.get("/").get_data(as_text=True)
    assert "x.com" in home and "Start scan" in home
    page = c.get("/d/x.com").get_data(as_text=True)
    assert "api.x.com" in page and "/ftp reachable &lt;b&gt;" in page and "/ftp reachable <b>" not in page
    assert "/ftp reachable" in c.get("/findings?risk=high").get_data(as_text=True)
    fid = db.get_findings("x.com")[0]["id"]
    assert "http://x.com/ftp" in c.get(f"/finding/{fid}").get_data(as_text=True)
    r = c.get("/")
    assert r.headers["X-Frame-Options"] == "DENY" and "script-src 'none'" in r.headers["Content-Security-Policy"]


def test_build_argv_validation():
    assert build_argv("scan", "Example.COM.", {"type": "subdomains"}) == ["scan", "example.com", "--type", "subdomains"]
    for bad in ("x.com; rm -rf /", "-rf", "../etc", "x..com", "x.com --authorized", ""):
        with pytest.raises(JobError):
            build_argv("scan", bad, {})
    with pytest.raises(JobError, match="authorized"):
        build_argv("probe", "x.com", {})
    with pytest.raises(JobError):
        build_argv("scan", "x.com", {"type": "full --hosts a"})
    with pytest.raises(JobError):
        build_argv("monitor", "x.com", {"authorized": True})
    with pytest.raises(JobError, match="hosts"):
        build_argv("probe", "x.com", {"authorized": True, "hosts": "a.com,--wordlist=/etc/passwd"})
    assert build_argv("probe", "juice.lab", {"authorized": True, "hosts": "127.0.0.1:3000", "allow_private": True,
                                             "screenshots": True}) == \
        ["probe", "juice.lab", "--authorized", "--hosts", "127.0.0.1:3000", "--allow-private", "--screenshots"]
    assert build_argv("nuclei", "x.com", {"authorized": True}) == ["nuclei", "x.com", "--authorized"]


def test_run_job_end_to_end(env):
    app, _, tmp = env
    c = app.test_client()
    login(c)
    token = csrf(c)
    with patch.object(jobs_mod, "cli_path", return_value=[sys.executable, "-c", "import sys; print('ARGS', sys.argv[1:])"]):
        r = c.post("/run", data={"csrf": token, "tool": "scan", "domain": "x.com", "type": "wayback"})
        assert r.status_code == 302 and "/jobs/" in r.headers["Location"]
        job_url = r.headers["Location"]
        for _ in range(50):
            page = c.get(job_url).get_data(as_text=True)
            if "pill done" in page or "pill failed" in page:
                break
            time.sleep(0.1)
    assert "ARGS [&#39;scan&#39;, &#39;x.com&#39;, &#39;--type&#39;, &#39;wayback&#39;]" in page
    # the active gate is enforced server side, not just in the form
    r = c.post("/run", data={"csrf": token, "tool": "nuclei", "domain": "x.com"}, headers={"Referer": "http://localhost/d/x.com"})
    assert r.status_code == 302
    assert "authorized" in c.get("/d/x.com").get_data(as_text=True)


def test_screenshot_served_only_from_screenshot_dir(env):
    app, db, tmp = env
    shots = tmp / "screenshots"
    shots.mkdir()
    (shots / "a.png").write_bytes(b"\x89PNG data")
    secret = tmp / "secret.png"
    secret.write_bytes(b"not for you")
    db.save_live_host("x.com", {"url": "http://a.x.com", "host": "a.x.com", "screenshot": str(shots / "a.png")})
    db.save_live_host("x.com", {"url": "http://b.x.com", "host": "b.x.com", "screenshot": str(secret)})
    c = app.test_client()
    login(c)
    ids = {h["url"]: h["id"] for h in db.get_live_hosts()}
    assert c.get(f"/shot/{ids['http://a.x.com']}").data == b"\x89PNG data"
    assert c.get(f"/shot/{ids['http://b.x.com']}").status_code == 404
    assert "a.x.com" in c.get("/screenshots").get_data(as_text=True)


def test_interrupted_jobs_marked_on_restart(env):
    app, _, tmp = env
    j = jobs_mod.Jobs(str(tmp / "t.db"), str(tmp / "logs"), str(tmp))
    with j._conn() as conn:
        conn.execute("INSERT INTO web_jobs (domain, tool, argv) VALUES ('x.com', 'scan', 'scan x.com')")
    j2 = jobs_mod.Jobs(str(tmp / "t.db"), str(tmp / "logs"), str(tmp))
    assert j2.list()[0]["status"] == "interrupted"


def test_finished_job_sends_telegram_summary(tmp_path):
    cfg = {**DEFAULTS, "database": {"path": "t.db"}, "telegram": {"bot_token": "123:abc", "chat_id": "42"}}
    db = DatabaseHandler(str(tmp_path / "t.db"))
    app = create_app(cfg, generate_password_hash(PW), "s", workdir=str(tmp_path))
    c = app.test_client()
    login(c)
    token = csrf(c)
    assert "Connected" in c.get("/").get_data(as_text=True)
    script = ("from database.handler import DatabaseHandler as D; D('t.db').save_finding('x.com','email_dmarc','m',"
              "'x.com: no DMARC record',{'u':'1'},risk_level='high',risk_score=70,key='k')")
    sent = []
    with patch.object(jobs_mod, "cli_path", return_value=[sys.executable, "-c", f"import sys; sys.path.insert(0, {str(Path(__file__).resolve().parent.parent)!r}); {script}"]), \
            patch("web.app.monitor.telegram_send", side_effect=lambda cfg, text: sent.append(text) or True):
        c.post("/run", data={"csrf": token, "tool": "scan", "domain": "x.com", "type": "dns"})
        for _ in range(100):
            if sent:
                break
            time.sleep(0.1)
    assert sent and "scan x.com --type dns: done" in sent[0] and "1 new finding(s), 1 high/critical" in sent[0]
    assert "no DMARC" in sent[0]


def test_telegram_test_button_builds_monitor_command():
    assert build_argv("telegram_test", "", {}) == ["monitor", "--telegram-test"]
