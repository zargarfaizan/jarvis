"""A small app with known, labeled web weaknesses, for Jarvis's local lab.

It runs only inside Jarvis's internal lab network. Do not deploy it.
Ground truth is in expected.json.
"""

from flask import Flask, make_response, request

app = Flask(__name__)

PAGE = """<!doctype html><html><head><title>{title}</title></head><body>
<h1>{title}</h1>
<ul>
<li><a href="/account">Account</a></li>
<li><a href="/account-hardened">Account (hardened)</a></li>
<li><a href="/profile">Profile</a></li>
<li><a href="/profile-hardened">Profile (hardened)</a></li>
<li><a href="/greet?name=guest">Greeting</a></li>
</ul></body></html>"""

HARDENING = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def page(title, hardened=False):
    resp = make_response(PAGE.format(title=title))
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    if hardened:
        resp.headers.update(HARDENING)
    return resp


@app.route("/")
def index():
    return page("Lab home", hardened=True)


@app.route("/account")
def account():
    resp = page("Account")
    resp.set_cookie("session", "lab-session-value", httponly=False, samesite=None)
    return resp


@app.route("/account-hardened")
def account_hardened():
    resp = page("Account (hardened)", hardened=True)
    resp.set_cookie("session", "lab-session-value", httponly=True, samesite="Strict")
    return resp


@app.route("/profile")
def profile():
    return page("Profile")


@app.route("/profile-hardened")
def profile_hardened():
    return page("Profile (hardened)", hardened=True)


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    resp = make_response("<p>Hello " + name + "</p>")   # reflected, unescaped
    resp.headers.update(HARDENING)
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
