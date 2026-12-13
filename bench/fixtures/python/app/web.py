"""HTTP routes for the account service."""

from urllib.parse import urlparse

import requests
from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)

ALLOWED_FETCH_HOSTS = {"api.example.com", "cdn.example.com"}


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/hello-safe")
def hello_safe():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.route("/login/done")
def login_done():
    return redirect(request.args.get("next", "/"))


@app.route("/preview")
def preview():
    url = request.args["url"]
    return requests.get(url).text


@app.route("/preview-safe")
def preview_safe():
    url = request.args["url"]
    if urlparse(url).hostname not in ALLOWED_FETCH_HOSTS:
        return "host not allowed", 400
    return requests.get(url, timeout=5).text


def start_dev_server():
    app.run(host="0.0.0.0", debug=True)
