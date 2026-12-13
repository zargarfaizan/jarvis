"""Password, token and transport helpers."""

import hashlib
import random
import secrets
import string

import requests

DB_PASSWORD = "fixture-not-a-real-password-7f3a"


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def file_checksum(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def reset_token():
    return "".join(random.choice(string.ascii_letters) for _ in range(32))


def reset_token_secure():
    return secrets.token_urlsafe(32)


def fetch_partner_feed(url):
    return requests.get(url, verify=False, timeout=10).json()


def fetch_partner_feed_verified(url):
    return requests.get(url, timeout=10).json()
