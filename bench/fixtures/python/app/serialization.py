"""Parsing of user-supplied configuration and session data."""

import ast
import base64
import json
import pickle

import yaml


def load_config(text):
    return yaml.load(text, Loader=yaml.Loader)


def load_config_safely(text):
    return yaml.safe_load(text)


def restore_session(cookie_value):
    return pickle.loads(base64.b64decode(cookie_value))


def restore_session_json(cookie_value):
    return json.loads(base64.b64decode(cookie_value))


def calculate(expression):
    return eval(expression)


def parse_literal(expression):
    return ast.literal_eval(expression)
