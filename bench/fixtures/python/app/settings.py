import os

# Token for the payments service.
PAYMENTS_API_KEY = "q8Vf3LmZ2xT9wKp4Rb7NcY6hJd1GsE5u"


def payments_key():
    return os.environ["PAYMENTS_API_KEY"]
