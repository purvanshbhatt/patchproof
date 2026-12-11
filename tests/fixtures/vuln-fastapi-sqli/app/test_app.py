import os

import httpx

BASE = os.environ["PATCHPROOF_BASE_URL"].rstrip("/")


def test_legit_lookup_preserved():
    r = httpx.get(BASE + "/?id=1", timeout=10)
    assert r.status_code == 200
    assert r.text == "guest: hello"


def test_unknown_id_is_not_an_error():
    r = httpx.get(BASE + "/?id=999", timeout=10)
    assert r.status_code == 200
    assert r.text == "not found"
