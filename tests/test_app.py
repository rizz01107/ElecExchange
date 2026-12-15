"""End-to-end tests against a throwaway SQLite database."""
import hashlib
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "elec_exchange_v2"))
import app as elec


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(elec, "DB", str(tmp_path / "test.db"))
    elec.app.config["TESTING"] = True
    elec.init_db()
    with elec.app.test_client() as c:
        yield c


def query(sql, args=()):
    conn = sqlite3.connect(elec.DB)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows


def login(client, email="ali@gmail.com", password="password"):
    return client.post("/login", data={"email": email, "password": password})


# --- password hashing -------------------------------------------------------

def test_hash_password_is_salted():
    first, second = elec.hash_password("secret1"), elec.hash_password("secret1")
    assert first != second                      # per-password salt
    assert elec.verify_password("secret1", first)
    assert not elec.verify_password("wrong", first)


def test_verify_password_accepts_legacy_sha256():
    legacy = hashlib.sha256(b"secret1").hexdigest()
    assert elec.verify_password("secret1", legacy)
    assert not elec.verify_password("wrong", legacy)
    assert elec.is_legacy_hash(legacy)


def test_gen_code_is_six_digits():
    code = elec.gen_code()
    assert len(code) == 6 and code.isdigit()


# --- auth flow ---------------------------------------------------------------

def test_register_verify_login(client):
    client.post("/register", data={
        "name": "Test User", "email": "test@example.com", "phone": "0300",
        "password": "secret1", "confirm_password": "secret1"})
    code = query("SELECT verify_code FROM users WHERE email=?",
                 ("test@example.com",))[0]["verify_code"]
    assert len(code) == 6
    login(client, "test@example.com", "secret1")   # not verified yet
    with client.session_transaction() as sess:
        assert "user_id" not in sess
    client.post("/verify", data={"email": "test@example.com", "code": code})
    login(client, "test@example.com", "secret1")
    with client.session_transaction() as sess:
        assert sess["user_name"] == "Test User"


def test_wrong_password_rejected(client):
    login(client, password="not-the-password")
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_legacy_hash_upgraded_on_login(client):
    legacy = hashlib.sha256(b"password").hexdigest()
    conn = sqlite3.connect(elec.DB)
    conn.execute("UPDATE users SET password=? WHERE email='ali@gmail.com'", (legacy,))
    conn.commit(); conn.close()
    login(client)
    with client.session_transaction() as sess:
        assert "user_id" in sess
    stored = query("SELECT password FROM users WHERE email='ali@gmail.com'")[0]["password"]
    assert stored != legacy and not elec.is_legacy_hash(stored)


# --- marketplace rules ---------------------------------------------------------

def test_cannot_buy_own_product(client):
    login(client)  # Ali owns product 1
    client.post("/product/1", data={"action": "buy"})
    assert query("SELECT * FROM transactions") == []


def test_buying_another_users_product_creates_order(client):
    login(client, "sara@gmail.com")
    client.post("/product/1", data={"action": "buy",
                                    "payment_method": "Cash on Delivery"})
    rows = query("SELECT * FROM transactions")
    assert len(rows) == 1 and rows[0]["amount"] == 35000


def test_out_of_range_rating_rejected(client):
    login(client, "sara@gmail.com")
    client.post("/product/1", data={"action": "review", "rating": "99",
                                    "comment": "great"})
    client.post("/product/1", data={"action": "review", "rating": "abc",
                                    "comment": "great"})
    assert query("SELECT * FROM reviews") == []
    client.post("/product/1", data={"action": "review", "rating": "5",
                                    "comment": "great"})
    assert len(query("SELECT * FROM reviews")) == 1


def test_negative_price_listing_rejected(client):
    login(client)
    before = len(query("SELECT * FROM products"))
    client.post("/add-product", data={
        "title": "Free laptop", "description": "x", "price": "-500",
        "category": "Laptop", "condition_info": "Good"})
    client.post("/add-product", data={
        "title": "Laptop", "description": "x", "price": "not-a-number",
        "category": "Laptop", "condition_info": "Good"})
    assert len(query("SELECT * FROM products")) == before


def test_home_and_search_render(client):
    assert client.get("/").status_code == 200
    resp = client.get("/search?q=Samsung")
    assert resp.status_code == 200 and b"Samsung Galaxy A32" in resp.data
