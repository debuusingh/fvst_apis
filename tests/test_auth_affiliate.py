def _signup(client, email, password="correct-horse", name="Asha"):
    return client.post("/auth/signup", json={"email": email, "password": password, "name": name})


def test_signup_login_me_refresh_logout(client):
    r = _signup(client, "asha@example.com")
    assert r.status_code == 200
    tokens = r.json()

    me = client.get("/users/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me.json()["email"] == "asha@example.com"

    login = client.post("/auth/login", json={"email": "asha@example.com", "password": "correct-horse"})
    assert login.status_code == 200
    assert client.post("/auth/login", json={"email": "asha@example.com", "password": "wrong-pass"}).status_code == 401

    refreshed = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200
    # Refresh tokens rotate: the old one is now revoked.
    assert client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401

    new_refresh = refreshed.json()["refresh_token"]
    assert client.post("/auth/logout", json={"refresh_token": new_refresh}).status_code == 200
    assert client.post("/auth/refresh", json={"refresh_token": new_refresh}).status_code == 401


def test_signup_cannot_take_over_existing_account(client):
    assert _signup(client, "ravi@example.com").status_code == 200
    # Same email again with an attacker's password must not return tokens.
    r = _signup(client, "ravi@example.com", password="attacker-pass")
    assert r.status_code == 409
    assert "access_token" not in r.json()


def test_signup_cannot_attach_password_to_social_account(client, db_cursor):
    db_cursor.execute("INSERT INTO users (name, email) VALUES ('G User', 'guser@example.com')")
    db_cursor.execute(
        "INSERT INTO auth_identities (user_id, provider, provider_user_id) VALUES (%s, 'google', 'g-123')",
        (db_cursor.lastrowid,),
    )
    db_cursor.connection.commit()
    assert _signup(client, "guser@example.com").status_code == 409


def test_signup_validation(client):
    assert _signup(client, "short@example.com", password="short").status_code == 422
    assert _signup(client, "not-an-email").status_code == 422


def test_me_requires_token(client):
    assert client.get("/users/me").status_code == 401
    assert client.get("/users/me", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_affiliate_redirect_logs_click(client, db_cursor):
    db_cursor.execute(
        "INSERT INTO products_link (product_id, affiliated_link) VALUES ('37014679', 'https://example.com/aff')"
    )
    db_cursor.connection.commit()

    product = client.get("/products/37014679").json()
    assert product["affiliate_redirect_url"] == "/affiliate/redirect/37014679"

    r = client.get("/affiliate/redirect/37014679", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "https://example.com/aff"
    db_cursor.execute("SELECT COUNT(*) AS n FROM product_clicks WHERE product_id = '37014679'")
    assert db_cursor.fetchone()["n"] == 1

    assert client.get("/affiliate/redirect/FV-M1", follow_redirects=False).status_code == 404
