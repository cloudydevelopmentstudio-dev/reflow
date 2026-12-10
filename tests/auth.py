from conftest import PASSWORD, bearer, register_and_login


async def test_register_login_me(client):
    tokens = await register_and_login(client, "ada@example.com")
    r = await client.get("/auth/me", headers=bearer(tokens))
    assert r.status_code == 200
    assert r.json()["email"] == "ada@example.com"
    assert r.json()["role"] == "customer"


async def test_duplicate_email_rejected(client):
    await register_and_login(client, "dup@example.com")
    r = await client.post("/auth/register", json={"email": "DUP@example.com", "password": PASSWORD})
    assert r.status_code == 409


async def test_weak_password_rejected(client):
    r = await client.post("/auth/register", json={"email": "x@example.com", "password": "short"})
    assert r.status_code == 422


async def test_wrong_password_and_unknown_user_look_the_same(client):
    await register_and_login(client, "eve@example.com")
    a = await client.post("/auth/login", json={"email": "eve@example.com", "password": "wrong-password-123"})
    b = await client.post("/auth/login", json={"email": "nobody@example.com", "password": "wrong-password-123"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


async def test_missing_or_tampered_token(client):
    assert (await client.get("/auth/me")).status_code == 401
    tokens = await register_and_login(client, "tamper@example.com")
    bad = tokens["access_token"][:-4] + "AAAA"
    assert (await client.get("/auth/me", headers={"Authorization": f"Bearer {bad}"})).status_code == 401


async def test_refresh_rotation_and_reuse_detection(client):
    first = await register_and_login(client, "rot@example.com")
    r = await client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert r.status_code == 200
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"]

    # An attacker replays the old token: rejected, and the whole session family is revoked.
    assert (await client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})).status_code == 401
    assert (await client.post("/auth/refresh", json={"refresh_token": second["refresh_token"]})).status_code == 401


async def test_logout_revokes_refresh_token(client):
    tokens = await register_and_login(client, "out@example.com")
    assert (await client.post("/auth/logout", json={"refresh_token": tokens["refresh_token"]})).status_code == 204
    assert (await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})).status_code == 401


async def test_auth_rate_limit(app, client):
    from app.services.throttle import TokenBucket

    app.state.auth_limiter = TokenBucket(rate_per_min=3)
    codes = [(await client.post("/auth/login", json={"email": "r@example.com", "password": "x" * 12})).status_code
             for _ in range(5)]
    assert codes[:3] == [401, 401, 401]
    assert codes[3:] == [429, 429]
