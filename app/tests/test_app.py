import pytest

from app import create_app

PASSWORD = "correct-horse-battery"  # test-only value


@pytest.fixture()
def client(tmp_path):
    app = create_app({"SECRET_KEY": "k" * 40, "DATABASE": str(tmp_path / "t.db"), "TESTING": True})
    return app.test_client()


def register(client, username="alice", password=PASSWORD):
    return client.post("/users", json={"username": username, "password": password})


def test_refuses_to_start_without_secret(tmp_path):
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": "", "DATABASE": str(tmp_path / "t.db")})


def test_health_and_security_headers(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json == {"status": "ok"}
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_register_login_profile(client):
    assert register(client).status_code == 201
    token = client.post("/login", json={"username": "alice", "password": PASSWORD}).json["token"]
    r = client.get("/profile", headers={"Authorization": f"Bearer {token}"})
    assert r.json == {"username": "alice"}


def test_duplicate_user(client):
    register(client)
    assert register(client).status_code == 409


@pytest.mark.parametrize("username,password", [
    ("a", PASSWORD), ("bob'; DROP TABLE users;--", PASSWORD), ("bob", "short"), ("bob", 12345678901234),
])
def test_input_validation(client, username, password):
    assert register(client, username, password).status_code == 400


def test_non_json_body(client):
    assert client.post("/users", data="x").status_code == 400


@pytest.mark.parametrize("user,password", [("alice", "wrong-password-1"), ("nobody", PASSWORD),
                                           ("' OR '1'='1", PASSWORD)])
def test_bad_login(client, user, password):
    register(client)
    assert client.post("/login", json={"username": user, "password": password}).status_code == 401


@pytest.mark.parametrize("header", [{}, {"Authorization": "Bearer forged.token.value"},
                                    {"Authorization": "Basic abc"}])
def test_profile_requires_valid_token(client, header):
    assert client.get("/profile", headers=header).status_code == 401


def test_errors_are_json(client):
    assert client.get("/nope").json == {"error": "not found"}
    assert client.delete("/healthz").status_code == 405
