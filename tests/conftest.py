import os
import tempfile

_db = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["REFLOW_DATABASE_URL"] = f"sqlite+aiosqlite:///{_db}"
os.environ["REFLOW_WEBHOOK_SECRET"] = "whsec_test"
os.environ["REFLOW_AUTH_RATE_PER_MIN"] = "1000"

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Role, User  # noqa: E402

PASSWORD = "correct-horse-battery"


@pytest.fixture
async def app():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    application = create_app(run_worker=False)  # tests drive the outbox explicitly
    yield application


@pytest.fixture
async def client(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def register_and_login(client, email: str, admin: bool = False) -> dict:
    r = await client.post("/auth/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 201, r.text
    if admin:
        async with SessionLocal() as s:
            user = await s.scalar(select(User).where(User.email == email))
            user.role = Role.admin
            await s.commit()
    r = await client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(tokens: dict) -> dict:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def pytest_terminal_summary(terminalreporter):
    """Report how many generated inputs the fuzz tests actually ran."""
    try:
        from fuzzing import COUNT
    except ImportError:
        return
    if COUNT:
        terminalreporter.write_sep("-", "fuzzing: generated inputs per target")
        for name, n in sorted(COUNT.items()):
            terminalreporter.write_line(f"{name:30s} {n:>10,}")
        terminalreporter.write_line(f"{'total':30s} {sum(COUNT.values()):>10,}")
