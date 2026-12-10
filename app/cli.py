"""Small admin CLI: python -m app.cli make-admin user@example.com"""
import asyncio
import sys

from sqlalchemy import select

from app.db import SessionLocal
from app.models import Role, User


async def make_admin(email: str) -> None:
    async with SessionLocal() as s:
        user = await s.scalar(select(User).where(User.email == email.lower()))
        if user is None:
            sys.exit(f"no user {email}")
        user.role = Role.admin
        await s.commit()
        print(f"{email} is now admin")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "make-admin":
        sys.exit(__doc__)
    asyncio.run(make_admin(sys.argv[2]))
