"""Pytest fixtures providing isolated temporary SQLite database and FastAPI TestClient."""

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from core.app import create_app
from database.base import Base
from database.init_db import seed_roles_and_admin
from database.session import get_db


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    db_file = tmp_path / "test_vulnsentinel.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(bind=engine)
    import core.local_runner as local_runner_mod

    orig_session_local = local_runner_mod.SessionLocal
    local_runner_mod.SessionLocal = TestingSessionLocal
    try:
        with TestingSessionLocal() as session:
            seed_roles_and_admin(session)
            yield session
    finally:
        local_runner_mod.SessionLocal = orig_session_local
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
