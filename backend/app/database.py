import hashlib
import re
import secrets

from fastapi import Request, Response
from sqlalchemy import Column, String, create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import declarative_base, sessionmaker, with_loader_criteria

from app.config import HOSTED, settings

url = make_url(settings.DATABASE_URL)
if url.drivername in ("postgres", "postgresql"):
    url = url.set(drivername="postgresql+psycopg")
if HOSTED and url.get_backend_name() != "postgresql":
    raise RuntimeError("Connect a PostgreSQL DATABASE_URL before deploying Sentinel.")

options = ({"connect_args": {"check_same_thread": False}} if url.get_backend_name() == "sqlite"
           else {"pool_pre_ping": True, "pool_size": 2, "max_overflow": 2,
                 "connect_args": {"prepare_threshold": None}})
engine = create_engine(url, **options)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class WorkspaceRecord:
    # Keep existing local SQLite tables compatible.
    if HOSTED:
        workspace_id = Column(String(64), index=True, nullable=False)


def initialize_database():
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            # Concurrent cold starts can otherwise race during CREATE TABLE.
            conn.execute(text("SELECT pg_advisory_xact_lock(72348106)"))
        Base.metadata.create_all(bind=conn)


def get_db(request: Request, response: Response):
    with SessionLocal() as db:
        if HOSTED:
            token = request.cookies.get("__Host-sentinel", "")
            if not re.fullmatch(r"[a-f0-9]{64}", token):
                token = secrets.token_hex(32)
                response.set_cookie("__Host-sentinel", token, secure=True, httponly=True,
                                    samesite="lax", max_age=30 * 86400, path="/")
            workspace = hashlib.sha256(token.encode()).hexdigest()

            @event.listens_for(db, "do_orm_execute")
            def scope_reads(state):
                if state.is_select:
                    state.statement = state.statement.options(with_loader_criteria(
                        WorkspaceRecord, lambda cls: cls.workspace_id == workspace,
                        include_aliases=True
                    ))

            @event.listens_for(db, "before_flush")
            def scope_writes(session, *_):
                for row in session.new:
                    if isinstance(row, WorkspaceRecord):
                        row.workspace_id = workspace

        yield db
