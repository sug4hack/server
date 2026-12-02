from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import settings

# ============================================================
# DATABASE ENGINE
# ============================================================

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_size=5,
    max_overflow=10,
)


# ============================================================
# DATABASE SESSION
# ============================================================

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


# ============================================================
# SQLALCHEMY BASE
# ============================================================

Base = declarative_base()


# ============================================================
# DATABASE DEPENDENCY
# ============================================================


def get_db():
    """
    Provide a database session for FastAPI requests.
    Session is always closed after request processing.
    """

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()


# ============================================================
# DATABASE CONNECTION CHECK
# ============================================================


def check_database():
    """
    Verify PostgreSQL connectivity.
    """

    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    return True


# ============================================================
# DATABASE INITIALIZATION
# ============================================================


def init_database():
    """
    Register application models and create database tables.
    """

    Base.metadata.create_all(bind=engine)
