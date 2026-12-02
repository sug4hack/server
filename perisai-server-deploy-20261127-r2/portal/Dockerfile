
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS base

FROM base AS wheels
WORKDIR /build
COPY runtime_wheels.py constraints-linux-py312.txt requirements-wheels-linux-amd64-py312.txt ./
RUN python -c 'import platform, sys; assert (sys.implementation.name, sys.version_info[:2], platform.system(), platform.machine()) == ("cpython", (3, 12), "Linux", "x86_64")' \
    && python runtime_wheels.py select constraints-linux-py312.txt requirements-wheels-linux-amd64-py312.txt > runtime.lock \
    && python -m pip --isolated download --disable-pip-version-check --no-cache-dir --index-url https://pypi.org/simple --require-hashes --only-binary=:all: --dest wheelhouse -r runtime.lock

FROM base AS runtime

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt constraints-linux-py312.txt requirements-wheels-linux-amd64-py312.txt runtime_wheels.py ./

RUN --network=none --mount=type=bind,from=wheels,source=/build,target=/build \
    python runtime_wheels.py select constraints-linux-py312.txt requirements-wheels-linux-amd64-py312.txt > runtime.lock \
    && python runtime_wheels.py verify-files runtime.lock /build/wheelhouse \
    && python -m pip --isolated install --no-compile --no-index --find-links=/build/wheelhouse --require-hashes --only-binary=:all: --no-cache-dir -r runtime.lock \
    && python -m pip check \
    && python runtime_wheels.py verify-installed constraints-linux-py312.txt > runtime-dependencies.txt

COPY app ./app
COPY alembic.ini .
COPY migrations ./migrations

USER 10001:10001

EXPOSE 8000

# Jangan catat URL request yang dapat memuat authorization code dan state.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
