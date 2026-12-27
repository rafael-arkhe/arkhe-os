# Lab 05 — Container hardened non-root para Security Headers Checker
FROM python:3.12-slim

RUN groupadd --gid 10001 secuser \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin secuser

WORKDIR /app
COPY --chown=10001:10001 contracts /app/contracts
COPY --chown=10001:10001 labs/lab05_headers_checker /app/labs/lab05_headers_checker
COPY --chown=10001:10001 cli.py /app/cli.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

USER 10001:10001

ENTRYPOINT ["python3", "/app/cli.py", "lab05"]
