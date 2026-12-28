# Lab 07 — Container hardened non-root para Phishing Awareness Simulator
FROM python:3.12-slim

RUN groupadd --gid 10002 phishsim \
    && useradd --uid 10002 --gid 10002 --no-create-home --shell /usr/sbin/nologin phishsim

WORKDIR /app
COPY --chown=10002:10002 contracts /app/contracts
COPY --chown=10002:10002 labs/lab07_phishing_sim /app/labs/lab07_phishing_sim
COPY --chown=10002:10002 cli.py /app/cli.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

USER 10002:10002

EXPOSE 8087
ENTRYPOINT ["python3", "/app/cli.py", "lab07"]
