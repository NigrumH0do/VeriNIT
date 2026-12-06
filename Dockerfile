FROM python:3.12-slim

ARG APP_UID=1000
ARG APP_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Aplicar parches de seguridad del SO base y crear usuario no-root dedicado (RNF-12, RNF-14)
RUN set -eux; \
    apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*; \
    if ! getent group "${APP_GID}" >/dev/null 2>&1; then \
        groupadd -g "${APP_GID}" verinit; \
    fi; \
    if ! id -u "${APP_UID}" >/dev/null 2>&1; then \
        useradd -m -u "${APP_UID}" -g "${APP_GID}" -s /usr/sbin/nologin verinit; \
    fi

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip==26.3 && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=${APP_UID}:${APP_GID} app /app/app
COPY --chown=${APP_UID}:${APP_GID} tests /app/tests
COPY --chown=${APP_UID}:${APP_GID} pytest.ini /app/pytest.ini

RUN mkdir -p /app/secrets /app/docs /app/evidence && \
    chown -R ${APP_UID}:${APP_GID} /app

USER ${APP_UID}:${APP_GID}

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=6 \
    CMD python -c "import urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4); assert r.status == 200"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--timeout-keep-alive", "15", "--limit-concurrency", "200"]
