FROM python:3.12-slim

ARG APP_UID=1000
ARG APP_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Crear usuario y grupo no-root dedicados
RUN set -eux; \
    if ! getent group "${APP_GID}" >/dev/null 2>&1; then \
        groupadd -g "${APP_GID}" verinit; \
    fi; \
    if ! id -u "${APP_UID}" >/dev/null 2>&1; then \
        useradd -m -u "${APP_UID}" -g "${APP_GID}" -s /usr/sbin/nologin verinit; \
    fi

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=${APP_UID}:${APP_GID} app /app/app
COPY --chown=${APP_UID}:${APP_GID} tests /app/tests
COPY --chown=${APP_UID}:${APP_GID} pytest.ini /app/pytest.ini

RUN mkdir -p /app/secrets && chown ${APP_UID}:${APP_GID} /app /app/secrets

USER ${APP_UID}:${APP_GID}

EXPOSE 8080 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
    CMD python -c "import ssl, urllib.request; ctx = ssl._create_unverified_context(); r = urllib.request.urlopen('https://127.0.0.1:8443/health', context=ctx, timeout=4); assert r.status == 200"

CMD ["python", "-m", "app.server"]
