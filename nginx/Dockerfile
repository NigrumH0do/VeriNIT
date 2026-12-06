FROM owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts

ARG APP_UID=1000
ARG APP_GID=1000

USER root

# Ajustar permisos para ejecutar Nginx + ModSecurity WAF sin privilegios root
# con el mismo UID/GID que el propietario de las llaves TLS (chmod 600)
RUN set -eux; \
    mkdir -p /var/log/modsecurity/audit /tmp/modsecurity/tmp /tmp/modsecurity/upload /tmp/modsecurity/data /etc/nginx/conf /var/cache/nginx /var/log/nginx; \
    chown -R ${APP_UID}:${APP_GID} /etc/nginx /etc/modsecurity.d /opt/owasp-crs /var/cache/nginx /var/log/nginx /var/log/modsecurity /tmp/modsecurity

COPY --chown=${APP_UID}:${APP_GID} default.conf.template /etc/nginx/templates/conf.d/default.conf.template
COPY --chown=${APP_UID}:${APP_GID} crs-setup-custom.conf /etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf

USER ${APP_UID}:${APP_GID}
