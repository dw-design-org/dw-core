FROM python:3.12-slim

ARG PIP_INSTALL_ARGS=""
ARG DW_CORE_PACKAGE=.

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 dwcore \
    && useradd --system --uid 10001 --gid dwcore --create-home --home-dir /var/lib/dw-core dwcore

WORKDIR /app
COPY pyproject.toml LICENSE README.md SECURITY.md ./
COPY dw_core ./dw_core

RUN python -m pip install --no-cache-dir ${PIP_INSTALL_ARGS} "${DW_CORE_PACKAGE}" \
    && rm -rf /root/.cache \
    && mkdir -p /var/lib/dw-core /etc/dw-core \
    && chown -R dwcore:dwcore /var/lib/dw-core /etc/dw-core

USER 10001:10001
VOLUME ["/var/lib/dw-core", "/etc/dw-core"]
EXPOSE 8765 8770

ENTRYPOINT ["dwcore"]
CMD ["version"]
