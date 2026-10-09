# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.11.6@sha256:b1e699368d24c57cda93c338a57a8c5a119009ba809305cc8e86986d4a006754 AS uv

FROM python:3.13-slim@sha256:bf44cdfcb76cd3b41e879bc058fc37ec5872002ccfde7fcb765e218cde0cd79c AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev

FROM python:3.13-slim@sha256:bf44cdfcb76cd3b41e879bc058fc37ec5872002ccfde7fcb765e218cde0cd79c
# The base image's pip is never used at runtime (uv built the venv, which has no pip), and its
# vendored msgpack, setuptools and urllib3 lag upstream and fail trivy-image. Same as manar-ai.
RUN rm -rf /usr/local/lib/python3.13/site-packages/pip \
           /usr/local/lib/python3.13/site-packages/pip-*.dist-info \
           /usr/local/bin/pip /usr/local/bin/pip3*
# No secrets are baked in. The identity (key + certificate) lives on a mounted volume,
# written by `manar-soc-agent enroll` inside the container, so the key never leaves it.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agent \
    && mkdir -p /var/lib/manar-agent/identity \
    && chown -R 10001:10001 /var/lib/manar-agent && chmod 700 /var/lib/manar-agent/identity
COPY --from=build --chown=root:root /app /app
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    MANAR_IDENTITY_DIR=/var/lib/manar-agent/identity
VOLUME ["/var/lib/manar-agent/identity"]
USER 10001:10001
ENTRYPOINT ["manar-soc-agent"]
CMD ["--help"]
