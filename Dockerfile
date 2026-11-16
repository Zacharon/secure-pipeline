# Base image pinned by tag and digest. The tag says what it is; the digest
# means a re-pushed tag cannot change what gets built. Dependabot proposes
# digest bumps (.github/dependabot.yml).
FROM python:3.11.18-alpine3.24@sha256:7fbad8e4652eae0186429a6f26cf5b23e27e8c6fd7ac4d0cfd7a6988cdeea1e1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Take OS security fixes published after the base image was built. This gives
# up bit-for-bit reproducible builds in exchange for patched packages.
RUN apk upgrade --no-cache

WORKDIR /srv

# Hash-checked install, then remove the installers. pip, setuptools and wheel
# are not needed at run time and carry advisories of their own.
COPY requirements.txt ./
RUN python -m pip install --require-hashes --no-deps -r requirements.txt \
    && python -m pip uninstall --yes setuptools wheel pip

COPY app/ ./app/

# Unprivileged user with no home directory and no login shell.
RUN addgroup -S -g 10001 app \
    && adduser -S -u 10001 -G app -H -s /sbin/nologin app
USER 10001:10001

ENV HOST=0.0.0.0 \
    PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).status == 200 else 1)"]

CMD ["python", "-m", "app.server"]
