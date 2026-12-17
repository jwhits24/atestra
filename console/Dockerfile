# Atestra admin console. Build context is the repository root:
#   docker build -f console/Dockerfile -t atestra-console .
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
# requirements-image-lock.txt is requirements.txt + requirements-cloud.txt with every dependency pinned by hash.
COPY console/requirements-image-lock.txt ./
RUN pip install --require-hashes -r requirements-image-lock.txt
COPY console/atestra_console ./atestra_console
COPY admin/atestra-org-policy.recommended.json admin/atestra-org-policy.strict.json ./admin/
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin atestra && mkdir -p /data /records /keys && chown atestra /data /records /keys
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT', '8080'), timeout=2)" || exit 1
ENTRYPOINT ["python", "-m", "atestra_console"]
CMD ["serve"]
