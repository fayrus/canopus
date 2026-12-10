FROM ghcr.io/astral-sh/uv:0.13.7 AS uv

FROM python:3.16.0a2-slim AS builder

WORKDIR /app

COPY --from=uv /uv /uv-bin/uv
COPY pyproject.toml uv.lock ./
COPY canopus/ canopus/

RUN /uv-bin/uv export --format requirements.txt --extra postgres --extra mysql --extra server \
        --extra aws --extra redis --no-emit-project --locked --output-file requirements.txt && \
    pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir --no-deps .


FROM python:3.16.0a2-slim AS runtime

WORKDIR /app

COPY --from=builder /usr/local/lib/python3.15/site-packages /usr/local/lib/python3.15/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin
COPY canopus/ canopus/
COPY app.py .

# Nothing is installed at runtime, so the package managers are removed instead of patched.
# The marker makes Canopus refuse CANOPUS_DEBUG=true inside the image.
RUN useradd -m -u 1000 canopus && chown -R canopus:canopus /app && \
    mkdir -p /etc/canopus && touch /etc/canopus/production-image && \
    dpkg --purge apt libapt-pkg7.0 && \
    rm -rf /etc/apt /var/lib/apt /var/cache/apt \
        /usr/local/lib/python3.15/ensurepip \
        /usr/local/lib/python3.15/site-packages/pip \
        /usr/local/lib/python3.15/site-packages/pip-*.dist-info \
        /usr/local/bin/pip /usr/local/bin/pip3*
USER canopus

ENV CANOPUS_DEBUG=false
ENV CANOPUS_HOST=0.0.0.0
ENV CANOPUS_PORT=2107

EXPOSE 2107

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['CANOPUS_PORT'] + '/health', timeout=4)"

CMD exec gunicorn --workers 1 --threads 4 --timeout 30 \
    --bind ${CANOPUS_HOST}:${CANOPUS_PORT} app:app
