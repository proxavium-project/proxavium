# Official nginx image (stable) - ships the stream, SSL and HTTP/2 modules
FROM nginx:stable

# Set by the release workflow (e.g. 1.2.0); "dev" for local builds
ARG PROXAVIUM_VERSION=dev

ENV PROXAVIUM_VERSION=${PROXAVIUM_VERSION} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    PROXAVIUM_DATA_DIR=/data \
    PROXAVIUM_ADMIN_PORT=81

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv tini ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/nginx/conf.d/default.conf

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

WORKDIR /app
COPY app ./app
COPY docker/entrypoint.sh /entrypoint.sh
# Make executable and strip Windows line endings - both are easily lost when copying
RUN sed -i 's/\r$//' /entrypoint.sh && chmod 755 /entrypoint.sh

# Debian security updates on top of the base image, in a late layer of its own: nginx:stable
# trails the Debian security archive by days, and the release gate rejects images with fixable
# HIGH/CRITICAL findings. SECURITY_REFRESH busts the build cache for this layer (the release
# workflow passes the build timestamp), so the weekly rebuild really pulls current patches
# instead of replaying a cached layer.
ARG SECURITY_REFRESH=initial
RUN echo "security refresh: ${SECURITY_REFRESH}" \
 && apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

VOLUME /data
EXPOSE 80 443 81

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD python3 -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PROXAVIUM_ADMIN_PORT\",\"81\")}/api/auth/state', timeout=4)" || exit 1

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/tini", "--", "/entrypoint.sh"]
