FROM python:3.13-slim
# git and ssh are for the all-in-one mode, which also copies commits to your code homes.
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*'
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
ARG UID=10001
RUN useradd --uid "$UID" --no-create-home --home-dir /tmp appglue && install -d -o appglue -m 700 /data
COPY appglue appglue
USER appglue
VOLUME /data
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp APPGLUE_DATA=/data APPGLUE_DOCKER=1
HEALTHCHECK --interval=60s --timeout=5s --start-period=15s CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8787/healthz', timeout=4)"]
# Settings are kept in /data. A file at /config/appglue.toml is used too, if there is one.
ENTRYPOINT ["python", "-m", "appglue"]
CMD ["portal", "--host", "0.0.0.0"]
