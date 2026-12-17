# Zirh scanner image. Build locally: docker build -t zirh .
# Scan the current directory: docker run --rm -v "$PWD:/src" zirh scan .
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/zirh-src
COPY . /opt/zirh-src
RUN pip install --no-cache-dir . \
 && rm -rf /opt/zirh-src

USER 10001
WORKDIR /src
ENTRYPOINT ["zirh"]
