FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY epcis_sanitiser epcis_sanitiser
COPY dead_drop dead_drop

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data && chown app /data
USER 10001
VOLUME /data
EXPOSE 8080

# the service runs behind a reverse proxy that terminates TLS
CMD ["uvicorn", "epcis_sanitiser.webservice:app", "--host", "0.0.0.0", "--port", "8080", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]
