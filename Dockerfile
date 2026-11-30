# UNTESTED: written but never built (no docker in the authoring sandbox). Pin: Alpine 3.22 ships OpenSSL 3.5.x (verify with `openssl version` after build).
FROM alpine:3.22
RUN apk add --no-cache openssl python3 py3-pip poppler-utils && python3 -m venv /venv
COPY requirements.txt /app/requirements.txt
RUN /venv/bin/pip install --no-cache-dir -r /app/requirements.txt
COPY . /app
WORKDIR /app
USER 10001
CMD ["/venv/bin/python", "-m", "uvicorn", "--factory", "tahsin_ct.api:create_app", "--host", "0.0.0.0", "--port", "8443", "--ssl-keyfile", "/certs/k.pem", "--ssl-certfile", "/certs/c.pem"]
