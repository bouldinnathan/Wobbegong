# Docker Official Image, Debian trixie-slim, linux/amd64.
FROM debian:trixie-slim@sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*

COPY wbg wbgd /usr/local/bin/
COPY run.py /usr/local/lib/wobbegong/run.py
# Network shares need not preserve the original executable bits.
RUN chmod 0755 /usr/local/bin/wbg /usr/local/bin/wbgd

# The launcher prepares the persistent directory, then drops privileges.
ENTRYPOINT ["/usr/bin/python3", "-I", "-B", "/usr/local/lib/wobbegong/run.py"]
