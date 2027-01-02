# The Besfort relay in a container. Build it in the folder of an unpacked Linux release, see
# docs/container.md. The base holds the certificate authorities of the internet and no shell.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.source="https://github.com/besfort-ai/besfort" \
      org.opencontainers.image.description="Besfort relay: read-only MCP server for IT infrastructure with human approval for changes" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0"

COPY besfort /usr/local/bin/besfort
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/besfort-relay/

# Never as root. The folders that it gets have to belong to this number.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/besfort", "--config", "/etc/besfort/relay/config.json"]
CMD ["run"]
