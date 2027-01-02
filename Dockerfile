# The Besfort relay, built from this source, for an AI client or a directory of MCP servers that starts it in a
# container. By default it only lists its tools and needs no config. The image for a computer of your own is built
# from a release, see docs/container.md.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY connectors ./connectors
COPY internal ./internal
COPY pkg ./pkg
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/besfort ./cmd/besfort

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.source="https://github.com/besfort-ai/besfort" \
      org.opencontainers.image.title="Besfort relay" \
      org.opencontainers.image.description="Besfort relay: read-only MCP server for IT infrastructure with human approval for changes" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0"

COPY --from=build /out/besfort /usr/local/bin/besfort
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/besfort-relay/

# Never as root.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/besfort"]
CMD ["mcp", "--catalog"]
