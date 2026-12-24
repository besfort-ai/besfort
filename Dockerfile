# Base images are pinned by digest; bump tag and digest together.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
# Without a VERSION, the commit of the checkout. Go would look for it too, but needs all of .git for that.
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION:-$(scripts/version.sh)}" -o /out/besfort-server ./cmd/besfort-server

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/besfort-server /besfort-server
COPY LICENSE THIRD_PARTY_NOTICES /licenses/
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/besfort-server"]
CMD ["serve"]
