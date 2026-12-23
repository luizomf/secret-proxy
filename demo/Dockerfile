# The README's demo, recorded in a container with no network: `just demo`.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -o /secret-proxy ./cmd/secret-proxy

FROM node:24-slim AS node

FROM ghcr.io/charmbracelet/vhs:v2.0.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash you
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=build /secret-proxy /usr/local/bin/secret-proxy
COPY --chown=you demo /demo
USER you
WORKDIR /home/you
ENTRYPOINT ["/demo/record.sh"]
