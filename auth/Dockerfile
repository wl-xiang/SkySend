# Build from the repository root:
#   docker build -f auth/Dockerfile .
# The compose files call this with `build: .` and `dockerfile: auth/Dockerfile`.

FROM golang:1.25-alpine AS build
WORKDIR /src

# Dependency layer
COPY auth/go.mod auth/go.sum ./
RUN go mod download

COPY auth/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/skysend-auth .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata && \
    mkdir -p /data

COPY --from=build /out/skysend-auth /usr/local/bin/skysend-auth

ENV AUTH_LISTEN=:8080 \
    AUTH_DB=/data/auth.db

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/skysend-auth"]
