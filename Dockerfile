# --- build stage ---
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Pure-Go build (modernc.org/sqlite needs no cgo) → static binary.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gatekeeper ./cmd/gatekeeper

# --- runtime stage ---
FROM gcr.io/distroless/static-debian12
COPY --from=build /gatekeeper /gatekeeper
# Static registration page (optional; you may instead host web/ via your reverse proxy).
COPY web /web
# 40051: gRPC plugin endpoint (Tinode connects here). 40052: admin HTTP API.
EXPOSE 40051 40052
VOLUME ["/data"]
ENTRYPOINT ["/gatekeeper"]
CMD ["--db", "/data/gatekeeper.db"]
