FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server
# The one-off Postgres-to-MongoDB migration ships in the image, so it can run as a Job
# next to the database it reads. The entrypoint stays the server.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/migrate-postgres-to-mongo ./cmd/migrate-postgres-to-mongo

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 app
USER app
COPY --from=build /out/server /usr/local/bin/server
COPY --from=build /out/migrate-postgres-to-mongo /usr/local/bin/migrate-postgres-to-mongo
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://localhost:8080/health || exit 1
ENTRYPOINT ["/usr/local/bin/server"]
