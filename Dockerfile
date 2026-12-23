FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server
# The one-off Postgres-to-MongoDB migration ships in the image, so it can run as a Job
# next to the database it reads. The entrypoint stays the server.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/migrate-postgres-to-mongo ./cmd/migrate-postgres-to-mongo

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 app
USER app
COPY --from=build /out/server /usr/local/bin/server
COPY --from=build /out/migrate-postgres-to-mongo /usr/local/bin/migrate-postgres-to-mongo
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://localhost:8080/health || exit 1
ENTRYPOINT ["/usr/local/bin/server"]
