# syntax=docker/dockerfile:1.7
# Multi-stage build: frontend is built in-image, so a clean tree builds
# without a pre-existing dist/ (which is gitignored).

########################
# Frontend build stage #
########################
FROM node:22-alpine AS frontend-build
WORKDIR /src
# One lockfile: pnpm (packageManager in package.json). NOTE: pnpm-lock.yaml
# must be regenerated after dependency removals or --frozen-lockfile fails;
# see docs/QUICK_START.md.
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm run build

########################
# Backend build stage  #
########################
FROM golang:1.27.2-alpine AS backend-build
ARG GO_BUILD_TAGS=""
ARG VERSION=0.2.0
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN if [ -n "$GO_BUILD_TAGS" ]; then \
      GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -tags "$GO_BUILD_TAGS" \
        -ldflags "-s -w -X main.buildVersion=$VERSION" -o /out/licensing-server ./cmd; \
    else \
      GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
        -ldflags "-s -w -X main.buildVersion=$VERSION" -o /out/licensing-server ./cmd; \
    fi

########################
# Runtime              #
########################
FROM alpine:3.21 AS backend
# sqlite CLI included for operator backup/inspection in-container
# (the binary also has built-in backup/restore commands).
RUN apk add --no-cache ca-certificates wget sqlite \
 && addgroup -S licensing && adduser -S -D -h /home/licensing -s /sbin/nologin -G licensing licensing
WORKDIR /srv
COPY --from=backend-build /out/licensing-server /usr/local/bin/licensing-server
COPY --from=frontend-build /src/dist ./dist
COPY templates ./templates
RUN mkdir -p /data/.licensing /backups /home/licensing/.licensing \
 && chown -R licensing:licensing /srv /data /backups /home/licensing
USER licensing
# Inside the container the server binds all interfaces; exposure is
# controlled by the compose port mapping (loopback by default). For any
# non-loopback host exposure, terminate TLS at a proxy or configure
# LICENSE_SERVER_TLS_CERT/KEY — see docker-compose.yml.
ENV LICENSE_SERVER_HTTP_ADDR=:6601 \
    LICENSE_SERVER_STORAGE=sqlite \
    LICENSE_SERVER_STORAGE_SQLITE_PATH=/data/licensing.db \
    LICENSE_SERVER_WEB_DIST=/srv/dist
EXPOSE 6601
VOLUME ["/data", "/backups"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:6601/health || exit 1
ENTRYPOINT ["licensing-server"]
CMD ["server"]
