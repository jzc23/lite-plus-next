ARG DEBIAN_IMAGE=debian:bookworm-slim
ARG GO_IMAGE=golang:1.27-bookworm
ARG GO_BUILDER_PLATFORM=linux/amd64

# -----------------------------------------------------------------------------
# Stage 1: Build React + Vite SPA (Node 18)
# -----------------------------------------------------------------------------
FROM --platform=${GO_BUILDER_PLATFORM} ${GO_IMAGE} AS web-builder

ARG NODE_VERSION=18.20.8
ARG NODE_DIST_URL=https://npmmirror.com/mirrors/node
ARG NPM_REGISTRY=https://registry.npmmirror.com

WORKDIR /src/web

RUN ARCH="$(uname -m)" \
    && case "${ARCH}" in \
         x86_64) NODE_ARCH=x64 ;; \
         aarch64) NODE_ARCH=arm64 ;; \
         *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "${NODE_DIST_URL}/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.gz" \
       | tar -xzf - -C /usr/local --strip-components=1 \
    && node -v && npm -v

COPY web/package.json web/package-lock.json ./
RUN sed -i "s|https://registry.npmjs.org|${NPM_REGISTRY}|g" package-lock.json \
    && npm ci --registry="${NPM_REGISTRY}" --no-audit --no-fund

COPY web/ ./
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 2: Build static Go binaries (lite-panel & lite-ctl)
# -----------------------------------------------------------------------------
FROM --platform=${GO_BUILDER_PLATFORM} ${GO_IMAGE} AS go-builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG GOPROXY=https://goproxy.cn,direct
ARG APP_VERSION=3.0.0
ARG APP_COMMIT=""

WORKDIR /src

ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOPROXY=${GOPROXY}

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY panel/ ./panel/
COPY shared/ ./shared/
COPY agent/ ./agent/

RUN mkdir -p /out \
    && PANEL_LDFLAGS="-s -w -X github.com/lite-plus/lite-plus-next/panel/internal/api.Version=${APP_VERSION} -X github.com/lite-plus/lite-plus-next/panel/internal/api.Commit=${APP_COMMIT} -X github.com/lite-plus/lite-plus-next/shared/buildinfo.Version=${APP_VERSION} -X github.com/lite-plus/lite-plus-next/shared/buildinfo.Commit=${APP_COMMIT}" \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="${PANEL_LDFLAGS}" -o /out/lite-panel ./panel/cmd/lite-panel \
    && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/lite-ctl ./cmd/lite-ctl

# -----------------------------------------------------------------------------
# Stage 3: Minimal non-root runtime image (tzdata built-in + CA certs)
# -----------------------------------------------------------------------------
FROM ${DEBIAN_IMAGE} AS runtime

RUN groupadd --gid 10001 lite \
    && useradd --uid 10001 --gid lite --home-dir /app --shell /usr/sbin/nologin lite \
    && mkdir -p /app/web /data /etc/ssl/certs \
    && chown -R lite:lite /app /data

WORKDIR /app

COPY --from=go-builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=go-builder --chown=lite:lite /out/lite-panel /usr/local/bin/lite-panel
COPY --from=go-builder --chown=lite:lite /out/lite-ctl /usr/local/bin/lite-ctl
COPY --from=web-builder --chown=lite:lite /src/web/dist /app/web

ENV LITE_LISTEN_ADDR=0.0.0.0:8080 \
    LITE_DATA_DIR=/data \
    LITE_STATIC_WEB_DIR=/app/web

VOLUME ["/data"]
EXPOSE 8080

USER lite

# Healthcheck must probe the local listener directly: lite-ctl reads
# LITE_SERVER/LITE_PANEL_URL from the environment, and LITE_PANEL_URL is the
# public panel URL (used for agent install commands), so inheriting it makes
# the probe loop through the public reverse proxy back to this container.
# Note: if overriding LITE_LISTEN_ADDR to a non-8080 port (or setting an
# invalid LITE_CA_CERT), override HEALTHCHECK accordingly.
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["sh", "-c", "LITE_SERVER=http://127.0.0.1:8080 LITE_PANEL_URL=http://127.0.0.1:8080 exec /usr/local/bin/lite-ctl health"]

ENTRYPOINT ["/usr/local/bin/lite-panel"]
