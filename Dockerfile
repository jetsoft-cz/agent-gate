# agent-gate as a container (docs/deploy.md): plain HTTP on 8080 behind a
# TLS-terminating platform or reverse proxy, state and audit in /data.
# Not verified on a real registry or platform from this repository's CI.

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The release workflow passes the version (vX.Y.Z); a local build reports "dev".
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/agent-gate ./cmd/agent-gate
# the volume's mount point, owned by the unprivileged user of the final image
RUN mkdir -p /out/data

# distroless/static: CA certificates, no shell, no package manager; "nonroot" is uid 65532.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/agent-gate /usr/local/bin/agent-gate
COPY --from=build --chown=65532:65532 /out/data /data

# Defaults for a container: plain HTTP (TLS ends in front of the gate), state and
# audit in the volume. Set at run time: AGENT_GATE_URL (the public https URL),
# AGENT_GATE_ENTRA_TENANT_ID, AGENT_GATE_ENTRA_CLIENT_ID, AGENT_GATE_MCP_CLIENT_IDS,
# AGENT_GATE_TRUSTED_PROXY_HOPS, and the configuration file (AGENT_GATE_CONFIG,
# default /etc/agent-gate/agent-gate.toml – mount it).
ENV AGENT_GATE_TLS=off \
    AGENT_GATE_LISTEN=0.0.0.0:8080 \
    AGENT_GATE_STATE_DIR=/data/state \
    AGENT_GATE_AUDIT_DIR=/data/audit

USER 65532:65532
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/agent-gate", "serve"]
