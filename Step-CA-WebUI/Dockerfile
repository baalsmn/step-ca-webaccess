# syntax=docker/dockerfile:1
ARG GO_IMAGE=golang:1.26-alpine
# The runtime is the official step CLI image: Alpine + `step` (used to obtain
# and renew the web UI's own certificate) + an unprivileged uid 1000 user.
ARG RUNTIME_IMAGE=smallstep/step-cli:0.30.2

FROM ${GO_IMAGE} AS build
WORKDIR /src
# Git commit, set for published images only (see internal/version).
ARG REVISION=
COPY . .
# Uses ./vendor when present (offline builds: run `go mod vendor` first).
RUN if [ -d vendor ]; then flags=-mod=vendor; else go mod download; flags=; fi \
 && CGO_ENABLED=0 go build $flags -trimpath -ldflags="-s -w -X github.com/baalsmn/step-ca-webaccess/Step-CA-WebUI/internal/version.revision=$REVISION" -o /out/webui ./cmd/webui \
 && mkdir -p /out/data

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/webui /usr/local/bin/webui
COPY --from=build --chown=1000:1000 --chmod=700 /out/data /data
# step-ca's files are owned by uid 1000 in the official step-ca image; run as
# the same uid so the read-only database mount is readable. Override with `user:`.
USER 1000:1000
ENV WEBUI_DATA_DIR=/data WEBUI_PORT=8443 STEPPATH=/data/tls/step
VOLUME ["/data"]
EXPOSE 8443
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=3 CMD ["webui", "healthcheck"]
ENTRYPOINT ["webui"]
CMD ["serve"]
