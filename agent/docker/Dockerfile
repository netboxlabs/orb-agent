ARG PKTVISOR_TAG=develop-alpine
ARG OTEL_TAG=develop
ARG GO_VERSION=1.27.5

########################################################################
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS builder

RUN apt-get update && apt-get install --yes git make

WORKDIR /src/orb-agent

COPY . .

ARG TARGETOS TARGETARCH

RUN --mount=target=. \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    GOOS=$TARGETOS GOARCH=$TARGETARCH EXTRA_LDFLAGS="-s -w" BUILD_DIR=/build make agent_bin

########################################################################
FROM netboxlabs/opentelemetry-infinity:${OTEL_TAG} AS otlpinf

########################################################################
# network-discovery is built from in-repo source (orb-discovery/network-discovery)
# rather than a published image, so the binary tracks the current Go stdlib and
# pinned deps — no :latest staleness in scans. Reuses the backend's own build
# pattern (CGO_ENABLED=0, -trimpath, -ldflags="-s -w").
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS network-discovery

WORKDIR /src/network-discovery

COPY orb-discovery/network-discovery/ .

ARG TARGETOS TARGETARCH
# Stamp the backend version: its version package go:embeds version/BUILD_*.txt.
ARG NETWORK_DISCOVERY_VERSION=0.0.0
ARG BUILD_COMMIT=unknown

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    echo "${NETWORK_DISCOVERY_VERSION}" > version/BUILD_VERSION.txt && \
    echo "${BUILD_COMMIT}" > version/BUILD_COMMIT.txt && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags="-s -w" -trimpath -o /usr/local/bin/network-discovery ./cmd/main.go

########################################################################
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS snmp-discovery

WORKDIR /src/snmp-discovery

COPY orb-discovery/snmp-discovery/ .

ARG TARGETOS TARGETARCH
# Stamp the backend version: its version package go:embeds version/BUILD_*.txt.
ARG SNMP_DISCOVERY_VERSION=0.0.0
ARG BUILD_COMMIT=unknown

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    echo "${SNMP_DISCOVERY_VERSION}" > version/BUILD_VERSION.txt && \
    echo "${BUILD_COMMIT}" > version/BUILD_COMMIT.txt && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags="-s -w" -trimpath -o /usr/local/bin/snmp-discovery ./cmd/main.go

########################################################################
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS gnmi-discovery

WORKDIR /src/gnmi-discovery

COPY orb-discovery/gnmi-discovery/ .

ARG TARGETOS TARGETARCH
# Stamp the backend version: its version package go:embeds version/BUILD_*.txt.
ARG GNMI_DISCOVERY_VERSION=0.0.0
ARG BUILD_COMMIT=unknown

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    echo "${GNMI_DISCOVERY_VERSION}" > version/BUILD_VERSION.txt && \
    echo "${BUILD_COMMIT}" > version/BUILD_COMMIT.txt && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags="-s -w" -trimpath -o /usr/local/bin/gnmi-discovery ./cmd/main.go

########################################################################
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS snmp-telemetry

WORKDIR /src/snmp-telemetry

COPY orb-telemetry/snmp-telemetry/ .

ARG TARGETOS TARGETARCH
# Stamp the backend version: its version package go:embeds version/BUILD_*.txt.
ARG SNMP_TELEMETRY_VERSION=0.0.0
ARG BUILD_COMMIT=unknown

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    echo "${SNMP_TELEMETRY_VERSION}" > version/BUILD_VERSION.txt && \
    echo "${BUILD_COMMIT}" > version/BUILD_COMMIT.txt && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags="-s -w" -trimpath -o /usr/local/bin/snmp-telemetry ./cmd/main.go

########################################################################
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS gnmi-telemetry

WORKDIR /src/gnmi-telemetry

COPY orb-telemetry/gnmi-telemetry/ .

ARG TARGETOS TARGETARCH
# Stamp the backend version: its version package go:embeds version/BUILD_*.txt.
ARG GNMI_TELEMETRY_VERSION=0.0.0
ARG BUILD_COMMIT=unknown

RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg \
    echo "${GNMI_TELEMETRY_VERSION}" > version/BUILD_VERSION.txt && \
    echo "${BUILD_COMMIT}" > version/BUILD_COMMIT.txt && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags="-s -w" -trimpath -o /usr/local/bin/gnmi-telemetry ./cmd/main.go

########################################################################
FROM netboxlabs/pktvisor:${PKTVISOR_TAG} AS pktvisor

########################################################################
FROM python:3.14-alpine AS python-builder

# Install the Python backends from in-repo source. Console scripts
# device-discovery and orb-worker land in the final stage's /usr/local/bin.
# Stamp backend versions into version.py (the release pipeline does this via sed;
# mirror it so the from-source build reports real versions, not 0.0.0).
ARG DEVICE_DISCOVERY_VERSION=0.0.0
ARG WORKER_VERSION=0.0.0
ARG BUILD_COMMIT=unknown
ARG BUILD_TRACK=dev

COPY orb-discovery/device-discovery/ /src/device-discovery/
COPY orb-discovery/worker/ /src/worker/
COPY agent/docker/stamp_version.py /tmp/stamp_version.py
RUN BUILD_COMMIT="${BUILD_COMMIT}" BUILD_TRACK="${BUILD_TRACK}" \
      python /tmp/stamp_version.py "${DEVICE_DISCOVERY_VERSION}" /src/device-discovery/device_discovery/version.py && \
    BUILD_COMMIT="${BUILD_COMMIT}" BUILD_TRACK="${BUILD_TRACK}" \
      python /tmp/stamp_version.py "${WORKER_VERSION}" /src/worker/worker/version.py
# Install the packages under /install, apart from this stage's Python and pip,
# so the final stage copies application code and console scripts only. This
# stage's Python names /install/lib/pythonX.Y and the scripts' interpreter, so
# both stages' FROM must name the same Python. Copying pip across stages would
# merge it file by file over the final stage's own pip: two versions with
# different module layouts make a broken install (pip3 dies with ImportError
# on every invocation).
RUN pip3 install --no-cache-dir --no-warn-script-location --prefix=/install \
      /src/device-discovery /src/worker

########################################################################
# Stage name is referenced by no-cache-filters in the build workflows so
# the apk upgrade layer below is never served from a stale build cache.
FROM python:3.14-alpine AS final

ENV TZ=UTC

# apk upgrade pulls the latest patched versions of base/transitive packages
# (e.g. libssh2, brought in by nmap) so image scans stay clean without
# per-package version pins.
RUN apk upgrade --no-cache && \
    apk add --no-cache \
        bash \
        ca-certificates \
        git \
        gzip \
        nmap \
        openssh-client \
        tini \
        tzdata && \
    cp /usr/share/zoneinfo/UTC /etc/localtime && \
    echo "UTC" > /etc/timezone && \
    update-ca-certificates

RUN mkdir -p /opt/orb /opt/orb/files /opt/orb/pip-cache /usr/local/share/orb-agent

ENV PATH=/opt/orb/files:$PATH
ENV PIP_CACHE_DIR=/opt/orb/pip-cache
ENV DEFAULT_CONFIG_PATH=/usr/local/share/orb-agent/default_config.yaml
# orb-worker loads delivered bundles from here. It must match the agent's default
# files root (defaultRoot in agent/filesmgr/filesmgr.go): change both together.
ENV BUNDLES_ROOT_PATH=/opt/orb/files

# The runtime pip: used by the entrypoint's INSTALL_DRIVERS_PATH and
# INSTALL_WORKERS_PATH features and what image scans see. Pinned to a recent release with fewer vulnerabilities;
# pip's self-upgrade cleanly removes the base image's copy first.
RUN python -m pip install --upgrade --no-cache-dir pip==26.3 && \
    rm -rf /usr/local/lib/python3.*/ensurepip/_bundled/pip-*.whl

# The application packages and their console scripts, merged into /usr/local
# (lib/pythonX.Y/site-packages and bin). Running the scripts fails the build if
# the stages' Pythons differ, which would leave the packages where this stage's
# Python does not look; PYTHONDONTWRITEBYTECODE keeps the run from adding
# bytecode to the image.
COPY --from=python-builder /install /usr/local
RUN { PYTHONDONTWRITEBYTECODE=1 device-discovery -V >/dev/null && \
      PYTHONDONTWRITEBYTECODE=1 orb-worker -V >/dev/null; } || \
    { echo "the Python backends do not start: do both stages' FROM name the same Python?" >&2; exit 1; }

# Copy binaries from other stages
COPY --from=pktvisor /usr/local/sbin/pktvisord /usr/local/bin/pktvisord
COPY --from=pktvisor /geo-db /geo-db
COPY --from=pktvisor /iana /iana

COPY --from=otlpinf /exe /usr/local/bin/otlpinf

COPY --from=network-discovery /usr/local/bin/network-discovery /usr/local/bin/network-discovery

COPY --from=snmp-discovery /usr/local/bin/snmp-discovery /usr/local/bin/snmp-discovery

COPY --from=gnmi-discovery /usr/local/bin/gnmi-discovery /usr/local/bin/gnmi-discovery

COPY --from=snmp-telemetry /usr/local/bin/snmp-telemetry /usr/local/bin/snmp-telemetry

COPY --from=gnmi-telemetry /usr/local/bin/gnmi-telemetry /usr/local/bin/gnmi-telemetry

COPY --from=builder /build/orb-agent /usr/local/bin/orb-agent
COPY --from=builder /src/orb-agent/agent/docker/orb-agent-entry.sh /usr/local/bin/orb-agent-entry.sh
COPY --from=builder /src/orb-agent/agent/docker/default_config.yaml /usr/local/share/orb-agent/default_config.yaml

ENTRYPOINT [ "/sbin/tini", "--", "/usr/local/bin/orb-agent-entry.sh" ]
