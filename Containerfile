# This is a template which is intended to be used with the Makefile in this
# repo.  "PLUGIN" is intentionally not a build-arg because that doesn't
# substitute it in the ENTRYPOINT; envsubst is used instead for that.

FROM scratch
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
ARG TARGETSUFFIX
LABEL org.opencontainers.image.source=https://github.com/openbao/openbao-plugin-${PLUGIN}

COPY artifacts/openbao-plugin-${PLUGIN}-${VERSION}-${TARGETOS}-${TARGETARCH}${TARGETSUFFIX} openbao-plugin-${PLUGIN}

ENTRYPOINT ["/openbao-plugin-${PLUGIN}"]
