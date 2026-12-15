# Builds the fully static Linux binary of the releases, and the container image around it.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS builder

RUN apk add --no-cache ca-certificates-bundle curl gcc libc-dev linux-headers make perl

WORKDIR /builddir
COPY . .

# The version to print; without it, the one in the Changelog.
ARG VERSION=
RUN make static RELEASE_BUILD=TRUE ${VERSION:+GIT_VERSION="$VERSION"} && strip --strip-all sslscan

# A static binary asks for no program interpreter.
RUN ./sslscan --version && if readelf -l sslscan | grep INTERP; then echo "sslscan is not static"; exit 1; fi

RUN mkdir licenses && cp LICENSE licenses/sslscan.txt && cp openssl/LICENSE.txt licenses/OpenSSL.txt && \
    cp zlib/LICENSE licenses/zlib.txt && cp tools/licenses/musl.txt licenses/musl.txt


# The OpenSSL command line tool, as a server for the smoke test.  Only built for the next stage.
FROM builder AS openssl-tool
RUN make openssl-tool RELEASE_BUILD=TRUE


# The files that the release workflow takes out: docker build --target=export --output=type=local,dest=out .
FROM scratch AS export
COPY --from=builder /builddir/sslscan /sslscan
COPY --from=builder /builddir/licenses /licenses
COPY --from=openssl-tool /builddir/openssl/apps/openssl /openssl


# Start with an empty container for our final build.
FROM scratch

LABEL org.opencontainers.image.source="https://github.com/sourcefrenchy/sslscan-pqc" \
      org.opencontainers.image.description="TLS scanner that checks post-quantum readiness" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

COPY --from=builder /builddir/sslscan /sslscan
COPY --from=builder /builddir/licenses /licenses
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Drop root privileges.
USER 65535:65535

ENTRYPOINT ["/sslscan"]
