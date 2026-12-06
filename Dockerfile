ARG GO_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
FROM ${GO_IMAGE} AS build
ARG UPSTREAM_SHA
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN apk add --no-cache ca-certificates curl git patch
WORKDIR /src
RUN test "${#UPSTREAM_SHA}" = 40 && \
    case "$UPSTREAM_SHA" in *[!0-9a-f]*) exit 1 ;; esac && \
    curl --fail --silent --show-error --location \
      "https://codeload.github.com/smallstep/certificates/tar.gz/$UPSTREAM_SHA" \
      --output /tmp/source.tar.gz && \
    tar --extract --gzip --file /tmp/source.tar.gz --strip-components=1 && \
    rm --force /tmp/source.tar.gz
COPY patches/ /patches/
RUN patch --strip=1 --fuzz=0 --input=/patches/mldsa87.patch
RUN go mod download && \
    go build -p=2 -buildvcs=false -trimpath \
      -ldflags "-X main.Version=mldsa87-$UPSTREAM_SHA -X main.BuildTime=ci" \
      -o /out/step-ca ./cmd/step-ca

FROM scratch
ARG UPSTREAM_SHA
ARG BUILDER_SHA
LABEL org.opencontainers.image.title="step-ca ML-DSA-87" \
      org.opencontainers.image.source="https://github.com/erickguan/step-ca-mldsa" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.revision="$BUILDER_SHA" \
      io.step-ca-mldsa.upstream-revision="$UPSTREAM_SHA"
COPY --from=build /out/step-ca /usr/local/bin/step-ca
COPY --from=build /src/LICENSE /licenses/step-ca/LICENSE
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 1000:1000
WORKDIR /home/step
ENV HOME=/home/step STEPPATH=/home/step USER=step
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/step-ca"]
CMD ["/home/step/config/ca.json", "--password-file", "/home/step/secrets/intermediate.password"]
