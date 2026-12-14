# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    GOARM=$(echo "${TARGETVARIANT}" | sed 's/v//') \
    go build -trimpath -ldflags="-s -w" -o /out/patch-vault ./cmd/patch-vault

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/patch-vault /usr/local/bin/patch-vault
USER 65532:65532
EXPOSE 3045
ENTRYPOINT ["/usr/local/bin/patch-vault"]
CMD ["serve", "--listen", "0.0.0.0:3045", "--allow-non-loopback", "--data", "/data"]
