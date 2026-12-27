# Build context: the repository root.
#   docker build -f cmd/iap-assertion/Dockerfile -t iap-assertion:local .
#
# Base images are pinned by digest. To change one, resolve the new digest first
# and update the README in the same change.

# Builder: Go 1.26.12 on Debian 12 (bookworm). go.mod requires go 1.26.0.
FROM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# Only the packages iap-assertion imports.
COPY assertion/ assertion/
COPY cmd/iap-assertion/ cmd/iap-assertion/
RUN CGO_ENABLED=0 go build -trimpath -o /out/iap-assertion ./cmd/iap-assertion

# Runtime: distroless static (no shell, no package manager), nonroot tag.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/iap-assertion /iap-assertion
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/iap-assertion"]
