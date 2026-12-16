FROM golang:1.25 AS build
ARG GIT_SHA=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/senaa07/warden/firewall/internal/version.Version=${GIT_SHA}" \
    -o /out/firewall ./cmd/firewall \
 && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/senaa07/warden/firewall/internal/version.Version=${GIT_SHA}" \
    -o /out/sandboxmgr ./cmd/sandboxmgr

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/firewall /firewall
COPY --from=build /out/sandboxmgr /sandboxmgr
EXPOSE 8080 9090
ENTRYPOINT ["/firewall"]
