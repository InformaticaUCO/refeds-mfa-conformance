FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /suite ./cmd/refeds-mfa-conformance

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /suite /suite
WORKDIR /data
EXPOSE 8080
ENTRYPOINT ["/suite", "-config", "/data/config.json"]
