# Stage 1: Build Go application
FROM golang:1.24-alpine AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git ca-certificates

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy application source code
COPY . .

# Build statically linked binary
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s -X main.Version=${VERSION}" -o mdsri cmd/main.go

# Stage 2: Clean final runtime image
FROM alpine:3.25

WORKDIR /app

# Add certificates and create non-root user
RUN apk add --no-cache ca-certificates && \
    addgroup -S mdsri && \
    adduser -S mdsri -G mdsri

# Copy compiled binary and required static assets
COPY --from=builder /app/mdsri /app/mdsri
COPY --from=builder /app/configs /app/configs
COPY --from=builder /app/templates /app/templates

# Setup runtime directories with least-privilege ownership
RUN mkdir -p /app/output /app/database /app/reports && \
    chown -R mdsri:mdsri /app

USER mdsri

EXPOSE 9091

ENTRYPOINT ["/app/mdsri"]
CMD ["server", "--port", "9091", "--config", "configs/config.yaml"]
