# Build Stage
FROM golang:1.22-alpine AS builder

WORKDIR /app

# Install git and ca-certificates
RUN apk add --no-core git ca-certificates

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build statically linked binary
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-w -s -X github.com/bhuvan-somisetty/kmra/cmd/kmra.Version=v1.0.0" \
    -o /app/bin/kmra ./cmd/kmra

# Final Stage
FROM alpine:3.19

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /root/

COPY --from=builder /app/bin/kmra /usr/local/bin/kmra

ENTRYPOINT ["kmra"]
CMD ["--help"]
