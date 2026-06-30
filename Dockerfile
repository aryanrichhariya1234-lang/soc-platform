FROM golang:1.22-alpine AS builder
WORKDIR /build

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /soc-server ./cmd/server

FROM alpine:3.19
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /soc-server /app/soc-server
RUN mkdir -p /data/reports

EXPOSE 8080
ENTRYPOINT ["/app/soc-server"]
