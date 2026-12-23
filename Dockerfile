# Go 版 media-relay · 容器镜像
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -o /out/media-relay ./cmd/relay

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /out/media-relay /app/media-relay
# 数据文件（data.json + admin-password.txt + relay-api-key.txt）落 /data
ENV BIND=0.0.0.0 \
    ADMIN_PORT=8600 \
    RELAY_PORT=8601 \
    DATA_FILE=/data/data.json
VOLUME ["/data"]
EXPOSE 8600 8601
ENTRYPOINT ["/app/media-relay"]
