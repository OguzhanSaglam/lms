# LMS sunucu imajı: bütün servisler ve konsol tek imajdadır, hangi servisin çalışacağını komut belirler (ör. "patch").
FROM node:22-alpine AS console
WORKDIR /src
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console/ ./
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/ ./cmd/lms ./cmd/lms-node

FROM alpine:3.22 AS lms
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 lms
COPY --from=build /out/lms /usr/local/bin/lms
COPY --from=console /src/dist /console
USER 10001
EXPOSE 8080 8443
ENTRYPOINT ["lms"]

# Şube içerik sunucusu: docker build --target lms-node
FROM alpine:3.22 AS lms-node
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 lms && install -d -o lms /var/lib/lms-node
COPY --from=build /out/lms-node /usr/local/bin/lms-node
USER 10001
VOLUME /var/lib/lms-node
EXPOSE 8384
ENTRYPOINT ["lms-node"]

FROM lms
