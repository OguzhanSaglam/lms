#!/bin/sh
# Agent'ı bütün platformlar için derler ve güncelleme anahtarıyla imzalar. Kullanım: ./build-agents.sh <sürüm> [çıktı klasörü]
# Gereken: Go 1.26 ve infra/secrets (install.sh ya da "lms init" ile üretilir)
set -eu
[ $# -ge 1 ] || { echo "kullanım: ./build-agents.sh <sürüm> [çıktı klasörü]" >&2; exit 1; }
cd "$(dirname "$0")/.."
version=$1 out=${2:-dist/agents} keys=${LMS_SECRETS:-infra/secrets}
pub=$(cat "$keys/update-pub.b64")
mkdir -p "$out"
for t in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do
  os=${t%/*} arch=${t#*/} ext=
  [ "$os" = windows ] && ext=.exe
  f=$out/lms-agent-$os-$arch$ext
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X github.com/kurum/lms/internal/agent.Version=$version -X github.com/kurum/lms/internal/agent.UpdateKey=$pub" -o "$f" ./cmd/lms-agent
  go run ./cmd/lms sign-agent "$keys/update-key.pem" "$f" "$version" "$t" >"$f.sig"
  echo "$f"
done
cp "$keys/ca.pem" "$out/ca.pem"
echo "Konsolda Yazılım > Paket yükle > LMS Agent sürümü ile dosyayı ve yanındaki .sig içeriğini yükleyin."
