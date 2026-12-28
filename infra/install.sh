#!/bin/sh
# LMS tek sunucu kurulumu. Kullanım: ./install.sh <konsol adresi> <agent adresi> <yönetici e-postası>
# Örnek: ./install.sh lms.kurum.local agent.kurum.local admin@kurum.local
# Dil / language: LMS_LANG=tr | en  (LMS_LANG=en ./install.sh lms.example.com agent.example.com admin@example.com)
# Yeniden çalıştırmak güvenlidir: var olan anahtarlara ve .env dosyasına dokunmaz, imajı yeniler.
set -eu
cd "$(dirname "$0")"
[ -f .env ] && LMS_LANG=$(sed -n 's/^LMS_LANG=//p' .env)
[ -n "${LMS_LANG:-}" ] || case "${LANG:-}" in tr*) LMS_LANG=tr ;; *) LMS_LANG=en ;; esac
case "$LMS_LANG" in tr | en) ;; *) echo "LMS_LANG: tr | en" >&2; exit 1 ;; esac
t() { if [ "$LMS_LANG" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
fail() { echo "$(t hata error): $*" >&2; exit 1; }

docker compose version >/dev/null 2>&1 || fail "$(t "Docker ve Compose eklentisi gerekli" "Docker with the Compose plugin is required") (https://docs.docker.com/engine/install/)"
if [ ! -f .env ]; then
  [ $# -eq 3 ] || fail "$(t "ilk kurulumda üç bilgi gerekli: ./install.sh <konsol adresi> <agent adresi> <yönetici e-postası>" "the first install needs three values: ./install.sh <console host> <agent host> <admin email>")"
fi
if [ "$(uname)" = Linux ]; then
  mem=$(awk '/MemTotal/ {print int($2/1048576)}' /proc/meminfo)
  [ "$mem" -ge 11 ] || echo "$(t "uyarı: ${mem} GB bellek var, en az 12 GB önerilir" "warning: ${mem} GB of memory found, at least 12 GB is recommended")"
  if [ "$(cat /proc/sys/vm/max_map_count)" -lt 262144 ]; then
    fail "$(t "OpenSearch için önce şunu çalıştırın" "OpenSearch needs this first"): sudo sysctl -w vm.max_map_count=262144 && echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-lms.conf"
  fi
fi

echo "1/4 $(t "İmaj hazırlanıyor" "Building the image")"
docker build -q -t lms:latest .. >/dev/null

umask 077
mkdir -p secrets data/uploads data/recordings
if [ ! -f secrets/ca.pem ]; then
  echo "2/4 $(t "Anahtarlar üretiliyor" "Generating keys")"
  docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/secrets:/out" -e CONSOLE_HOSTS="$1" -e AGENT_HOSTS="$2" lms:latest init /out
else
  echo "2/4 $(t "Var olan anahtarlar kullanılıyor" "Using the existing keys")"
fi
if [ ! -f .env ]; then
  pw=$(LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' </dev/urandom 2>/dev/null | head -c 20)
  sed -e "s|^CONSOLE_HOST=.*|CONSOLE_HOST=$1|" -e "s|^AGENT_HOST=.*|AGENT_HOST=$2|" -e "s|^BOOTSTRAP_ADMIN_EMAIL=.*|BOOTSTRAP_ADMIN_EMAIL=$3|" \
    -e "s|^BOOTSTRAP_ADMIN_PASSWORD=.*|BOOTSTRAP_ADMIN_PASSWORD=$pw|" -e "s|^LMS_LANG=.*|LMS_LANG=$LMS_LANG|" -e "s|^LMS_UID=.*|LMS_UID=$(id -u)|" -e "s|^LMS_GID=.*|LMS_GID=$(id -g)|" \
    -e "s|^KAFKA_CLUSTER_ID=.*|$(grep '^KAFKA_CLUSTER_ID=' secrets/infra.env)|" .env.example >.env
fi

echo "3/4 $(t "Servisler başlatılıyor (ilk açılış birkaç dakika sürebilir)" "Starting services (the first start can take a few minutes)")"
docker compose up -d --remove-orphans --wait --wait-timeout 600 || { docker compose ps; fail "$(t "bazı servisler hazır olmadı; ayrıntı: docker compose logs <servis>" "some services are not ready; see: docker compose logs <service>")"; }

host=$(sed -n 's/^CONSOLE_HOST=//p' .env); port=$(sed -n 's/^CONSOLE_PORT=//p' .env)
echo "4/4 $(t "Hazır" "Ready")"
echo "$(t "Konsol:   " "Console:  ") https://$host$([ "$port" = 443 ] || echo ":$port")"
echo "$(t "Yönetici: " "Admin:    ") $(sed -n 's/^BOOTSTRAP_ADMIN_EMAIL=//p' .env)"
echo "$(t "Parola:    infra/.env dosyasındaki BOOTSTRAP_ADMIN_PASSWORD satırında" "Password:  the BOOTSTRAP_ADMIN_PASSWORD line in infra/.env")"
echo "$(t "Tarayıcı uyarısını kaldırmak için infra/secrets/ca.pem dosyasını bilgisayarlara güvenilen kök sertifika olarak ekleyin." "To remove the browser warning, add infra/secrets/ca.pem to your computers as a trusted root certificate.")"
echo "$(t "infra/secrets klasörünün yedeğini güvenli bir yerde saklayın; kaybolursa kasa parolaları ve cihaz kayıtları kurtarılamaz." "Keep a backup of infra/secrets somewhere safe. If it is lost, vault passwords and device enrolments cannot be recovered.")"
