#!/bin/bash
# Instala (ou atualiza) o coletor do Duzi Monitoramento num Debian/Ubuntu.
# Uso (o comando completo, com o token, é gerado no Duzi Monitoramento: provedor → Coletor):
#   curl -fsSL https://raw.githubusercontent.com/josianoalves/r7radar-coletor/main/instalar.sh | sudo bash -s -- <TOKEN>
# Para atualizar sem trocar o token:  curl -fsSL https://raw.githubusercontent.com/josianoalves/r7radar-coletor/main/instalar.sh | sudo bash
# Outro endereço de painel: R7RADAR_URL=https://... antes do bash (sudo R7RADAR_URL=... bash -s -- <TOKEN>).
set -euo pipefail
URL="${R7RADAR_URL:-https://provedores.elevavisual.com.br}"
FONTE="https://raw.githubusercontent.com/josianoalves/r7radar-coletor/main"   # código do coletor (este repositório)
NOME=r7radar-coletor
DIR=/opt/$NOME
CONF=/etc/$NOME.json
USUARIO=$NOME
TOKEN="${1:-}"

[ "$(id -u)" = 0 ] || { echo "Rode como root (sudo)."; exit 1; }

# versão antiga (nome "painel-coletor"): para o serviço e aproveita o token
if [ -f /etc/systemd/system/painel-coletor.service ] || [ -f /etc/painel-coletor.json ]; then
  echo "==> Migrando do nome antigo (painel-coletor)"
  systemctl disable --now painel-coletor >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/painel-coletor.service
  if [ -z "$TOKEN" ] && [ ! -f "$CONF" ] && [ -f /etc/painel-coletor.json ]; then
    TOKEN="$(sed -n 's/.*"token": *"\([^"]*\)".*/\1/p' /etc/painel-coletor.json)"
  fi
  rm -f /etc/painel-coletor.json
  [ -d /opt/painel-coletor/node ] && [ ! -d "$DIR/node" ] && mkdir -p "$DIR" && mv /opt/painel-coletor/node "$DIR/node"
  rm -rf /opt/painel-coletor
  userdel painel-coletor >/dev/null 2>&1 || true
  systemctl daemon-reload
fi

if [ -z "$TOKEN" ] && [ ! -f "$CONF" ]; then echo "Falta o token. Gere o comando no Duzi Monitoramento (provedor → 📡 Coletor)."; exit 1; fi
if [ -n "$TOKEN" ] && ! [[ "$TOKEN" =~ ^[a-z0-9-]+\.[A-Za-z0-9_-]{20,}$ ]]; then echo "Token em formato inválido."; exit 1; fi

echo "==> Pacotes (curl, ping, certificados)"
FALTA=""
command -v curl >/dev/null || FALTA="$FALTA curl"
command -v ping >/dev/null || FALTA="$FALTA iputils-ping"
[ -f /etc/ssl/certs/ca-certificates.crt ] || FALTA="$FALTA ca-certificates"
command -v tar >/dev/null || FALTA="$FALTA tar"
if [ -n "$FALTA" ]; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $FALTA; fi

mkdir -p "$DIR"
echo "==> Node.js"
NODE=""
if command -v node >/dev/null && [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 18 ]; then NODE="$(command -v node)"; fi
if [ -z "$NODE" ] && [ -x "$DIR/node/bin/node" ]; then NODE="$DIR/node/bin/node"; fi
if [ -z "$NODE" ]; then
  case "$(uname -m)" in
    x86_64) A=x64 ;; aarch64|arm64) A=arm64 ;; armv7l) A=armv7l ;; *) echo "Arquitetura $(uname -m) não suportada."; exit 1 ;;
  esac
  BASE=https://nodejs.org/dist/latest-v22.x
  LINHA="$(curl -fsSL "$BASE/SHASUMS256.txt" | grep " node-v[0-9.]*-linux-$A.tar.gz$" | head -1 || true)"
  SOMA="${LINHA%% *}"; ARQ="${LINHA##* }"
  [ -n "$ARQ" ] || { echo "Não achei o Node para linux-$A."; exit 1; }
  TMP="$(mktemp -d)"
  curl -fsSL "$BASE/$ARQ" -o "$TMP/node.tar.gz"
  echo "$SOMA  $TMP/node.tar.gz" | sha256sum -c --quiet
  rm -rf "$DIR/node"; mkdir -p "$DIR/node"
  tar -xzf "$TMP/node.tar.gz" -C "$DIR/node" --strip-components=1
  rm -rf "$TMP"
  NODE="$DIR/node/bin/node"
fi
echo "    $("$NODE" -v) em $NODE"

echo "==> Coletor"
curl -fsSL "$FONTE/coletor.js" -o "$DIR/coletor.js.novo"
curl -fsSL "$FONTE/snmp.js" -o "$DIR/snmp.js.novo"
mv "$DIR/coletor.js.novo" "$DIR/coletor.js"; mv "$DIR/snmp.js.novo" "$DIR/snmp.js"
rm -rf "/var/lib/$NOME/codigo" "/var/lib/$NOME/codigo-novo"   # atualização automática antiga: a versão instalada agora é a de $DIR

id "$USUARIO" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$USUARIO"
if [ -n "$TOKEN" ]; then
  ( umask 077; printf '{ "url": "%s", "token": "%s" }\n' "$URL" "$TOKEN" > "$CONF" )
fi
chown "$USUARIO" "$CONF"; chmod 600 "$CONF"

cat > /etc/systemd/system/$NOME.service <<EOF
[Unit]
Description=Duzi Monitoramento - coletor (ping e SNMP)
After=network-online.target
Wants=network-online.target

[Service]
User=$USUARIO
Environment=COLETOR_CONF=$CONF
StateDirectory=$NOME
ExecStart=$NODE $DIR/coletor.js
Restart=always
RestartSec=10
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable $NOME >/dev/null 2>&1
systemctl restart $NOME
sleep 6
echo
journalctl -u $NOME -n 8 --no-pager || true
echo
if systemctl is-active --quiet $NOME; then
  echo "Duzi Monitoramento: coletor instalado e rodando. Ele sobe sozinho com a máquina."
  echo "Ver o log: journalctl -u $NOME -f"
else
  echo "O serviço não ficou ativo. Veja: journalctl -u $NOME -n 50"; exit 1
fi
