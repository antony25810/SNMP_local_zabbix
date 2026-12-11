#!/usr/bin/env bash
# =====================================================================
# VM UBUNTU (Zabbix-NMS-1) — Enrutamiento, NAT MASQUERADE y Persistencia
# =====================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYSCTL_SRC="${SCRIPT_DIR}/99-gns3.conf"
SYSCTL_DST="/etc/sysctl.d/99-gns3.conf"
OUT_IFACE="${1:-enp0s3}"

echo "[1/4] Habilitando reenvío IPv4 en tiempo real y persistente..."
sudo sysctl -w net.ipv4.ip_forward=1
if [[ -f "${SYSCTL_SRC}" ]]; then
    sudo cp "${SYSCTL_SRC}" "${SYSCTL_DST}"
else
    echo "net.ipv4.ip_forward=1" | sudo tee "${SYSCTL_DST}" >/dev/null
fi
sudo sysctl --system >/dev/null

echo "[2/4] Configurando NAT MASQUERADE saliente por ${OUT_IFACE}..."
if ! sudo iptables -t nat -C POSTROUTING -o "${OUT_IFACE}" -j MASQUERADE 2>/dev/null; then
    sudo iptables -t nat -A POSTROUTING -o "${OUT_IFACE}" -j MASQUERADE
fi

echo "[3/4] Registrando persistencia @reboot en crontab de root..."
CRON_LINE="@reboot /sbin/iptables -t nat -A POSTROUTING -o ${OUT_IFACE} -j MASQUERADE"
EXISTING_CRON="$(sudo crontab -l 2>/dev/null || true)"
if ! grep -Fq "${CRON_LINE}" <<< "${EXISTING_CRON}"; then
    (printf "%s\n%s\n" "${EXISTING_CRON}" "${CRON_LINE}" | sed '/^$/d') | sudo crontab -
fi

echo "[4/4] Verificación de interfaces, reenvío y tabla NAT:"
ip -br a
sysctl net.ipv4.ip_forward
sudo iptables -t nat -L POSTROUTING -n -v
