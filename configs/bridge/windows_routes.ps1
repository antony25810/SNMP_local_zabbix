# =====================================================================
# COMANDOS EN WINDOWS (PowerShell como Administrador) — Rutas hacia GNS3
# =====================================================================
$ifAlias = "Ethernet 2"
$gwVm = "192.168.56.10"

$redes = @(
    "10.255.0.0/24",
    "10.12.0.0/30",
    "10.13.0.0/30",
    "10.23.0.0/30",
    "192.168.10.0/24",
    "192.168.20.0/24",
    "192.168.30.0/24",
    "192.168.40.0/24",
    "200.10.10.0/24"
)

foreach ($red in $redes) {
    Remove-NetRoute -DestinationPrefix $red -Confirm:$false -ErrorAction SilentlyContinue
    New-NetRoute -DestinationPrefix $red -InterfaceAlias $ifAlias -NextHop $gwVm -RouteMetric 1
}

# Comprobación de enrutamiento efectivo y conectividad ICMP desde Windows
Find-NetRoute -RemoteIPAddress 192.168.10.1 | Select-Object InterfaceAlias, NextHop, DestinationPrefix
ping -n 2 192.168.56.10
ping -n 2 192.168.10.1
ping -n 2 192.168.20.1
ping -n 2 192.168.30.1
ping -n 2 200.10.10.1
