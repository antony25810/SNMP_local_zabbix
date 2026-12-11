# Monitor de Red Empresarial GNS3 + Zabbix NMS + Cliente SNMPv2c Nativo en Python

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20External%20(Stdlib%20Only)-22c55e)
![Protocol](https://img.shields.io/badge/SNMPv2c-ASN.1%20BER%20%7C%20CDP%20%7C%20OSPF%20%7C%20ARP-0f172a)
![NMS](https://img.shields.io/badge/NMS-Zabbix%20%2B%20Tkinter-d97706)

Sistema integral de diseño, automatización y monitoreo en tiempo real para una topología empresarial multi-subred simulada en **GNS3** (4 routers Cisco `c7200` con OSPF/NAT/DHCP, 3 switches multicapa `c3745` con módulo `NM-16ESW` y clientes `VPCS`), supervisada en paralelo mediante **Zabbix NMS** (VM Ubuntu) y una aplicación de escritorio en **Python + Tkinter** con motor **SNMPv2c ASN.1 BER implementado desde cero sin librerías de terceros**.

---

## Arquitectura y Topología del Sistema

### 1. Topología Lógica de Red y Puente Windows–VirtualBox–GNS3
![Topología de Red Empresarial Simulada en GNS3](docs/topologia_red.png)

### 2. Flujo de Comunicación Extremo a Extremo
![Flujo de Comunicación entre GNS3, Zabbix NMS, Monitor Python/Tkinter y Alertas SMTP](docs/arquitectura_monitoreo.png)

---

## Demostración en Video (`shutdown` → Enlace en Falla → Alerta en Gmail)

> **Video completo de validación en laboratorio real:** [`assets/Demostracion.mp4`](assets/Demostracion.mp4)

En el video se observa el ciclo completo de detección ante fallas en vivo:
1. Estado saludable inicial con los 7 equipos Cisco (`R1`, `R2`, `R3`, `R_ISP`, `SW1`, `SW2`, `SW3`), `Zabbix-VM` y estaciones DHCP descubiertas por ARP.
2. Ejecución de `shutdown` en la interfaz troncal de un router en GNS3.
3. Detección visual en `< 5 s` en el lienzo interactivo de `monitor_red.py` (enlace en falla `[FALLA]`, cambio de estado en inspector `IF-MIB` y registro en log).
4. Despacho asíncrono de notificación vía **Gmail SMTP SSL (puerto 465)** con recepción inmediata en la bandeja de entrada, seguido de `no shutdown` y correo de recuperación.

---

## Pruébalo en 3 Segundos (Modo `--demo` sin Montar el Laboratorio)

Cualquier evaluador o reclutador puede ejecutar la interfaz gráfica en su laptop sin necesidad de instalar GNS3, VirtualBox ni Cisco IOS:

```bash
git clone https://github.com/antony25810/SNMP_local_zabbix.git
cd SNMP_local_zabbix
python src/monitor_red.py --demo
```

**¿Qué hace `--demo`?**
- Inyecta respuestas **SNMPv2c / IF-MIB / CISCO-CDP-MIB / ARP / ICMP** simuladas en tiempo real para los 7 dispositivos de red y 4 hosts finales (`PC-10.10`, `PC-10.11`, `PC-20.10` y `Zabbix-VM`).
- A los **10 segundos**, dispara automáticamente una caída ficticia (`shutdown` en `R1 [Fa1/0]` + pérdida ICMP de `PC-10.11`), permitiendo observar el cambio de color en el mapa, las tablas del inspector lateral, la detección por flanco en el log y el despacho simulado de alertas SMTP (además incluye el botón **`Inyectar falla` / `Restaurar red`** para probar recuperaciones al instante).

---

## Retos Técnicos Resueltos

1. **Limitación de `ubridge`/Npcap con `KM-TEST Loopback` en Windows 10/11**
   - *Problema:* Al enlazar el nodo Cloud de GNS3 a un adaptador `KM-TEST Loopback` en Windows 10/11, las solicitudes ARP enviadas desde el host no atravesaban hacia el switch `SW3` (`show mac-address-table` vacío en `Fa1/1`) y las capturas de Wireshark sobre el enlace mostraban tráfico L2 completamente vacío por incompatibilidad de inyección de tramas entre `ubridge`/Dynamips y Npcap sobre adaptadores loopback.
   - *Solución:* Se eliminó la dependencia del nodo Cloud y de Npcap convirtiendo la VM Ubuntu (`Zabbix-NMS-1`) en un puente de doble NIC en VirtualBox.

2. **Puente Host-Only con `ip_forward` + `MASQUERADE` en Ubuntu y Mitigación de Colisiones Wi-Fi**
   - *Problema:* Windows necesitaba alcanzar las 9 subredes internas de GNS3 sin añadir rutas estáticas hacia `192.168.56.0/24` en todos los routers Cisco, y además la red Wi-Fi local colisionaba con los segmentos `.40.0/24` y `10.255.0.0/24`.
   - *Solución:* Se habilitó un segundo adaptador Host-Only en Ubuntu (`enp0s8: 192.168.56.10/24`) junto a `enp0s3` (`192.168.40.10/24`), activando `net.ipv4.ip_forward=1` persistente (`99-gns3.conf`) y traducción NAT saliente `iptables -t nat -A POSTROUTING -o enp0s3 -j MASQUERADE` (`setup_nat.sh`), más rutas estáticas en Windows (`windows_routes.ps1`). El tráfico SNMP se dirigió a las IPs LAN sin colisión y el monitoreo ICMP de `Zabbix-VM` se resolvió mediante `PING_IP_OVERRIDES` (`192.168.40.10` → `192.168.56.10`).

3. **Manejo de Timeouts UDP con Reintentos, Correlación `request-id` y Concurrencia Acotada**
   - *Problema:* Al sondear simultáneamente múltiples routers emulados en Dynamips a través del puente NAT, ráfagas concurrentes provocaban picos de CPU y pérdida esporádica de datagramas UDP 161.
   - *Solución:* Se implementó un cliente SNMPv2c nativo sobre ASN.1 BER (`SNMPv2Client`) con concurrencia acotada a `ThreadPoolExecutor(max_workers=3)`, correlación estricta por `request-id` aleatorio de 31 bits para descartar respuestas atrasadas, y política diferenciada de `timeout` + reintentos (`timeout=3.0s, retries=2` en `GetRequest` y `timeout=2.5s, retries=1` en `GetNextRequest`).

---

## Estructura del Repositorio

```text
SNMP_local_zabbix/
├── src/
│   └── monitor_red.py          # App Tkinter + motor SNMPv2c ASN.1 BER + modo --demo
├── tests/
│   └── test_snmp_codec.py      # Pruebas unitarias de codificación/decodificación BER
├── configs/
│   ├── cisco/                  # R1.cfg, R2.cfg, R3.cfg, R_ISP.cfg, SW1-3.cfg (texto plano)
│   └── bridge/                 # 99-gns3.conf, setup_nat.sh, windows_routes.ps1
├── docs/
│   ├── topologia_red.png       # Diagrama lógico de red
│   ├── arquitectura_monitoreo.png
│   ├── Reporte_Tecnico.pdf     # Reporte técnico completo (con capturas y sin credenciales)
│   └── Manual_de_Usuario.pdf   # Guía operativa paso a paso
├── assets/
│   └── Demostracion.mp4        # Video de prueba: shutdown -> enlace rojo -> correo en Gmail
├── config.example.json         # Plantilla pública de topología y alertas (sin secretos)
├── .gitignore
└── README.md
```

---

## Configuración para Entorno Real (GNS3 + VirtualBox)

1. **Crear archivo local de configuración** (ignorado automáticamente por Git en `.gitignore`):
   ```bash
   cp config.example.json config.json
   ```
   Edita `config.json` con tu correo emisor, tu [Contraseña de Aplicación de Google](https://myaccount.google.com/apppasswords) y el destinatario en `ALERT_CONFIG` (`"email_enabled": true`).
2. **Aplicar configuraciones Cisco IOS** en GNS3 desde [`configs/cisco/`](configs/cisco/).
3. **Configurar el puente Host-Only**:
   - En la VM Ubuntu (`Zabbix-NMS-1`): ejecutar [`configs/bridge/setup_nat.sh`](configs/bridge/setup_nat.sh).
   - En Windows (PowerShell como Administrador): ejecutar [`configs/bridge/windows_routes.ps1`](configs/bridge/windows_routes.ps1).
4. **Ejecutar el monitor**:
   ```bash
   python src/monitor_red.py
   ```

---

## Pruebas Unitarias (ASN.1 BER Codec)

Validación de `_encode_oid` (incluyendo sub-identificadores multi-byte base-128), `_decode_tlv` (longitudes cortas y extendidas), `_decode_value` (`INTEGER`, `OCTET STRING`, `NULL`, `OID`, `IpAddress`, `TimeTicks`, `Counter32/64`), `format_uptime` y tramas reales SNMPv2c `GetResponse` en hexadecimal:

```bash
python -m unittest discover -s tests -v
```

---

## Documentación Complementaria

- [Reporte Técnico Completo (PDF)](docs/Reporte_Tecnico.pdf)
- [Manual de Usuario y Guía de Operación (PDF)](docs/Manual_de_Usuario.pdf)
