import argparse
import json
import platform
import random
import smtplib
import socket
import subprocess
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path
from tkinter import ttk

# =============================================================================
# 1. CARGA DE CONFIGURACIÓN EXTERNA Y CONSTANTES OID
# =============================================================================
REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_config_path(config_path=None) -> tuple[Path, bool]:
    """Resuelve la ruta del JSON de configuración (prioriza config.json local)."""
    if config_path:
        explicit = Path(config_path).expanduser().resolve()
        if not explicit.is_file():
            raise FileNotFoundError(f"No se encontró el archivo de configuración: {explicit}")
        return explicit, explicit.name == "config.example.json"

    candidates = [
        (REPO_ROOT / "config.json", False),
        (Path.cwd() / "config.json", False),
        (REPO_ROOT / "config.example.json", True),
        (Path.cwd() / "config.example.json", True),
    ]
    for candidate, is_example in candidates:
        if candidate.is_file():
            return candidate, is_example

    raise FileNotFoundError(
        "No se encontró config.json ni config.example.json. "
        "Copia config.example.json a config.json en la raíz del proyecto."
    )


def load_config(config_path=None) -> tuple[dict, Path, bool]:
    """Carga y normaliza topología, mapeos LAN y alertas desde JSON."""
    resolved, is_example = resolve_config_path(config_path)
    with resolved.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)

    normalized = {
        "DEFAULT_COMMUNITY": raw.get("DEFAULT_COMMUNITY", "public"),
        "DEFAULT_INTERVAL": int(raw.get("DEFAULT_INTERVAL", 5)),
        "DEVICES": raw.get("DEVICES", {}),
        "LAN_PARENTS": raw.get("LAN_PARENTS", {}),
        "KNOWN_HOST_LABELS": raw.get("KNOWN_HOST_LABELS", {}),
        "PING_IP_OVERRIDES": raw.get("PING_IP_OVERRIDES", {}),
        "ALERT_CONFIG": raw.get(
            "ALERT_CONFIG",
            {
                "email_enabled": False,
                "alert_on_recovery": True,
                "gmail_user": "",
                "gmail_app_password": "",
                "email_to": "",
            },
        ),
        "STATIC_LINKS": [tuple(link) for link in raw.get("STATIC_LINKS", []) if len(link) == 4],
    }
    return normalized, resolved, is_example


def apply_loaded_config(config_path=None):
    """Actualiza las variables globales de configuración desde el archivo JSON."""
    global CONFIG_PATH, IS_EXAMPLE_CONFIG, DEFAULT_COMMUNITY, DEFAULT_INTERVAL
    global DEVICES, LAN_PARENTS, KNOWN_HOST_LABELS, PING_IP_OVERRIDES, ALERT_CONFIG, STATIC_LINKS

    cfg, path, is_example = load_config(config_path)
    CONFIG_PATH = path
    IS_EXAMPLE_CONFIG = is_example
    DEFAULT_COMMUNITY = cfg["DEFAULT_COMMUNITY"]
    DEFAULT_INTERVAL = cfg["DEFAULT_INTERVAL"]
    DEVICES = cfg["DEVICES"]
    LAN_PARENTS = cfg["LAN_PARENTS"]
    KNOWN_HOST_LABELS = cfg["KNOWN_HOST_LABELS"]
    PING_IP_OVERRIDES = cfg["PING_IP_OVERRIDES"]
    ALERT_CONFIG = cfg["ALERT_CONFIG"]
    STATIC_LINKS = cfg["STATIC_LINKS"]


CONFIG_PATH = None
IS_EXAMPLE_CONFIG = False
DEFAULT_COMMUNITY = "public"
DEFAULT_INTERVAL = 5
DEVICES = {}
LAN_PARENTS = {}
KNOWN_HOST_LABELS = {}
PING_IP_OVERRIDES = {}
ALERT_CONFIG = {}
STATIC_LINKS = []

apply_loaded_config()

# OIDs estándar (MIB-II + CISCO-CDP-MIB)
OID_SYS_NAME      = "1.3.6.1.2.1.1.5.0"
OID_SYS_UPTIME    = "1.3.6.1.2.1.1.3.0"
OID_IF_DESCR      = "1.3.6.1.2.1.2.2.1.2"
OID_IF_ADMIN      = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER       = "1.3.6.1.2.1.2.2.1.8"
OID_IP_ADDR       = "1.3.6.1.2.1.4.20.1.1"
OID_ARP_MAC       = "1.3.6.1.2.1.4.22.1.2"
OID_CDP_ADDRESS   = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
OID_CDP_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
OID_CDP_PORT      = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"


# =============================================================================
# 2. MOTOR SNMPv2c LIGERO (Puro Python sobre UDP 161, con reintentos)
# =============================================================================
class SNMPv2Client:
    @staticmethod
    def _encode_length(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        length_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(length_bytes)]) + length_bytes

    @classmethod
    def _encode_tlv(cls, tag: int, value: bytes) -> bytes:
        return bytes([tag]) + cls._encode_length(len(value)) + value

    @classmethod
    def _encode_int(cls, v: int) -> bytes:
        if v == 0:
            raw = b"\x00"
        else:
            size = (v.bit_length() + 8) // 8
            raw = v.to_bytes(size, "big", signed=True)
        return cls._encode_tlv(0x02, raw)

    @classmethod
    def _encode_oid(cls, oid_str: str) -> bytes:
        parts = [int(p) for p in oid_str.strip(".").split(".")]
        out = bytearray([40 * parts[0] + parts[1]])
        for sub in parts[2:]:
            if sub == 0:
                out.append(0)
            else:
                chunks = []
                while sub > 0:
                    chunks.append(sub & 0x7F)
                    sub >>= 7
                chunks.reverse()
                for b in chunks[:-1]:
                    out.append(b | 0x80)
                out.append(chunks[-1])
        return cls._encode_tlv(0x06, bytes(out))

    @staticmethod
    def _decode_tlv(data: bytes, offset: int = 0):
        tag = data[offset]
        offset += 1
        first_len = data[offset]
        offset += 1
        if first_len < 0x80:
            length = first_len
        else:
            num_bytes = first_len & 0x7F
            length = int.from_bytes(data[offset:offset + num_bytes], "big")
            offset += num_bytes
        val = data[offset:offset + length]
        return tag, val, offset + length

    @staticmethod
    def _decode_oid(val: bytes) -> str:
        if not val:
            return ""
        first = val[0]
        arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
        curr = 0
        for b in val[1:]:
            curr = (curr << 7) | (b & 0x7F)
            if not (b & 0x80):
                arcs.append(curr)
                curr = 0
        return ".".join(str(a) for a in arcs)

    @classmethod
    def _decode_value(cls, tag: int, val: bytes):
        if tag == 0x02:
            return int.from_bytes(val, "big", signed=True)
        if tag == 0x04:
            return val
        if tag == 0x05:
            return None
        if tag == 0x06:
            return cls._decode_oid(val)
        if tag == 0x40:
            return ".".join(str(b) for b in val)
        if tag in (0x41, 0x42, 0x43, 0x46):
            return int.from_bytes(val, "big", signed=False)
        return None

    @classmethod
    def _request(cls, ip: str, community: str, oids: list, pdu_type: int = 0xA0,
                 timeout: float = 3.0, retries: int = 2):
        req_id = random.randint(1, 2_000_000_000)
        varbinds = b"".join(
            cls._encode_tlv(0x30, cls._encode_oid(oid) + b"\x05\x00")
            for oid in oids
        )
        pdu_body = (
            cls._encode_int(req_id)
            + cls._encode_int(0)
            + cls._encode_int(0)
            + cls._encode_tlv(0x30, varbinds)
        )
        packet = cls._encode_tlv(
            0x30,
            cls._encode_int(1)
            + cls._encode_tlv(0x04, community.encode("utf-8"))
            + cls._encode_tlv(pdu_type, pdu_body),
        )

        last_err = None
        for _ in range(retries + 1):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(timeout)
                    sock.sendto(packet, (ip, 161))
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        resp, _ = sock.recvfrom(65535)
                        _, msg_val, _ = cls._decode_tlv(resp, 0)
                        _, _, pos = cls._decode_tlv(msg_val, 0)
                        _, _, pos = cls._decode_tlv(msg_val, pos)
                        pdu_tag, pdu_val, _ = cls._decode_tlv(msg_val, pos)
                        if pdu_tag != 0xA2:
                            continue

                        _, rid_raw, ppos = cls._decode_tlv(pdu_val, 0)
                        if int.from_bytes(rid_raw, "big", signed=True) != req_id:
                            continue

                        _, err_raw, ppos = cls._decode_tlv(pdu_val, ppos)
                        err_status = int.from_bytes(err_raw, "big", signed=True)
                        _, _, ppos = cls._decode_tlv(pdu_val, ppos)
                        _, vb_list, _ = cls._decode_tlv(pdu_val, ppos)

                        results = []
                        vpos = 0
                        while vpos < len(vb_list):
                            _, vb, vpos = cls._decode_tlv(vb_list, vpos)
                            _, oid_raw, ipos = cls._decode_tlv(vb, 0)
                            val_tag, val_raw, _ = cls._decode_tlv(vb, ipos)
                            results.append((cls._decode_oid(oid_raw), val_tag, cls._decode_value(val_tag, val_raw)))
                        return err_status, results
            except OSError as exc:
                last_err = exc
        raise TimeoutError(f"SNMP timeout ({ip}): {last_err}")

    @classmethod
    def get(cls, ip: str, community: str, oids: list, timeout: float = 3.0, retries: int = 2) -> dict:
        err, rows = cls._request(ip, community, oids, pdu_type=0xA0, timeout=timeout, retries=retries)
        if err != 0:
            return {}
        return {oid: (tag, val) for oid, tag, val in rows if tag not in (0x80, 0x81, 0x82)}

    @classmethod
    def walk(cls, ip: str, community: str, base_oid: str, timeout: float = 2.5,
             retries: int = 1, max_rows: int = 160) -> dict:
        prefix = base_oid.strip(".") + "."
        curr_oid = base_oid.strip(".")
        out = {}
        for _ in range(max_rows):
            try:
                err, rows = cls._request(ip, community, [curr_oid], pdu_type=0xA1,
                                         timeout=timeout, retries=retries)
            except OSError:
                break
            if err != 0 or not rows:
                break
            next_oid, tag, val = rows[0]
            if tag == 0x82 or not next_oid.startswith(prefix) or next_oid == curr_oid:
                break
            out[next_oid[len(prefix):]] = (tag, val)
            curr_oid = next_oid
        return out


# =============================================================================
# 3. AUXILIARES DE FORMATO, SONDEO SNMP, PING Y ALERTAS POR CORREO
# =============================================================================
def decode_text(val) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace").strip("\x00 ")
    return str(val) if val is not None else ""


def decode_cdp_ip(val) -> str:
    if isinstance(val, bytes) and len(val) == 4:
        return ".".join(str(b) for b in val)
    return decode_text(val)


def decode_mac(val) -> str:
    if isinstance(val, bytes) and len(val) == 6:
        return ":".join(f"{b:02x}" for b in val)
    return ""


def format_uptime(ticks) -> str:
    if not isinstance(ticks, int):
        return "-"
    secs = ticks // 100
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    return f"{days}d {hours:02d}:{mins:02d}:{secs:02d}"


def short_port(name: str) -> str:
    for full, abbr in [
        ("FastEthernet", "Fa"),
        ("GigabitEthernet", "Gi"),
        ("Ethernet", "Et"),
        ("Serial", "Se"),
        ("Loopback", "Lo"),
        ("Vlan", "Vl"),
    ]:
        if name.startswith(full):
            return abbr + name[len(full):]
    return name


def ping_host(ip: str, timeout_ms: int = 700) -> bool:
    is_win = platform.system().lower().startswith("win")
    cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if is_win else 0
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
        return res.returncode == 0
    except OSError:
        return False


def find_parent_for_ip(ip: str):
    for prefix, parent in LAN_PARENTS.items():
        if ip.startswith(prefix):
            return parent
    return None


def label_for_host(ip: str) -> str:
    if ip in KNOWN_HOST_LABELS:
        return KNOWN_HOST_LABELS[ip]
    parts = ip.split(".")
    return f"PC-{parts[2]}.{parts[3]}" if len(parts) == 4 else f"PC-{ip}"


def _has_real_smtp_credentials() -> bool:
    user = ALERT_CONFIG.get("gmail_user", "").strip()
    pwd = ALERT_CONFIG.get("gmail_app_password", "").replace(" ", "")
    return bool(user and pwd and user not in ("tu_correo@gmail.com", "tucorreo") and "xxxx" not in pwd)


def _send_email(subject: str, body: str) -> bool:
    user = ALERT_CONFIG["gmail_user"].strip()
    pwd = ALERT_CONFIG["gmail_app_password"].replace(" ", "")
    dest = ALERT_CONFIG["email_to"].strip() or user
    if not _has_real_smtp_credentials():
        raise ValueError("Configura tu correo y contraseña de aplicación en ALERT_CONFIG (config.json).")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = user
    msg["To"] = dest
    msg.set_content(body)
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as smtp:
        smtp.login(user, pwd)
        smtp.send_message(msg)
    return True


def dispatch_alert_async(level: str, message: str, on_status=None, demo_mode: bool = False):
    if level == "INFO":
        return
    if level == "RECUP" and not ALERT_CONFIG.get("alert_on_recovery", True):
        return

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    tag = "ALERTA DE RED" if level == "FALLA" else "RECUPERACION DE RED"
    subject = f"[{tag}] Monitor GNS3"
    body = f"{tag}\nFecha/Hora: {ts}\nDetalle: {message}\n"

    if demo_mode and (not ALERT_CONFIG.get("email_enabled") or not _has_real_smtp_credentials()):
        if on_status:
            on_status(f"[DEMO SMTP] Alerta simulada: {subject} -> {message}")
        return

    if not ALERT_CONFIG.get("email_enabled"):
        return

    def _worker():
        try:
            _send_email(subject, body)
            if on_status:
                on_status(f"Correo enviado a {ALERT_CONFIG['email_to']}.")
        except Exception as exc:
            err_msg = f"Error al enviar correo: {exc}"
            print(f"[ALERTA Email ERROR]: {exc}")
            if on_status:
                on_status(err_msg)

    threading.Thread(target=_worker, daemon=True).start()


def poll_single_device(name: str, cfg: dict, community: str) -> dict:
    ip = cfg["ip"]
    try:
        base = SNMPv2Client.get(ip, community, [OID_SYS_NAME, OID_SYS_UPTIME], timeout=3.0, retries=2)
        if not base:
            return {"name": name, "ip": ip, "reachable": False, "interfaces": {}, "cdp": [], "own_ips": set(), "arp": []}

        sys_name = decode_text(base.get(OID_SYS_NAME, (0, name))[1]) or name
        uptime = format_uptime(base.get(OID_SYS_UPTIME, (0, None))[1])

        descrs = SNMPv2Client.walk(ip, community, OID_IF_DESCR)
        admins = SNMPv2Client.walk(ip, community, OID_IF_ADMIN)
        opers  = SNMPv2Client.walk(ip, community, OID_IF_OPER)

        interfaces = {}
        for idx, (_, raw_descr) in descrs.items():
            if_name = decode_text(raw_descr)
            if not if_name or if_name.startswith(("Null", "VoIP")):
                continue
            interfaces[idx] = {
                "index": idx,
                "name": if_name,
                "short": short_port(if_name),
                "admin": admins.get(idx, (0, 2))[1],
                "oper": opers.get(idx, (0, 2))[1],
            }

        own_ips = {ip}
        for _, (_, addr_val) in SNMPv2Client.walk(ip, community, OID_IP_ADDR).items():
            if isinstance(addr_val, str) and addr_val:
                own_ips.add(addr_val)

        arp_entries = []
        if cfg["type"] == "router":
            for suffix, (_, raw_mac) in SNMPv2Client.walk(ip, community, OID_ARP_MAC).items():
                parts = suffix.split(".")
                mac = decode_mac(raw_mac)
                if len(parts) >= 5 and mac and mac != "00:00:00:00:00:00":
                    host_ip = ".".join(parts[-4:])
                    arp_entries.append({"ip": host_ip, "mac": mac, "source_router": name})

        cdp_ids   = SNMPv2Client.walk(ip, community, OID_CDP_DEVICE_ID)
        cdp_ports = SNMPv2Client.walk(ip, community, OID_CDP_PORT)
        cdp_ips   = SNMPv2Client.walk(ip, community, OID_CDP_ADDRESS)

        cdp_neighbors = []
        for suffix, (_, raw_dev) in cdp_ids.items():
            local_if_idx = suffix.split(".")[0]
            cdp_neighbors.append({
                "local_port": interfaces.get(local_if_idx, {}).get("short", f"if{local_if_idx}"),
                "remote_device": decode_text(raw_dev).split(".")[0].strip(),
                "remote_port": short_port(decode_text(cdp_ports.get(suffix, (0, ""))[1])),
                "remote_ip": decode_cdp_ip(cdp_ips.get(suffix, (0, b""))[1]),
            })

        return {
            "name": name,
            "ip": ip,
            "reachable": True,
            "sys_name": sys_name,
            "uptime": uptime,
            "interfaces": interfaces,
            "cdp": cdp_neighbors,
            "own_ips": own_ips,
            "arp": arp_entries,
        }
    except Exception as exc:
        print(f"[ERROR {name} ({ip})]: {type(exc).__name__}: {exc}")
        return {"name": name, "ip": ip, "reachable": False, "interfaces": {}, "cdp": [], "own_ips": set(), "arp": []}


# =============================================================================
# 4. SIMULADOR DE TELEMETRÍA PARA MODO --demo (Sin laboratorio GNS3/VM)
# =============================================================================
class DemoTelemetrySimulator:
    """Inyecta respuestas SNMPv2c/CDP/ARP/ICMP simuladas y una falla programada."""

    BASE_UPTIME_TICKS = {
        "R_ISP": 154_200,
        "R1": 128_400,
        "R2": 127_900,
        "R3": 129_100,
        "SW1": 125_000,
        "SW2": 124_800,
        "SW3": 124_600,
    }

    OWN_IPS = {
        "R_ISP": {"200.10.10.1"},
        "R1": {"192.168.10.1", "10.12.0.1", "10.13.0.1", "10.255.0.1"},
        "R2": {"192.168.20.1", "10.12.0.2", "10.23.0.1", "10.255.0.2"},
        "R3": {"192.168.30.1", "192.168.40.1", "10.13.0.2", "10.23.0.2", "200.10.10.2", "10.255.0.3"},
        "SW1": {"192.168.10.2"},
        "SW2": {"192.168.20.2"},
        "SW3": {"192.168.30.2"},
    }

    ARP_TABLES = {
        "R1": [
            {"ip": "192.168.10.10", "mac": "00:50:79:66:68:01", "source_router": "R1"},
            {"ip": "192.168.10.11", "mac": "00:50:79:66:68:02", "source_router": "R1"},
        ],
        "R2": [
            {"ip": "192.168.20.10", "mac": "00:50:79:66:68:03", "source_router": "R2"},
        ],
        "R3": [
            {"ip": "192.168.40.10", "mac": "08:00:27:fe:15:14", "source_router": "R3"},
        ],
    }

    def __init__(self):
        self.start_time = time.monotonic()
        self.fault_active = False

    @staticmethod
    def _make_iface(index: str, name: str, admin: int = 1, oper: int = 1) -> dict:
        return {
            "index": index,
            "name": name,
            "short": short_port(name),
            "admin": admin,
            "oper": oper,
        }

    def _build_interfaces(self, name: str) -> dict:
        if name == "R1":
            fa1_state = (2, 2) if self.fault_active else (1, 1)
            rows = [
                self._make_iface("1", "FastEthernet0/0", 1, 1),
                self._make_iface("2", "FastEthernet1/0", *fa1_state),
                self._make_iface("3", "FastEthernet2/0", 1, 1),
                self._make_iface("4", "Loopback0", 1, 1),
            ]
        elif name == "R2":
            fa1_state = (1, 2) if self.fault_active else (1, 1)
            rows = [
                self._make_iface("1", "FastEthernet0/0", 1, 1),
                self._make_iface("2", "FastEthernet1/0", *fa1_state),
                self._make_iface("3", "FastEthernet2/0", 1, 1),
                self._make_iface("4", "Loopback0", 1, 1),
            ]
        elif name == "R3":
            rows = [
                self._make_iface("1", "FastEthernet0/0", 1, 1),
                self._make_iface("2", "FastEthernet1/0", 1, 1),
                self._make_iface("3", "FastEthernet2/0", 1, 1),
                self._make_iface("4", "FastEthernet2/1", 1, 1),
                self._make_iface("5", "FastEthernet3/0", 1, 1),
                self._make_iface("6", "Serial5/0", 2, 2),
                self._make_iface("7", "Loopback0", 1, 1),
            ]
        elif name == "R_ISP":
            rows = [
                self._make_iface("1", "FastEthernet0/0", 1, 1),
                self._make_iface("2", "Loopback0", 1, 1),
            ]
        elif name == "SW1":
            rows = [
                self._make_iface("1", "FastEthernet1/0", 1, 1),
                self._make_iface("2", "FastEthernet1/1", 1, 1),
                self._make_iface("3", "FastEthernet1/2", 1, 1),
                self._make_iface("4", "FastEthernet1/3", 1, 2),
                self._make_iface("5", "FastEthernet1/4", 1, 2),
                self._make_iface("20", "Vlan1", 1, 1),
            ]
        elif name in ("SW2", "SW3"):
            rows = [
                self._make_iface("1", "FastEthernet1/0", 1, 1),
                self._make_iface("2", "FastEthernet1/1", 1, 1 if name == "SW2" else 2),
                self._make_iface("3", "FastEthernet1/2", 1, 2),
                self._make_iface("4", "FastEthernet1/3", 1, 2),
                self._make_iface("20", "Vlan1", 1, 1),
            ]
        else:
            rows = [self._make_iface("1", "FastEthernet0/0", 1, 1)]
        return {r["index"]: r for r in rows}

    def _build_cdp(self, name: str) -> list:
        cdp_map = {
            "R1": [
                {"local_port": "Fa0/0", "remote_device": "SW1", "remote_port": "Fa1/0", "remote_ip": "192.168.10.2"},
                {"local_port": "Fa1/0", "remote_device": "R2", "remote_port": "Fa1/0", "remote_ip": "10.12.0.2"},
                {"local_port": "Fa2/0", "remote_device": "R3", "remote_port": "Fa1/0", "remote_ip": "10.13.0.2"},
            ],
            "R2": [
                {"local_port": "Fa0/0", "remote_device": "SW2", "remote_port": "Fa1/0", "remote_ip": "192.168.20.2"},
                {"local_port": "Fa1/0", "remote_device": "R1", "remote_port": "Fa1/0", "remote_ip": "10.12.0.1"},
                {"local_port": "Fa2/0", "remote_device": "R3", "remote_port": "Fa2/0", "remote_ip": "10.23.0.2"},
            ],
            "R3": [
                {"local_port": "Fa0/0", "remote_device": "SW3", "remote_port": "Fa1/0", "remote_ip": "192.168.30.2"},
                {"local_port": "Fa1/0", "remote_device": "R1", "remote_port": "Fa2/0", "remote_ip": "10.13.0.1"},
                {"local_port": "Fa2/0", "remote_device": "R2", "remote_port": "Fa2/0", "remote_ip": "10.23.0.1"},
                {"local_port": "Fa2/1", "remote_device": "R_ISP", "remote_port": "Fa0/0", "remote_ip": "200.10.10.1"},
            ],
            "R_ISP": [
                {"local_port": "Fa0/0", "remote_device": "R3", "remote_port": "Fa2/1", "remote_ip": "200.10.10.2"},
            ],
            "SW1": [
                {"local_port": "Fa1/0", "remote_device": "R1", "remote_port": "Fa0/0", "remote_ip": "192.168.10.1"},
            ],
            "SW2": [
                {"local_port": "Fa1/0", "remote_device": "R2", "remote_port": "Fa0/0", "remote_ip": "192.168.20.1"},
            ],
            "SW3": [
                {"local_port": "Fa1/0", "remote_device": "R3", "remote_port": "Fa0/0", "remote_ip": "192.168.30.1"},
            ],
        }
        neighbors = list(cdp_map.get(name, []))
        if self.fault_active and name in ("R1", "R2"):
            neighbors = [nb for nb in neighbors if nb["local_port"] != "Fa1/0"]
        return neighbors

    def poll_device(self, name: str, cfg: dict) -> dict:
        elapsed_ticks = int((time.monotonic() - self.start_time) * 100)
        base_ticks = self.BASE_UPTIME_TICKS.get(name, 100_000)
        return {
            "name": name,
            "ip": cfg["ip"],
            "reachable": True,
            "sys_name": name,
            "uptime": format_uptime(base_ticks + elapsed_ticks),
            "interfaces": self._build_interfaces(name),
            "cdp": self._build_cdp(name),
            "own_ips": set(self.OWN_IPS.get(name, {cfg["ip"]})),
            "arp": [dict(entry) for entry in self.ARP_TABLES.get(name, [])],
        }

    def ping_host(self, ip: str) -> bool:
        if self.fault_active and ip == "192.168.10.11":
            return False
        return True


# =============================================================================
# 5. INTERFAZ GRÁFICA (Tkinter)
# =============================================================================
class NetworkMonitorApp:
    def __init__(self, root: tk.Tk, demo_mode: bool = False, demo_fault_delay_ms: int = 10_000):
        self.root = root
        self.demo_mode = demo_mode
        self.demo_sim = DemoTelemetrySimulator() if demo_mode else None

        title = "Monitor de Topología, Puertos SNMPv2c y Alertas - GNS3"
        if self.demo_mode:
            title += " [MODO DEMO - Simulación en Vivo]"
        self.root.title(title)
        self.root.geometry("1280x780")
        self.root.configure(bg="#0f172a")

        self.running = True
        self.polling_enabled = True
        self.poll_in_progress = False
        self.selected_node = "R3"

        self.positions = {k: [v["x"], v["y"]] for k, v in DEVICES.items()}
        self.links = {}
        for a, pa, b, pb in STATIC_LINKS:
            self.links[tuple(sorted([a, b]))] = {a: pa, b: pb, "source": "Estático"}

        self.state = {}
        self.hosts = {}
        self.prev_reachable = {}
        self.prev_if_oper = {}
        self.prev_host_up = {}
        self.ever_up_ports = {name: set() for name in DEVICES}
        self.drag_data = {"node": None, "x": 0, "y": 0}

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        if self.demo_mode:
            self.log_event(
                "INFO",
                f"Modo DEMO activo (sin laboratorio GNS3). En {demo_fault_delay_ms // 1000}s se simulará "
                "una caída de enlace troncal R1↔R2 y del host PC-10.11.",
            )
            self.root.after(demo_fault_delay_ms, self._trigger_demo_fault)
        else:
            if IS_EXAMPLE_CONFIG:
                self.log_event(
                    "INFO",
                    f"Usando plantilla '{CONFIG_PATH.name}'. Crea 'config.json' para habilitar credenciales reales.",
                )
            self.log_event("INFO", "Monitor iniciado. Alertas por correo activas; usa 'Probar alerta' para validar Gmail.")

        self._trigger_poll()
        self._schedule_next_poll()

    def _build_ui(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#1e293b", foreground="#e2e8f0",
                        fieldbackground="#1e293b", rowheight=24, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background="#334155", foreground="#f8fafc",
                        font=("Segoe UI", 9, "bold"))

        top = tk.Frame(self.root, bg="#1e293b", padx=12, pady=8)
        top.pack(fill="x")

        header_txt = "Monitor SNMPv2c / CDP / DHCP [DEMO]" if self.demo_mode else "Monitor SNMPv2c / CDP / DHCP"
        tk.Label(top, text=header_txt, bg="#1e293b", fg="#f8fafc",
                 font=("Segoe UI", 12, "bold")).pack(side="left", padx=(0, 18))

        tk.Label(top, text="Comunidad:", bg="#1e293b", fg="#cbd5e1").pack(side="left")
        self.community_var = tk.StringVar(value=DEFAULT_COMMUNITY)
        tk.Entry(top, textvariable=self.community_var, width=10, bg="#0f172a",
                 fg="#f8fafc", insertbackground="white", relief="flat").pack(side="left", padx=(4, 12))

        tk.Label(top, text="Intervalo (s):", bg="#1e293b", fg="#cbd5e1").pack(side="left")
        self.interval_var = tk.IntVar(value=DEFAULT_INTERVAL)
        tk.Spinbox(top, from_=2, to=60, textvariable=self.interval_var, width=4,
                   bg="#0f172a", fg="#f8fafc", relief="flat").pack(side="left", padx=(4, 14))

        self.btn_toggle = tk.Button(top, text="Pausar", command=self._toggle_polling,
                                    bg="#334155", fg="white", relief="flat", padx=10, pady=3)
        self.btn_toggle.pack(side="left", padx=4)

        tk.Button(top, text="Escanear ahora", command=self._trigger_poll,
                  bg="#2563eb", fg="white", relief="flat", padx=10, pady=3).pack(side="left", padx=4)

        tk.Button(top, text="Probar alerta",
                  command=lambda: self.log_event("FALLA", "Prueba manual de alerta desde Monitor GNS3."),
                  bg="#d97706", fg="white", relief="flat", padx=10, pady=3).pack(side="left", padx=4)

        if self.demo_mode:
            self.btn_demo_fault = tk.Button(
                top,
                text="Inyectar falla",
                command=self._toggle_demo_fault,
                bg="#dc2626",
                fg="white",
                relief="flat",
                padx=10,
                pady=3,
            )
            self.btn_demo_fault.pack(side="left", padx=4)

        self.summary_label = tk.Label(top, text="Esperando primer sondeo...", bg="#1e293b",
                                      fg="#94a3b8", font=("Segoe UI", 9, "bold"))
        self.summary_label.pack(side="right")

        main = tk.Frame(self.root, bg="#0f172a")
        main.pack(fill="both", expand=True, padx=10, pady=(8, 4))

        left = tk.Frame(main, bg="#0f172a")
        left.pack(side="left", fill="both", expand=True)

        self.canvas = tk.Canvas(left, bg="#0b1220", highlightthickness=1, highlightbackground="#334155")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<ButtonPress-1>", self._on_canvas_press)
        self.canvas.bind("<B1-Motion>", self._on_canvas_drag)
        self.canvas.bind("<ButtonRelease-1>", self._on_canvas_release)

        legend = tk.Frame(left, bg="#0f172a", pady=4)
        legend.pack(fill="x")
        for color, txt in [
            ("#22c55e", "Activo / Enlace UP"),
            ("#38bdf8", "PC / Host DHCP Activo"),
            ("#f59e0b", "Alerta de puerto / Admin DOWN"),
            ("#ef4444", "Equipo o PC caída / Enlace DOWN"),
        ]:
            tk.Canvas(legend, width=12, height=12, bg=color, highlightthickness=0).pack(side="left", padx=(8, 4))
            tk.Label(legend, text=txt, bg="#0f172a", fg="#cbd5e1", font=("Segoe UI", 8)).pack(side="left", padx=(0, 10))

        right = tk.Frame(main, bg="#1e293b", width=440, padx=10, pady=10)
        right.pack(side="right", fill="y", padx=(10, 0))
        right.pack_propagate(False)

        self.lbl_dev_title = tk.Label(right, text="Dispositivo: R3", bg="#1e293b",
                                      fg="#f8fafc", font=("Segoe UI", 12, "bold"), anchor="w")
        self.lbl_dev_title.pack(fill="x")

        self.lbl_dev_meta = tk.Label(right, text="IP: -  |  Uptime: -", bg="#1e293b",
                                     fg="#94a3b8", font=("Segoe UI", 9), anchor="w")
        self.lbl_dev_meta.pack(fill="x", pady=(2, 8))

        self.lbl_table1 = tk.Label(right, text="Estado de Interfaces (IF-MIB)", bg="#1e293b",
                                   fg="#cbd5e1", font=("Segoe UI", 9, "bold"), anchor="w")
        self.lbl_table1.pack(fill="x")

        if_frame = tk.Frame(right, bg="#1e293b")
        if_frame.pack(fill="both", expand=True, pady=(4, 10))

        self.tree_if = ttk.Treeview(if_frame, columns=("port", "admin", "oper", "status"),
                                    show="headings", height=12)
        for col, heading, w in [
            ("port", "Interfaz / Propiedad", 150),
            ("admin", "Admin", 65),
            ("oper", "Oper", 65),
            ("status", "Diagnóstico", 120),
        ]:
            self.tree_if.heading(col, text=heading)
            self.tree_if.column(col, width=w, anchor="center" if col != "port" else "w")

        self.tree_if.tag_configure("up", foreground="#4ade80")
        self.tree_if.tag_configure("fault", foreground="#f87171")
        self.tree_if.tag_configure("admindown", foreground="#fbbf24")
        self.tree_if.tag_configure("unused", foreground="#94a3b8")

        sb_if = ttk.Scrollbar(if_frame, orient="vertical", command=self.tree_if.yview)
        self.tree_if.configure(yscrollcommand=sb_if.set)
        self.tree_if.pack(side="left", fill="both", expand=True)
        sb_if.pack(side="right", fill="y")

        tk.Label(right, text="Vecinos CDP / Conexión", bg="#1e293b", fg="#cbd5e1",
                 font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")

        self.tree_cdp = ttk.Treeview(right, columns=("local", "neighbor", "remote", "ip"),
                                     show="headings", height=5)
        for col, heading, w in [
            ("local", "Local", 75),
            ("neighbor", "Vecino", 95),
            ("remote", "Puerto / Tipo", 90),
            ("ip", "IP / MAC", 115),
        ]:
            self.tree_cdp.heading(col, text=heading)
            self.tree_cdp.column(col, width=w, anchor="w")
        self.tree_cdp.pack(fill="x", pady=(4, 0))

        bottom = tk.Frame(self.root, bg="#1e293b", padx=10, pady=6)
        bottom.pack(fill="x", padx=10, pady=(4, 10))

        tk.Label(bottom, text="Registro de Eventos y Fallas en Tiempo Real", bg="#1e293b",
                 fg="#cbd5e1", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")

        self.log_box = tk.Text(bottom, height=6, bg="#0b1220", fg="#e2e8f0",
                               font=("Consolas", 9), relief="flat", state="disabled")
        self.log_box.pack(fill="x", pady=(4, 0))
        self.log_box.tag_configure("FALLA", foreground="#f87171")
        self.log_box.tag_configure("RECUP", foreground="#4ade80")
        self.log_box.tag_configure("INFO", foreground="#93c5fd")

        self._draw_topology()

    # -------------------------------------------------------------------------
    # Controles Demo y Polling SNMP + Autodescubrimiento ARP/DHCP + Ping ICMP
    # -------------------------------------------------------------------------
    def _set_demo_fault(self, active: bool):
        if not self.demo_sim:
            return
        self.demo_sim.fault_active = active
        if hasattr(self, "btn_demo_fault"):
            self.btn_demo_fault.configure(
                text="Restaurar red" if active else "Inyectar falla",
                bg="#16a34a" if active else "#dc2626",
            )
        if active:
            self.log_event("INFO", "[DEMO] Inyectando caída simulada: shutdown en R1 [Fa1/0] y desconexión de PC-10.11.")
        else:
            self.log_event("INFO", "[DEMO] Restaurando enlace R1↔R2 (no shutdown) y reconectando PC-10.11.")
        self._trigger_poll()

    def _trigger_demo_fault(self):
        if self.running and self.demo_sim and not self.demo_sim.fault_active:
            self._set_demo_fault(True)

    def _toggle_demo_fault(self):
        if self.demo_sim:
            self._set_demo_fault(not self.demo_sim.fault_active)

    def _toggle_polling(self):
        self.polling_enabled = not self.polling_enabled
        self.btn_toggle.configure(text="Pausar" if self.polling_enabled else "Reanudar")
        self.log_event("INFO", "Monitoreo reanudado." if self.polling_enabled else "Monitoreo pausado.")

    def _schedule_next_poll(self):
        if not self.running:
            return
        try:
            interval_ms = max(2, int(self.interval_var.get())) * 1000
        except (ValueError, tk.TclError):
            interval_ms = DEFAULT_INTERVAL * 1000
        self.root.after(interval_ms, self._periodic_tick)

    def _periodic_tick(self):
        if self.running and self.polling_enabled:
            self._trigger_poll()
        self._schedule_next_poll()

    def _trigger_poll(self):
        if self.poll_in_progress:
            return
        self.poll_in_progress = True
        community = self.community_var.get().strip() or DEFAULT_COMMUNITY
        known_snapshot = {k: dict(v) for k, v in self.hosts.items()}
        threading.Thread(target=self._poll_worker, args=(community, known_snapshot), daemon=True).start()

    def _poll_worker(self, community: str, known_hosts: dict):
        results = {}
        if self.demo_sim is not None:
            for name, cfg in DEVICES.items():
                results[name] = self.demo_sim.poll_device(name, cfg)
        else:
            with ThreadPoolExecutor(max_workers=3) as pool:
                futures = {
                    pool.submit(poll_single_device, name, cfg, community): name
                    for name, cfg in DEVICES.items()
                }
                for fut, name in futures.items():
                    results[name] = fut.result()

        infra_ips = {cfg["ip"] for cfg in DEVICES.values()}
        for data in results.values():
            infra_ips.update(data.get("own_ips", set()))

        discovered = dict(known_hosts)
        for data in results.values():
            if not data["reachable"]:
                continue
            for entry in data.get("arp", []):
                hip = entry["ip"]
                if hip in infra_ips or hip.endswith((".0", ".255")):
                    continue
                parent = find_parent_for_ip(hip)
                if not parent:
                    continue
                hname = label_for_host(hip)
                discovered[hname] = {
                    "name": hname,
                    "ip": hip,
                    "mac": entry["mac"],
                    "parent": parent,
                    "source_router": entry["source_router"],
                    "type": "server" if hip in KNOWN_HOST_LABELS else "pc",
                    "reachable": False,
                }

        if discovered:
            if self.demo_sim is not None:
                for hname, h in discovered.items():
                    h["reachable"] = self.demo_sim.ping_host(h["ip"])
            else:
                with ThreadPoolExecutor(max_workers=min(6, len(discovered))) as pool:
                    ping_futs = {
                        pool.submit(ping_host, PING_IP_OVERRIDES.get(h["ip"], h["ip"])): hname
                        for hname, h in discovered.items()
                    }
                    for fut, hname in ping_futs.items():
                        discovered[hname]["reachable"] = fut.result()

        if self.running:
            self.root.after(0, self._apply_poll_results, results, discovered)

    def _match_device_key(self, remote_name: str):
        target = remote_name.lower()
        for key in DEVICES:
            if key.lower() == target:
                return key
        for key, data in self.state.items():
            if data.get("sys_name", "").lower() == target:
                return key
        return None

    def _assign_host_position(self, hname: str, parent: str):
        if hname in self.positions:
            return
        px, py = self.positions.get(parent, [300, 350])
        siblings = [k for k, h in self.hosts.items() if h["parent"] == parent]
        idx = len(siblings)
        if parent == "R3":
            self.positions[hname] = [px + 115, py + (idx * 75)]
        else:
            offset_x = (idx - 0.5) * 95 if idx > 0 else 0
            self.positions[hname] = [px + offset_x, py + 125]

    def _apply_poll_results(self, results: dict, discovered_hosts: dict):
        self.poll_in_progress = False
        self.state = results

        for name, data in results.items():
            if not data["reachable"]:
                continue
            for nb in data["cdp"]:
                peer = self._match_device_key(nb["remote_device"])
                if peer and peer != name:
                    self.links[tuple(sorted([name, peer]))] = {
                        name: nb["local_port"],
                        peer: nb["remote_port"],
                        "source": "CDP",
                    }

        for hname, hdata in discovered_hosts.items():
            if hname not in self.hosts:
                self._assign_host_position(hname, hdata["parent"])
                self.log_event("INFO", f"Host detectado por ARP/DHCP: {hname} ({hdata['ip']}) conectado a {hdata['parent']}.")
            self.hosts[hname] = hdata

            prev_up = self.prev_host_up.get(hname)
            if prev_up is True and not hdata["reachable"]:
                self.log_event("FALLA", f"Host final {hname} ({hdata['ip']}) dejó de responder ICMP.")
            elif prev_up is False and hdata["reachable"]:
                self.log_event("RECUP", f"Host final {hname} ({hdata['ip']}) volvió a responder.")
            self.prev_host_up[hname] = hdata["reachable"]

        up_count = warn_count = down_count = 0
        for name, data in results.items():
            reachable = data["reachable"]
            prev_r = self.prev_reachable.get(name)
            if prev_r is True and not reachable:
                self.log_event("FALLA", f"CRÍTICO: {name} ({data['ip']}) dejó de responder SNMP.")
            elif prev_r is False and reachable:
                self.log_event("RECUP", f"{name} ({data['ip']}) volvió a responder SNMP.")
            self.prev_reachable[name] = reachable

            if not reachable:
                down_count += 1
                continue

            for iface in data["interfaces"].values():
                port_key = (name, iface["short"])
                if iface["oper"] == 1:
                    self.ever_up_ports[name].add(iface["short"])
                prev_oper = self.prev_if_oper.get(port_key)
                if prev_oper == 1 and iface["oper"] != 1:
                    motivo = "ADMIN DOWN (shutdown)" if iface["admin"] == 2 else "LINK DOWN"
                    self.log_event("FALLA", f"{name} [{iface['short']}] cambió a {motivo}.")
                elif prev_oper is not None and prev_oper != 1 and iface["oper"] == 1:
                    self.log_event("RECUP", f"{name} [{iface['short']}] volvió a estado UP.")
                self.prev_if_oper[port_key] = iface["oper"]

            if self._node_has_fault(name):
                warn_count += 1
            else:
                up_count += 1

        hosts_up = sum(1 for h in self.hosts.values() if h["reachable"])
        now_str = datetime.now().strftime("%H:%M:%S")
        self.summary_label.configure(
            text=(f"Sondeo: {now_str}  |  Red OK: {up_count}  |  Alertas: {warn_count}  |  "
                  f"Caídos: {down_count}  |  PCs/Hosts: {hosts_up}/{len(self.hosts)}")
        )
        self._draw_topology()
        self._refresh_inspector()

    # -------------------------------------------------------------------------
    # Lógica de estado de puertos, nodos y enlaces
    # -------------------------------------------------------------------------
    def _monitored_ports_for(self, node: str) -> set:
        ports = set(self.ever_up_ports.get(node, set()))
        for pair, info in self.links.items():
            if node in pair:
                ports.add(info[node])
        return ports

    def _find_interface(self, node: str, port_label: str):
        data = self.state.get(node)
        if not data or not data["reachable"]:
            return None
        target = short_port(port_label).lower()
        for iface in data["interfaces"].values():
            if iface["short"].lower() == target or iface["name"].lower() == port_label.lower():
                return iface
        return None

    def _node_has_fault(self, node: str) -> bool:
        data = self.state.get(node)
        if not data or not data["reachable"]:
            return True
        monitored = self._monitored_ports_for(node)
        for iface in data["interfaces"].values():
            if iface["short"] in monitored and iface["oper"] != 1:
                return True
        return False

    def _link_status(self, a: str, b: str, info: dict) -> str:
        da, db = self.state.get(a), self.state.get(b)
        if not da or not db:
            return "UNKNOWN"
        if not da["reachable"] or not db["reachable"]:
            return "DOWN"
        for iface in (self._find_interface(a, info[a]), self._find_interface(b, info[b])):
            if iface and iface["oper"] != 1:
                return "ADMIN_DOWN" if iface["admin"] == 2 else "DOWN"
        return "UP"

    # -------------------------------------------------------------------------
    # Dibujo de topología
    # -------------------------------------------------------------------------
    def _draw_topology(self):
        self.canvas.delete("all")

        for (a, b), info in self.links.items():
            if a not in self.positions or b not in self.positions:
                continue
            xa, ya = self.positions[a]
            xb, yb = self.positions[b]
            status = self._link_status(a, b, info)
            if status == "UP":
                color, dash, width = "#22c55e", (), 3
            elif status == "ADMIN_DOWN":
                color, dash, width = "#f59e0b", (6, 4), 3
            elif status == "DOWN":
                color, dash, width = "#ef4444", (6, 4), 3
            else:
                color, dash, width = "#475569", (), 2

            self.canvas.create_line(xa, ya, xb, yb, fill=color, width=width, dash=dash)
            mx, my = (xa + xb) / 2, (ya + yb) / 2
            lbl = f"{info[a]} ↔ {info[b]}" + (" [FALLA]" if status in ("DOWN", "ADMIN_DOWN") else "")
            self.canvas.create_text(mx, my - 9, text=lbl, fill="#cbd5e1", font=("Segoe UI", 8))

        for hname, hdata in self.hosts.items():
            parent = hdata["parent"]
            if hname not in self.positions or parent not in self.positions:
                continue
            xa, ya = self.positions[parent]
            xb, yb = self.positions[hname]
            parent_ok = self.state.get(parent, {}).get("reachable", False)
            color, dash = ("#38bdf8", ()) if (hdata["reachable"] and parent_ok) else ("#ef4444", (5, 4))
            self.canvas.create_line(xa, ya, xb, yb, fill=color, width=2, dash=dash)

        for name, cfg in DEVICES.items():
            x, y = self.positions[name]
            data = self.state.get(name)
            if not data:
                fill, estado_txt = "#64748b", "..."
            elif not data["reachable"]:
                fill, estado_txt = "#ef4444", "CAÍDO"
            elif self._node_has_fault(name):
                fill, estado_txt = "#f59e0b", "ALERTA"
            else:
                fill, estado_txt = "#22c55e", "OK"

            outline = "#38bdf8" if name == self.selected_node else "#0f172a"
            outline_w = 3 if name == self.selected_node else 2

            if cfg["type"] == "router":
                self.canvas.create_oval(x - 30, y - 30, x + 30, y + 30,
                                        fill=fill, outline=outline, width=outline_w)
            else:
                self.canvas.create_rectangle(x - 34, y - 24, x + 34, y + 24,
                                             fill=fill, outline=outline, width=outline_w)

            self.canvas.create_text(x, y - 4, text=name, fill="#0f172a", font=("Segoe UI", 10, "bold"))
            self.canvas.create_text(x, y + 11, text=estado_txt, fill="#0f172a", font=("Segoe UI", 7, "bold"))
            self.canvas.create_text(x, y + 40, text=cfg["ip"], fill="#94a3b8", font=("Consolas", 8))

        for hname, hdata in self.hosts.items():
            x, y = self.positions[hname]
            fill = "#38bdf8" if hdata["reachable"] else "#ef4444"
            estado_txt = "DHCP OK" if hdata["reachable"] else "CAÍDA"
            if hdata["type"] == "server":
                estado_txt = "NMS OK" if hdata["reachable"] else "CAÍDO"
            outline = "#f8fafc" if hname == self.selected_node else "#0f172a"
            outline_w = 3 if hname == self.selected_node else 2

            self.canvas.create_rectangle(x - 32, y - 20, x + 32, y + 16,
                                         fill=fill, outline=outline, width=outline_w)
            self.canvas.create_line(x - 14, y + 21, x + 14, y + 21, fill=fill, width=3)
            self.canvas.create_text(x, y - 5, text=hname, fill="#0f172a", font=("Segoe UI", 8, "bold"))
            self.canvas.create_text(x, y + 7, text=estado_txt, fill="#0f172a", font=("Segoe UI", 7, "bold"))
            self.canvas.create_text(x, y + 32, text=hdata["ip"], fill="#94a3b8", font=("Consolas", 8))

    # -------------------------------------------------------------------------
    # Interacción en Canvas
    # -------------------------------------------------------------------------
    def _hit_node(self, x: int, y: int):
        for name, (nx, ny) in self.positions.items():
            if abs(x - nx) <= 34 and abs(y - ny) <= 30:
                return name
        return None

    def _on_canvas_press(self, event):
        node = self._hit_node(event.x, event.y)
        if node:
            self.selected_node = node
            self.drag_data = {"node": node, "x": event.x, "y": event.y}
            self._draw_topology()
            self._refresh_inspector()

    def _on_canvas_drag(self, event):
        node = self.drag_data["node"]
        if not node:
            return
        self.positions[node][0] += event.x - self.drag_data["x"]
        self.positions[node][1] += event.y - self.drag_data["y"]
        self.drag_data["x"] = event.x
        self.drag_data["y"] = event.y
        self._draw_topology()

    def _on_canvas_release(self, _event):
        self.drag_data["node"] = None

    # -------------------------------------------------------------------------
    # Inspector lateral y Log
    # -------------------------------------------------------------------------
    def _refresh_inspector(self):
        name = self.selected_node
        self.tree_if.delete(*self.tree_if.get_children())
        self.tree_cdp.delete(*self.tree_cdp.get_children())

        if name in self.hosts:
            h = self.hosts[name]
            self.lbl_table1.configure(text="Detalle del Dispositivo Final (ARP + ICMP)")
            self.lbl_dev_title.configure(text=f"Host final: {name}")
            self.lbl_dev_meta.configure(text=f"IP: {h['ip']}  |  MAC: {h['mac']}")
            tag = "up" if h["reachable"] else "fault"
            self.tree_if.insert("", "end", values=("Conectividad ICMP", "AUTO", "UP" if h["reachable"] else "DOWN",
                                                   "ACTIVO" if h["reachable"] else "SIN RESPUESTA"), tags=(tag,))
            self.tree_if.insert("", "end", values=("Dirección MAC", "-", "-", h["mac"]), tags=("unused",))
            self.tree_if.insert("", "end", values=("Descubierto por", "ARP", "SNMP", h["source_router"]), tags=("unused",))
            self.tree_cdp.insert("", "end", values=("LAN", h["parent"], "Switch/GW", h["ip"]))
            return

        self.lbl_table1.configure(text="Estado de Interfaces (IF-MIB)")
        cfg = DEVICES[name]
        data = self.state.get(name)

        if not data:
            self.lbl_dev_title.configure(text=f"Dispositivo: {name} ({cfg['type'].upper()})")
            self.lbl_dev_meta.configure(text=f"IP: {cfg['ip']}  |  Consultando...")
            return

        if not data["reachable"]:
            self.lbl_dev_title.configure(text=f"Dispositivo: {name}  [SIN RESPUESTA SNMP]")
            self.lbl_dev_meta.configure(text=f"IP: {cfg['ip']}  |  Verifica ruta en Windows o IP en DEVICES")
            return

        self.lbl_dev_title.configure(text=f"Dispositivo: {name} ({data['sys_name']})")
        self.lbl_dev_meta.configure(text=f"IP: {cfg['ip']}  |  Uptime: {data['uptime']}")

        monitored = self._monitored_ports_for(name)
        for iface in data["interfaces"].values():
            admin_s = "UP" if iface["admin"] == 1 else "DOWN"
            oper_s  = "UP" if iface["oper"] == 1 else "DOWN"
            if iface["oper"] == 1:
                diag, tag = "ACTIVO", "up"
            elif iface["admin"] == 2:
                diag, tag = "ADMIN DOWN", "admindown"
            elif iface["short"] in monitored:
                diag, tag = "FALLA ENLACE", "fault"
            else:
                diag, tag = "Sin uso", "unused"
            self.tree_if.insert("", "end", values=(iface["name"], admin_s, oper_s, diag), tags=(tag,))

        for nb in data["cdp"]:
            self.tree_cdp.insert("", "end", values=(
                nb["local_port"], nb["remote_device"], nb["remote_port"], nb["remote_ip"]
            ))

    def _append_log_only(self, level: str, message: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("1.0", f"[{ts}] [{level}] {message}\n", level)
        self.log_box.configure(state="disabled")

    def log_event(self, level: str, message: str):
        self._append_log_only(level, message)
        dispatch_alert_async(
            level,
            message,
            on_status=lambda msg: self.running and self.root.after(0, self._append_log_only, "INFO", msg),
            demo_mode=self.demo_mode,
        )

    def _on_close(self):
        self.running = False
        self.root.destroy()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Monitor visual SNMPv2c / CDP / ARP / ICMP para topologías GNS3."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Ejecuta con telemetría SNMP/CDP/ARP simulada y dispara una caída ficticia a los 10s.",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Ruta alternativa al archivo de configuración JSON (por defecto config.json).",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    if args.config:
        apply_loaded_config(args.config)
    root = tk.Tk()
    app = NetworkMonitorApp(root, demo_mode=args.demo)
    root.mainloop()
