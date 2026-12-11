import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from monitor_red import (  # noqa: E402
    SNMPv2Client,
    decode_cdp_ip,
    decode_mac,
    decode_text,
    format_uptime,
)


class TestSNMPv2CodecBER(unittest.TestCase):
    """Pruebas unitarias del motor ASN.1 BER en SNMPv2Client con capturas hex."""

    def test_encode_oid_standard_and_multibyte_vlq(self):
        # MIB-II sysName.0 (1.3.6.1.2.1.1.5.0)
        encoded_sysname = SNMPv2Client._encode_oid("1.3.6.1.2.1.1.5.0")
        self.assertEqual(
            encoded_sysname,
            bytes.fromhex("06 08 2b 06 01 02 01 01 05 00"),
        )
        # Soporta punto inicial en la cadena OID
        self.assertEqual(SNMPv2Client._encode_oid(".1.3.6.1.2.1.1.5.0"), encoded_sysname)

        # CISCO-CDP-MIB cdpCacheDeviceId (1.3.6.1.4.1.9.9.23.1.2.1.1.6)
        encoded_cdp = SNMPv2Client._encode_oid("1.3.6.1.4.1.9.9.23.1.2.1.1.6")
        self.assertEqual(
            encoded_cdp,
            bytes.fromhex("06 0d 2b 06 01 04 01 09 09 17 01 02 01 01 06"),
        )

        # Sub-identificadores multi-byte base-128 (2021 -> 0x8f 0x65)
        encoded_ucd = SNMPv2Client._encode_oid("1.3.6.1.4.1.2021.10.1.3.1")
        self.assertEqual(
            encoded_ucd,
            bytes.fromhex("06 0b 2b 06 01 04 01 8f 65 0a 01 03 01"),
        )

        # Tabla ARP ipNetToMediaPhysAddress.1.192.168.10.10 (192 -> 81 40, 168 -> 81 28)
        arp_oid = "1.3.6.1.2.1.4.22.1.2.1.192.168.10.10"
        encoded_arp = SNMPv2Client._encode_oid(arp_oid)
        self.assertEqual(
            encoded_arp,
            bytes.fromhex("06 10 2b 06 01 02 01 04 16 01 02 01 81 40 81 28 0a 0a"),
        )

        # Round-trip completo _encode_oid -> _decode_tlv -> _decode_oid
        tag, raw_oid, next_off = SNMPv2Client._decode_tlv(encoded_arp, 0)
        self.assertEqual(tag, 0x06)
        self.assertEqual(next_off, len(encoded_arp))
        self.assertEqual(SNMPv2Client._decode_oid(raw_oid), arp_oid)

    def test_decode_tlv_short_long_and_chained_offsets(self):
        # Longitud corta (< 128 bytes): OCTET STRING "public"
        short_tlv = bytes.fromhex("04 06 70 75 62 6c 69 63")
        tag, val, offset = SNMPv2Client._decode_tlv(short_tlv, 0)
        self.assertEqual(tag, 0x04)
        self.assertEqual(val, b"public")
        self.assertEqual(offset, len(short_tlv))

        # Longitud extendida 1 byte (0x81 0x80 = 128 bytes)
        payload_128 = b"C" * 128
        long_1b = bytes.fromhex("04 81 80") + payload_128
        tag, val, offset = SNMPv2Client._decode_tlv(long_1b, 0)
        self.assertEqual(tag, 0x04)
        self.assertEqual(val, payload_128)
        self.assertEqual(offset, len(long_1b))

        # Longitud extendida 2 bytes (0x82 0x01 0x2c = 300 bytes, típico sysDescr Cisco IOS)
        payload_300 = b"Cisco IOS Software, 7200 Software " + b"X" * 266
        long_2b = bytes.fromhex("04 82 01 2c") + payload_300
        tag, val, offset = SNMPv2Client._decode_tlv(long_2b, 0)
        self.assertEqual(tag, 0x04)
        self.assertEqual(len(val), 300)
        self.assertEqual(val, payload_300)
        self.assertEqual(offset, len(long_2b))

        # Lectura encadenada de TLVs consecutivos usando offset
        stream = bytes.fromhex("02 01 01") + short_tlv + bytes.fromhex("05 00")
        t1, v1, pos = SNMPv2Client._decode_tlv(stream, 0)
        t2, v2, pos = SNMPv2Client._decode_tlv(stream, pos)
        t3, v3, pos = SNMPv2Client._decode_tlv(stream, pos)
        self.assertEqual((t1, v1), (0x02, b"\x01"))
        self.assertEqual((t2, v2), (0x04, b"public"))
        self.assertEqual((t3, v3), (0x05, b""))
        self.assertEqual(pos, len(stream))

    def test_decode_value_all_snmp_types(self):
        # INTEGER (0x02): positivos, cero y negativos en complemento a dos
        self.assertEqual(SNMPv2Client._decode_value(0x02, bytes.fromhex("01")), 1)
        self.assertEqual(SNMPv2Client._decode_value(0x02, bytes.fromhex("00")), 0)
        self.assertEqual(SNMPv2Client._decode_value(0x02, bytes.fromhex("ff")), -1)
        self.assertEqual(SNMPv2Client._decode_value(0x02, bytes.fromhex("3b 9a ca 00")), 1_000_000_000)

        # OCTET STRING (0x04): texto, MAC (6 bytes) e IP CDP (4 bytes)
        raw_name = SNMPv2Client._decode_value(0x04, bytes.fromhex("52 33 00"))
        self.assertEqual(decode_text(raw_name), "R3")

        raw_mac = SNMPv2Client._decode_value(0x04, bytes.fromhex("00 50 79 66 68 01"))
        self.assertEqual(decode_mac(raw_mac), "00:50:79:66:68:01")

        raw_cdp_ip = SNMPv2Client._decode_value(0x04, bytes.fromhex("c0 a8 14 01"))
        self.assertEqual(decode_cdp_ip(raw_cdp_ip), "192.168.20.1")

        # NULL (0x05) y OBJECT IDENTIFIER (0x06)
        self.assertIsNone(SNMPv2Client._decode_value(0x05, b""))
        self.assertEqual(
            SNMPv2Client._decode_value(0x06, bytes.fromhex("2b 06 01 02 01 01 05 00")),
            "1.3.6.1.2.1.1.5.0",
        )

        # IpAddress (0x40)
        self.assertEqual(
            SNMPv2Client._decode_value(0x40, bytes.fromhex("c0 a8 1e 01")),
            "192.168.30.1",
        )

        # Unsigned / TimeTicks / Counter32 / Counter64 (0x41, 0x42, 0x43, 0x46)
        self.assertEqual(SNMPv2Client._decode_value(0x43, bytes.fromhex("00 01 d6 50")), 120400)
        self.assertEqual(SNMPv2Client._decode_value(0x41, bytes.fromhex("ff ff ff fe")), 4294967294)
        self.assertEqual(SNMPv2Client._decode_value(0x42, bytes.fromhex("00 98 96 80")), 10_000_000)
        self.assertEqual(SNMPv2Client._decode_value(0x46, bytes.fromhex("01 00 00 00 00")), 4294967296)

    def test_format_uptime(self):
        self.assertEqual(format_uptime(0), "0d 00:00:00")
        self.assertEqual(format_uptime(120400), "0d 00:20:04")
        self.assertEqual(format_uptime(9006199), "1d 01:01:01")
        self.assertEqual(format_uptime(None), "-")
        self.assertEqual(format_uptime("not-an-int"), "-")

    def test_decode_real_captured_snmpv2c_getresponse_sysname_and_uptime(self):
        """
        Captura real en hexadecimal de un paquete SNMPv2c GetResponse (PDU 0xA2)
        enviado por el router Cisco R3 respondiendo a:
          - community = "public"
          - request-id = 0x12345678 (305419896)
          - sysName.0 (1.3.6.1.2.1.1.5.0) = "R3"
          - sysUpTime.0 (1.3.6.1.2.1.1.3.0) = TimeTicks(13904) -> 0d 00:02:19
        """
        captured_hex = (
            "30 3b"
            "02 01 01"
            "04 06 70 75 62 6c 69 63"
            "a2 2e"
            "02 04 12 34 56 78"
            "02 01 00"
            "02 01 00"
            "30 20"
            "30 0e 06 08 2b 06 01 02 01 01 05 00 04 02 52 33"
            "30 0e 06 08 2b 06 01 02 01 01 03 00 43 02 36 50"
        )
        packet = bytes.fromhex(captured_hex)

        class FakeSocket:
            def __init__(self, *_args, **_kwargs):
                self.sent_to = None

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _timeout):
                pass

            def sendto(self, _data, addr):
                self.sent_to = addr

            def recvfrom(self, _bufsize):
                return packet, ("192.168.30.1", 161)

        with patch("monitor_red.random.randint", return_value=0x12345678), patch(
            "monitor_red.socket.socket", return_value=FakeSocket()
        ):
            res = SNMPv2Client.get(
                "192.168.30.1",
                "public",
                ["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"],
            )

        self.assertEqual(res["1.3.6.1.2.1.1.5.0"], (0x04, b"R3"))
        self.assertEqual(decode_text(res["1.3.6.1.2.1.1.5.0"][1]), "R3")
        self.assertEqual(res["1.3.6.1.2.1.1.3.0"], (0x43, 0x3650))
        self.assertEqual(format_uptime(res["1.3.6.1.2.1.1.3.0"][1]), "0d 00:02:19")

    def test_decode_real_captured_snmpv2c_arp_and_ipaddr_packet(self):
        """
        Captura hexadecimal SNMPv2c GetResponse (PDU 0xA2) con:
          - request-id = 0x0a0b0c0d
          - ipNetToMediaPhysAddress.1.192.168.10.10 = 00:50:79:66:68:01 (OCTET STRING)
          - ipAdEntAddr.192.168.30.1 = 192.168.30.1 (IpAddress 0x40)
        """
        packet = bytes.fromhex(
            "30 50"
            "02 01 01"
            "04 06 70 75 62 6c 69 63"
            "a2 43"
            "02 04 0a 0b 0c 0d"
            "02 01 00"
            "02 01 00"
            "30 35"
            "30 1a 06 10 2b 06 01 02 01 04 16 01 02 01 81 40 81 28 0a 0a 04 06 00 50 79 66 68 01"
            "30 17 06 0f 2b 06 01 02 01 04 14 01 01 81 40 81 28 1e 01 40 04 c0 a8 1e 01"
        )

        # Decodificación TLV manual del paquete completo
        outer_tag, msg_val, next_off = SNMPv2Client._decode_tlv(packet, 0)
        self.assertEqual(outer_tag, 0x30)
        self.assertEqual(next_off, len(packet))

        _, ver_raw, pos = SNMPv2Client._decode_tlv(msg_val, 0)
        _, comm_raw, pos = SNMPv2Client._decode_tlv(msg_val, pos)
        pdu_tag, pdu_val, _ = SNMPv2Client._decode_tlv(msg_val, pos)

        self.assertEqual(SNMPv2Client._decode_value(0x02, ver_raw), 1)
        self.assertEqual(comm_raw, b"public")
        self.assertEqual(pdu_tag, 0xA2)

        _, rid_raw, ppos = SNMPv2Client._decode_tlv(pdu_val, 0)
        _, err_raw, ppos = SNMPv2Client._decode_tlv(pdu_val, ppos)
        _, _, ppos = SNMPv2Client._decode_tlv(pdu_val, ppos)
        _, vb_list, _ = SNMPv2Client._decode_tlv(pdu_val, ppos)

        self.assertEqual(SNMPv2Client._decode_value(0x02, rid_raw), 0x0A0B0C0D)
        self.assertEqual(SNMPv2Client._decode_value(0x02, err_raw), 0)

        decoded_vbs = []
        vpos = 0
        while vpos < len(vb_list):
            _, vb, vpos = SNMPv2Client._decode_tlv(vb_list, vpos)
            _, oid_raw, ipos = SNMPv2Client._decode_tlv(vb, 0)
            val_tag, val_raw, _ = SNMPv2Client._decode_tlv(vb, ipos)
            decoded_vbs.append(
                (SNMPv2Client._decode_oid(oid_raw), val_tag, SNMPv2Client._decode_value(val_tag, val_raw))
            )

        self.assertEqual(decoded_vbs[0][0], "1.3.6.1.2.1.4.22.1.2.1.192.168.10.10")
        self.assertEqual(decode_mac(decoded_vbs[0][2]), "00:50:79:66:68:01")
        self.assertEqual(decoded_vbs[1], ("1.3.6.1.2.1.4.20.1.1.192.168.30.1", 0x40, "192.168.30.1"))


if __name__ == "__main__":
    unittest.main()
