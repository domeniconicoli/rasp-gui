#!/usr/bin/env python3
"""
Elenca i dispositivi presenti nella rete locale con IP, MAC e nome.

Uso:
    sudo .venv/bin/python scripts/scan_network.py
    sudo .venv/bin/python scripts/scan_network.py --iface eth0 --no-names

Come funziona:
- Scansione ARP della subnet dell'interfaccia (fino a /22; reti più ampie
  vengono limitate alla /24 del dispositivo).
- Risoluzione nomi in parallelo, in sola lettura:
  * SSDP/UPnP: nome descrittivo (friendlyName/modelName) dei dispositivi
  * mDNS (Bonjour): query PTR inverse e scoperta dei servizi più comuni
  * NetBIOS (NBNS): Node Status query UDP 137
  * DNS inverso: query PTR al resolver di sistema

Requisiti: scapy, esecuzione come root.
"""

import argparse
import ipaddress
import os
import random
import re
import socket
import struct
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from xml.etree import ElementTree

try:
    from scapy.all import ARP, Ether, conf, get_if_addr, get_if_hwaddr, srp
except ImportError:
    sys.exit(
        "Manca scapy. Installa con:\n"
        "  python3 -m venv .venv && .venv/bin/pip install scapy"
    )

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
MDNS_GROUP = ("224.0.0.251", 5353)
SSDP_GROUP = ("239.255.255.250", 1900)
TYPE_A = 1
TYPE_PTR = 12
TYPE_SRV = 33
SIOCGIFNETMASK = 0x891B
MDNS_SERVICES = [
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_amzn-wplay._tcp.local",
    "_sonos._tcp.local",
    "_spotify-connect._tcp.local",
    "_home-assistant._tcp.local",
    "_hap._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_pdl-datastream._tcp.local",
    "_http._tcp.local",
    "_smb._tcp.local",
    "_workstation._tcp.local",
    "_companion-link._tcp.local",
    "_androidtvremote2._tcp.local",
    "_esphomelib._tcp.local",
    "_ssh._tcp.local",
]


# ---------------------------------------------------------------------------
# DNS minimale (wire format) per PTR mDNS / DNS e risposte NBNS
# ---------------------------------------------------------------------------


def _encode_name(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        data = label.encode("ascii", "ignore")
        if not data or len(data) > 63:
            raise ValueError("nome DNS non valido")
        out.append(len(data))
        out.extend(data)
    out.append(0)
    return bytes(out)


def _dns_query_bytes(qname, qtype, txid=0, rd=False):
    flags = 0x0100 if rd else 0x0000
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    return header + _encode_name(qname) + struct.pack("!HH", qtype, 1)


def _dns_read_name(data, offset):
    """Legge un nome DNS con compressione; restituisce (nome, nuovo offset)."""
    labels = []
    end = None
    seen = set()
    total = len(data)
    while True:
        if offset >= total:
            raise ValueError("nome troncato")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= total:
                raise ValueError("puntatore troncato")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            if pointer in seen or pointer >= total:
                raise ValueError("puntatore non valido")
            seen.add(pointer)
            offset = pointer
        elif length & 0xC0:
            raise ValueError("etichetta non valida")
        elif length == 0:
            if end is None:
                end = offset + 1
            break
        else:
            offset += 1
            if offset + length > total:
                raise ValueError("etichetta troncata")
            labels.append(data[offset:offset + length].decode("utf-8", "replace"))
            offset += length
    return ".".join(labels), end


def _dns_parse(data):
    """Restituisce (txid, [(nome, tipo, valore)]) per PTR e A."""
    if len(data) < 12:
        return None, []
    txid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if not (flags & 0x8000):
        return txid, []
    offset = 12
    records = []
    try:
        for _ in range(qd):
            _, offset = _dns_read_name(data, offset)
            offset += 4
        for _ in range(an):
            name, offset = _dns_read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata_offset = offset
            value = None
            if rtype == TYPE_PTR:
                try:
                    value, _ = _dns_read_name(data, rdata_offset)
                except ValueError:
                    value = None
            elif rtype == TYPE_A and rdlen == 4:
                value = socket.inet_ntoa(data[offset:offset + rdlen])
            offset += rdlen
            if value:
                records.append((name.rstrip("."), rtype, value.rstrip(".")))
    except ValueError:
        pass
    return txid, records


def _dns_parse_all(data):
    """Record PTR/SRV/A da risposte, incluse le sezioni aggiuntive."""
    if len(data) < 12:
        return []
    try:
        _, _, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    except struct.error:
        return []
    offset = 12
    records = []
    try:
        for _ in range(qd):
            _, offset = _dns_read_name(data, offset)
            offset += 4
        for _ in range(an + ns + ar):
            name, offset = _dns_read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata_offset = offset
            value = None
            if rtype == TYPE_PTR:
                try:
                    value, _ = _dns_read_name(data, rdata_offset)
                except ValueError:
                    value = None
            elif rtype == TYPE_SRV and rdlen >= 7:
                try:
                    value, _ = _dns_read_name(data, rdata_offset + 6)
                except ValueError:
                    value = None
            elif rtype == TYPE_A and rdlen == 4:
                value = socket.inet_ntoa(data[rdata_offset:rdata_offset + 4])
            offset += rdlen
            if value:
                records.append((name.rstrip("."), rtype, value.rstrip(".")))
    except ValueError:
        pass
    return records


def _arpa_name(ip):
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def _ip_from_arpa(name):
    suffix = ".in-addr.arpa"
    name = name.lower().rstrip(".")
    if not name.endswith(suffix):
        return None
    parts = name[:-len(suffix)].split(".")
    if len(parts) != 4:
        return None
    try:
        ip = ".".join(reversed(parts))
        ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    return ip


# ---------------------------------------------------------------------------
# Risoluzione nomi
# ---------------------------------------------------------------------------


def mdns_lookup(ips, local_ip, timeout=2.5):
    """Query PTR inverse mDNS (Bonjour) per ogni IP."""
    results = {}
    if not ips:
        return results
    wanted = set(ips)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
            )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        except OSError:
            pass
        sock.bind(("", 0))
        for ip in ips:
            packet = _dns_query_bytes(_arpa_name(ip), TYPE_PTR, txid=0)
            try:
                sock.sendto(packet, MDNS_GROUP)
            except OSError:
                continue
        deadline = time.time() + timeout
        while time.time() < deadline:
            sock.settimeout(max(0.05, deadline - time.time()))
            try:
                data, _ = sock.recvfrom(9000)
            except (socket.timeout, OSError):
                break
            _, records = _dns_parse(data)
            for name, rtype, value in records:
                if rtype != TYPE_PTR:
                    continue
                ip = _ip_from_arpa(name)
                if ip in wanted and ip not in results and value:
                    results[ip] = value
    finally:
        sock.close()
    return results


def mdns_services_lookup(ips, local_ip, timeout=2.5):
    """Scopre i servizi mDNS più comuni per ricavare nomi descrittivi."""
    results = {}
    if not ips:
        return results
    wanted = set(ips)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
            )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        except OSError:
            pass
        sock.bind(("", 0))
        for service in MDNS_SERVICES:
            packet = _dns_query_bytes(service, TYPE_PTR, txid=0)
            try:
                sock.sendto(packet, MDNS_GROUP)
            except OSError:
                pass
        deadline = time.time() + timeout
        ptrs = []
        srvs = {}
        a_map = {}
        while time.time() < deadline:
            sock.settimeout(max(0.05, deadline - time.time()))
            try:
                data, _ = sock.recvfrom(9000)
            except (socket.timeout, OSError):
                break
            for name, rtype, value in _dns_parse_all(data):
                if rtype == TYPE_PTR:
                    ptrs.append((name, value))
                elif rtype == TYPE_SRV:
                    srvs[name.lower()] = value.lower()
                elif rtype == TYPE_A:
                    a_map[name.lower()] = value
    finally:
        sock.close()

    candidates = {}
    for service, instance in ptrs:
        service = service.lower()
        target = srvs.get(instance.lower())
        if not target:
            continue
        ip = a_map.get(target)
        if ip not in wanted or ip in results:
            continue
        suffix = "." + service
        if instance.lower().endswith(suffix):
            label = instance[:-len(suffix)]
        else:
            label = instance.split(".")[0]
        label = re.sub(r"^[0-9A-Fa-f]{12}@", "", label)
        label = re.sub(r"\s+", " ", label).strip()
        if not label or len(label) > 40:
            continue
        if re.fullmatch(r"[0-9A-Fa-f-]{16,}", label):
            continue
        candidates.setdefault(ip, {})[service] = label

    for ip, by_service in candidates.items():
        for service in MDNS_SERVICES:
            if service in by_service:
                results[ip] = by_service[service]
                break
    return results


def _nbstat_name(data):
    """Estrae il nome workstation da una risposta NBNS Node Status."""
    if len(data) < 12:
        return None
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if not (flags & 0x8000) or an < 1:
        return None
    offset = 12
    try:
        for _ in range(qd):
            _, offset = _dns_read_name(data, offset)
            offset += 4
        _, offset = _dns_read_name(data, offset)
        if offset + 10 > len(data):
            return None
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if rtype != 0x0021 or offset + rdlen > len(data):
            return None
        rdata = data[offset:offset + rdlen]
    except ValueError:
        return None
    if not rdata:
        return None
    count = rdata[0]
    if count == 0:
        count = (len(rdata) - 1) // 18
    entries = []
    for i in range(count):
        chunk = rdata[1 + i * 18:1 + (i + 1) * 18]
        if len(chunk) < 18:
            break
        raw_name = chunk[:15].decode("ascii", "replace").rstrip(" \x00")
        suffix = chunk[15]
        name_flags = struct.unpack("!H", chunk[16:18])[0]
        if raw_name and raw_name != "*":
            entries.append((raw_name, suffix, name_flags))
    for raw_name, suffix, name_flags in entries:
        if suffix == 0x00 and not (name_flags & 0x8000):
            return raw_name
    for raw_name, suffix, name_flags in entries:
        if suffix == 0x20 and not (name_flags & 0x8000):
            return raw_name
    for raw_name, _, name_flags in entries:
        if not (name_flags & 0x8000):
            return raw_name
    return None


def nbns_lookup(ips, timeout=1.5):
    """Node Status query NetBIOS (UDP 137) per ogni IP."""
    results = {}
    if not ips:
        return results
    wanted = set(ips)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 0))
    query = (
        struct.pack("!HHHHHH", 0x4E42, 0x0000, 1, 0, 0, 0)
        + b"\x20" + b"CK" + b"AA" * 15 + b"\x00"
        + struct.pack("!HH", 0x0021, 0x0001)
    )
    try:
        for ip in ips:
            try:
                sock.sendto(query, (ip, 137))
            except OSError:
                pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            sock.settimeout(max(0.05, deadline - time.time()))
            try:
                data, addr = sock.recvfrom(2048)
            except (socket.timeout, OSError):
                break
            src = addr[0]
            if src not in wanted or src in results:
                continue
            name = _nbstat_name(data)
            if name:
                results[src] = name
    finally:
        sock.close()
    return results


def _nameservers():
    servers = []
    try:
        with open("/etc/resolv.conf", "r") as handle:
            for line in handle:
                line = line.strip()
                if not line.startswith("nameserver"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                try:
                    ipaddress.IPv4Address(parts[1])
                except ValueError:
                    continue
                if parts[1] not in servers:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def dns_lookup(ips, timeout=1.2):
    """Query PTR inverse verso il resolver di sistema (di solito il router)."""
    results = {}
    servers = _nameservers()
    if not ips or not servers:
        return results
    server = servers[0]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 0))
    txids = {}
    try:
        for ip in ips:
            txid = random.randint(1, 0xFFFE)
            while txid in txids:
                txid = random.randint(1, 0xFFFE)
            txids[txid] = ip
            packet = _dns_query_bytes(_arpa_name(ip), TYPE_PTR, txid=txid, rd=True)
            try:
                sock.sendto(packet, (server, 53))
            except OSError:
                pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            sock.settimeout(max(0.05, deadline - time.time()))
            try:
                data, addr = sock.recvfrom(2048)
            except (socket.timeout, OSError):
                break
            if addr[0] != server:
                continue
            txid, records = _dns_parse(data)
            ip = txids.get(txid)
            if not ip or ip in results:
                continue
            for _, rtype, value in records:
                if rtype == TYPE_PTR and value:
                    results[ip] = value
                    break
    finally:
        sock.close()
    return results


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)


def _fetch_upnp_name(url):
    request = urllib.request.Request(url, headers={"User-Agent": "rasp-gui"})
    with _NO_REDIRECT_OPENER.open(request, timeout=1.5) as response:
        raw = response.read(200000)
    root = ElementTree.fromstring(raw)
    friendly = ""
    model = ""
    for element in root.iter():
        if not isinstance(element.tag, str):
            continue
        tag = element.tag.rsplit("}", 1)[-1].lower()
        text = (element.text or "").strip()
        if not text:
            continue
        if tag == "friendlyname" and not friendly:
            friendly = text
        elif tag == "modelname" and not model:
            model = text
    for candidate in (friendly, model):
        candidate = re.sub(r"\s+", " ", candidate).strip()
        if candidate and candidate.lower() not in ("unknown", "n/a", "none"):
            return candidate[:60]
    return None


def ssdp_lookup(ip_set, local_ip, timeout=3.0):
    """SSDP/UPnP: M-SEARCH e lettura di friendlyName/modelName."""
    results = {}
    if not ip_set:
        return results
    locations = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        try:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
            )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        except OSError:
            pass
        try:
            sock.bind((local_ip, 0))
        except OSError:
            sock.bind(("", 0))
        message = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode("ascii")
        for _ in range(2):
            try:
                sock.sendto(message, SSDP_GROUP)
            except OSError:
                pass
            time.sleep(0.2)
        deadline = time.time() + timeout
        while time.time() < deadline:
            sock.settimeout(max(0.05, deadline - time.time()))
            try:
                data, addr = sock.recvfrom(8192)
            except (socket.timeout, OSError):
                break
            src = addr[0]
            if src not in ip_set:
                continue
            text = data.decode("latin-1", "replace")
            location = None
            for line in text.splitlines():
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[1].strip()
                    break
            if not location:
                continue
            try:
                parsed = urlparse(location)
            except ValueError:
                continue
            if parsed.scheme != "http" or parsed.hostname not in ip_set:
                continue
            urls = locations.setdefault(src, [])
            if location not in urls and len(urls) < 2:
                urls.append(location)
    finally:
        sock.close()
    if not locations:
        return results

    def task(item):
        ip, url = item
        return ip, _fetch_upnp_name(url)

    jobs = [(ip, urls[0]) for ip, urls in locations.items()]
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(task, job) for job in jobs]
        for future in as_completed(futures):
            try:
                ip, name = future.result()
            except Exception:
                continue
            if name and ip not in results:
                results[ip] = name
    return results


def resolve_names(ips, local_ip):
    """Interroga in parallelo mDNS, servizi mDNS, NetBIOS, DNS e SSDP/UPnP."""
    tasks = {
        "ssdp": lambda: ssdp_lookup(set(ips), local_ip),
        "mdns": lambda: mdns_lookup(ips, local_ip),
        "mdns_services": lambda: mdns_services_lookup(ips, local_ip),
        "nbns": lambda: nbns_lookup(ips),
        "dns": lambda: dns_lookup(ips),
    }
    results = {}
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = {pool.submit(fn): key for key, fn in tasks.items()}
        for future in as_completed(futures):
            key = futures[future]
            try:
                results[key] = future.result()
            except Exception:
                results[key] = {}
    return results


def choose_name(ip, found):
    mdns_name = found.get("mdns", {}).get(ip)
    short_mdns = mdns_name if mdns_name and len(mdns_name) <= 28 else None
    long_mdns = mdns_name if mdns_name and len(mdns_name) > 28 else None
    for value in (
        found.get("ssdp", {}).get(ip),
        short_mdns,
        found.get("mdns_services", {}).get(ip),
        long_mdns,
        found.get("nbns", {}).get(ip),
        found.get("dns", {}).get(ip),
    ):
        if value:
            return value.strip().rstrip(".")
    return None


# ---------------------------------------------------------------------------
# Rete e scansione ARP
# ---------------------------------------------------------------------------


def iface_netmask(iface):
    """Netmask IPv4 dell'interfaccia (Linux ioctl, fallback /24)."""
    try:
        import fcntl

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            request = struct.pack("256s", iface[:15].encode("utf-8"))
            result = fcntl.ioctl(sock.fileno(), SIOCGIFNETMASK, request)
            return socket.inet_ntoa(result[20:24])
        finally:
            sock.close()
    except Exception:
        return "255.255.255.0"


def arp_scan(iface, my_ip, my_mac, hosts, timeout=1.5, retry=1):
    live = {}
    for start in range(0, len(hosts), 254):
        batch = hosts[start:start + 254]
        packets = [
            Ether(dst=BROADCAST_MAC, src=my_mac)
            / ARP(op="who-has", hwsrc=my_mac, psrc=my_ip, pdst=ip)
            for ip in batch
        ]
        try:
            answers, _ = srp(
                packets, iface=iface, timeout=timeout, retry=retry, verbose=0
            )
        except Exception as exc:
            raise RuntimeError("Scansione ARP fallita: {}".format(exc))
        for _, reply in answers:
            try:
                ip = reply[ARP].psrc
                mac = reply[ARP].hwsrc.lower()
            except (AttributeError, IndexError):
                continue
            if ip and mac and mac != "00:00:00:00:00:00":
                live[ip] = mac
    return live


def _fit(text, width):
    if len(text) > width:
        return text[:width - 1] + "\u2026"
    return text


def main():
    parser = argparse.ArgumentParser(
        description="Elenca i dispositivi presenti nella rete locale."
    )
    parser.add_argument(
        "--iface",
        help="interfaccia di rete (default: quella della route di default)",
    )
    parser.add_argument(
        "--no-names",
        action="store_true",
        help="non risolvere i nomi (più veloce)",
    )
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Serve root per la scansione ARP (socket raw). Rilancia con sudo.")

    started = time.time()
    default_iface, default_ip, _ = conf.route.route("0.0.0.0")
    iface = args.iface or default_iface
    my_ip = get_if_addr(iface) if args.iface else default_ip
    if not my_ip or my_ip == "0.0.0.0":
        iface = default_iface
        my_ip = default_ip
    if not my_ip or my_ip == "0.0.0.0":
        sys.exit("Nessun indirizzo IPv4 trovato sull'interfaccia {}.".format(iface))
    my_mac = get_if_hwaddr(iface).lower()

    netmask = iface_netmask(iface)
    try:
        network = ipaddress.IPv4Interface("{}/{}".format(my_ip, netmask)).network
    except ValueError:
        sys.exit("Netmask non valida per {}: {}".format(iface, netmask))

    if network.num_addresses > 1024:
        original = str(network)
        network = ipaddress.IPv4Network("{}/24".format(my_ip), strict=False)
    else:
        original = None

    hosts = [str(ip) for ip in network.hosts()]

    print("Interfaccia: {} \u00b7 IP {} \u00b7 MAC {}".format(iface, my_ip, my_mac))
    print("Rete: {} ({} indirizzi)".format(network, len(hosts)))
    if original:
        print(
            "Nota: rete {} troppo ampia, limito la scansione a {}.".format(
                original, network
            )
        )
    print("Scansione ARP in corso...", flush=True)
    try:
        live = arp_scan(iface, my_ip, my_mac, hosts)
    except RuntimeError as exc:
        sys.exit(str(exc))

    live[my_ip] = my_mac
    ips = sorted(live, key=lambda value: ipaddress.IPv4Address(value))
    print("Trovati {} dispositivi.".format(len(ips)), flush=True)

    found = {}
    if not args.no_names:
        print("Risolvo i nomi (mDNS, NetBIOS, DNS, UPnP)...", flush=True)
        targets = [ip for ip in ips if ip != my_ip] or ips
        found = resolve_names(targets, my_ip)

    own_name = socket.gethostname() or "questo Pi"
    rows = []
    for ip in ips:
        mac = live.get(ip) or "-"
        if ip == my_ip:
            name = "{} (questo Pi)".format(own_name)
        else:
            name = choose_name(ip, found) or "sconosciuto"
        rows.append((ip, name, mac))

    ip_width = max([2] + [len(row[0]) for row in rows])
    name_width = max([4] + [len(row[1]) for row in rows])
    name_width = min(name_width, 26)
    header = "{:<{iw}}  {:<{nw}}  {}".format(
        "IP", "NOME", "MAC", iw=ip_width, nw=name_width
    )
    print("")
    print(header)
    print("-" * len(header))
    for ip, name, mac in rows:
        print(
            "{:<{iw}}  {:<{nw}}  {}".format(
                ip, _fit(name, name_width), mac, iw=ip_width, nw=name_width
            )
        )
    print("")
    print(
        "Scansione completata in {:.1f} s ({} dispositivi).".format(
            time.time() - started, len(rows)
        )
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScansione interrotta.")
        sys.exit(130)
