#!/usr/bin/env python3
"""Builds the compact list of known phishing hosts that Pocket Shield checks
on the phone.

Sources (both allow commercial use):
  * Phishing.Database, active domains - MIT License
    https://github.com/Phishing-Database/Phishing.Database
  * PhishTank, verified online phish - optional, used when reachable
    https://phishtank.org/

The output holds no host names, only the first 40 bits of the SHA-256 of
each host, sorted and Golomb-Rice coded (about 3 bytes per host). The app
hashes the hosts of the links in a message and looks them up locally, so
nothing about the user ever leaves the phone.

File format "PSPL" version 1 (big-endian):
  0   4  magic "PSPL"
  4   1  format version (1)
  5   1  hash bits (40)
  6   1  Rice parameter k
  7   1  reserved (0)
  8   4  number of hashes
  12  4  build time, seconds since 1970 (UTC)
  16  -  bit stream, most significant bit first. For each hash in ascending
         order: delta to the previous hash (the first one is its own value),
         written as (delta >> k) one-bits, a zero-bit, then the low k bits.

Usage:
  build_phishing_list.py --out phishing-hosts-v1.bin
  build_phishing_list.py --out fixture.bin --hosts-file hosts.txt --time 0

This same script runs every day in the public repository
Ingeniare-Technologies/ingeniare-pocket-shield-data. Keep both copies equal.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import ipaddress
import math
import os
import re
import struct
import sys
import time
import urllib.request
from urllib.parse import urlsplit

# Phishing.Database took its lists out of the GitHub repository in December
# 2026 and serves them from its own site, at most 6 requests a minute.
PHISHING_DATABASE_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
PHISHTANK_URL = "https://data.phishtank.com/data/{key}online-valid.csv.gz"
USER_AGENT = "phishtank/pocket-shield-list-builder"

MAGIC = b"PSPL"
FORMAT_VERSION = 1
HASH_BITS = 40

# Fewer hosts than this means a source is broken: fail instead of publishing
# a nearly empty list that would silently switch the protection off.
MIN_HOSTS = 50_000
# The app refuses bigger lists.
MAX_HOSTS = 1_500_000

# Never listed, and neither is any of their subdomains: big sites, shared
# services where one host name serves millions of pages, link shorteners and
# the official domains of the brands in lib/services/scam/brand_domains.dart.
# A phishing page hosted there cannot be told apart by host name.
# The app has its own copy of the shared services (sharedLinkDomains in
# brand_domains.dart) for phones that still hold an older list.
NEVER_LIST = frozenset("""
google.com google.es google.com.br google.com.mx goo.gl forms.gle g.co
youtube.com youtu.be gmail.com googlemail.com googleusercontent.com
facebook.com fb.com fb.me messenger.com instagram.com whatsapp.com wa.me
threads.net twitter.com x.com t.co linkedin.com lnkd.in tiktok.com
pinterest.com reddit.com snapchat.com telegram.org t.me telegra.ph
discord.com discord.gg twitch.tv spotify.com wikipedia.org wikimedia.org
microsoft.com live.com outlook.com office.com office365.com hotmail.com
msn.com bing.com skype.com sharepoint.com onedrive.com 1drv.ms azure.com
windows.net microsoftonline.com apple.com icloud.com me.com
amazon.com amazon.es amazon.com.mx amazon.com.br amazon.co.uk amazon.de
amzn.to amzn.eu yahoo.com yahoo.es dropbox.com box.com wetransfer.com
we.tl mega.nz mediafire.com github.com gitlab.com bitbucket.org
wordpress.com wordpress.org medium.com tumblr.com notion.so notion.site
canva.com adobe.com zoom.us docusign.com docusign.net typeform.com
jotform.com surveymonkey.com mailchi.mp linktr.ee ebay.com ebay.es
aliexpress.com alibaba.com temu.com shein.com booking.com airbnb.com
airbnb.es uber.com netflix.com disneyplus.com hbo.com primevideo.com
paypal.com paypal.es paypal.me stripe.com wise.com revolut.com
cloudflare.com akamai.com fastly.net archive.org ipfs.io
bit.ly tinyurl.com t.ly cutt.ly is.gd ow.ly rebrand.ly shorturl.at rb.gy
tiny.cc v.gd acortar.link goo.su qrco.de
correos.es correos.com dgt.es dgt.gob.es agenciatributaria.gob.es
agenciatributaria.es hacienda.gob.es seg-social.es seg-social.gob.es
seur.com mrw.es gls-spain.es gls-group.eu gls-group.com dhl.com dhl.es
dhl.de bancosantander.es santander.com santander.com.mx santander.com.br
bbva.es bbva.com bbva.mx bbva.com.co bbva.pe caixabank.es caixabank.com
bancsabadell.com sabadell.com unicajabanco.es openbank.es bizum.es
endesa.com endesa.es iberdrola.es iberdrola.com naturgy.es naturgy.com
movistar.es movistar.com telefonica.com vodafone.es vodafone.com orange.es
orange.com mercadolibre.com mercadolibre.com.mx mercadolibre.com.ar
mercadolibre.com.co mercadolibre.cl mercadopago.com mercadopago.com.mx
mercadopago.com.ar mercadopago.com.br bancolombia.com banamex.com
sat.gob.mx afip.gob.ar nubank.com.br nu.com.mx nu.com.co itau.com.br
bradesco.com.br caixa.gov.br correios.com.br gov.br gob.es gob.mx
correosexpress.com correosexpress.pt nacex.es nacex.com fedex.com ups.com
usps.com santander.co.uk santanderconsumer.es lacaixa.es ing.es ing.com
ingdirect.es bankinter.com bankinter.es abanca.com kutxabank.es ibercaja.es
revolut.com paypalobjects.com endesaclientes.com endesax.com movistarplus.es
amazon.fr amazon.it amazon.nl amazon.pt mercadona.es mercadona.com
wallapop.com vinted.es vinted.com vinted.pt microsoft365.com windows.com
share.google search.app g.page page.link app.link onelink.me a.co aka.ms
pin.it redd.it spoti.fi apple.co ebay.us lnk.to dub.sh s.id u.to surl.li
bit.do tiny.one urlz.fr zpr.io vo.la 2cm.es cutt.us shorturl.asia x.gd
buff.ly l.ead.me qr.link tr.ee flow.page beacons.ai bio.link taplink.cc
campsite.bio msha.ke mandrillapp.com linkprotect.cudasvc.com
""".split())

# Hosting platforms where every customer gets a subdomain: the subdomain is
# listed, the platform itself (and "www.") never is.
PLATFORM_ROOTS = frozenset("""
duckdns.org appspot.com pages.dev webflow.io vercel.app weeblysite.com
weebly.com 000webhostapp.com github.io r2.dev web.app glitch.me netlify.app
workers.dev dweb.link godaddysites.com square.site gitbook.io
firebaseapp.com repl.co blogspot.com wixsite.com wixstudio.com plesk.page
pantheonsite.io cf-ipfs.com amazonaws.com ddns.net azurewebsites.net
cloudfront.net herokuapp.com onrender.com fly.dev surge.sh myshopify.com
wpengine.com wpenginepowered.com framer.app framer.website carrd.co
webcindario.com sites.google.com backblazeb2.com digitaloceanspaces.com
translate.goog ngrok.io ngrok-free.app trycloudflare.com zapto.org
hopto.org sytes.net no-ip.org s3.amazonaws.com storage.googleapis.com
""".split())

# Top-level domains run by one company, which owns every site under them:
# "share.google" is Google's link shortener.
SINGLE_OWNER_TLDS = frozenset({"google"})

_PUBLIC_SECOND_LEVEL = frozenset(
    "com co gob gov org net edu ac or ne go my biz web".split()
)
_HOST_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,23}$")


def normalize_host(raw: str) -> str | None:
    """Lower-case host without "www.", or None when it must not be listed."""
    host = raw.strip().strip(".").lower()
    if host.startswith("www."):
        host = host[4:]
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        return None  # also drops IP addresses: the app flags those by rule
    labels = host.split(".")
    if labels[-1] in SINGLE_OWNER_TLDS:
        return None
    if len(labels) == 2 and labels[0] in _PUBLIC_SECOND_LEVEL and len(labels[1]) == 2:
        return None  # "com.br": a public suffix, not a site
    if host in PLATFORM_ROOTS:
        return None
    for i in range(len(labels) - 1):
        suffix = ".".join(labels[i:])
        if suffix in PLATFORM_ROOTS:
            break  # customer subdomain of a hosting platform: keep
        if suffix in NEVER_LIST:
            return None
    return host


def host_of_url(url: str) -> str | None:
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return None
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def host_hash(host: str) -> int:
    digest = hashlib.sha256(host.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") >> (64 - HASH_BITS)


def rice_parameter(count: int) -> int:
    """Close to optimal k for `count` uniform hashes of HASH_BITS bits."""
    if count <= 0:
        return 0
    mean_gap = (1 << HASH_BITS) / count
    return max(0, min(HASH_BITS, int(math.floor(math.log2(mean_gap * 0.69))) + 1))


def encode(hashes: list[int], build_time: int) -> bytes:
    hashes = sorted(set(hashes))
    k = rice_parameter(len(hashes))
    bits: list[str] = []
    prev = 0
    for h in hashes:
        delta = h - prev
        prev = h
        bits.append("1" * (delta >> k) + "0")
        if k:
            bits.append(format(delta & ((1 << k) - 1), "0%db" % k))
    stream = "".join(bits)
    stream += "0" * (-len(stream) % 8)
    body = int(stream, 2).to_bytes(len(stream) // 8, "big") if stream else b""
    header = MAGIC + struct.pack(
        ">BBBBII", FORMAT_VERSION, HASH_BITS, k, 0, len(hashes), build_time
    )
    return header + body


def decode(data: bytes) -> tuple[list[int], int]:
    """Inverse of encode(); used to verify the file before publishing it."""
    if data[:4] != MAGIC:
        raise ValueError("bad magic")
    version, bits, k, _, count, build_time = struct.unpack(">BBBBII", data[4:16])
    if version != FORMAT_VERSION or bits != HASH_BITS:
        raise ValueError("unsupported format")
    total = (len(data) - 16) * 8
    stream = format(int.from_bytes(data[16:], "big"), "0%db" % total) if total else ""
    pos = 0
    out = []
    prev = 0
    for _ in range(count):
        zero = stream.find("0", pos)
        if zero < 0 or zero + 1 + k > total:
            raise ValueError("truncated")
        low = int(stream[zero + 1 : zero + 1 + k], 2) if k else 0
        prev += ((zero - pos) << k) | low
        pos = zero + 1 + k
        out.append(prev)
    return out, build_time


def fetch(url: str, timeout: int = 180) -> bytes:
    """Downloads `url`. Text lists are asked for compressed, as their
    source requests; the result is always the plain file."""
    headers = {"User-Agent": USER_AGENT}
    if not url.endswith(".gz"):
        headers["Accept-Encoding"] = "gzip"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read()
        if response.headers.get("Content-Encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
        return body


def phishing_database_hosts() -> list[str]:
    text = fetch(PHISHING_DATABASE_URL).decode("utf-8", errors="replace")
    return text.splitlines()


def phishtank_hosts(key: str) -> list[str]:
    raw = fetch(PHISHTANK_URL.format(key=key + "/" if key else ""))
    text = gzip.decompress(raw).decode("utf-8", errors="replace")
    hosts = []
    for row in csv.DictReader(io.StringIO(text)):
        if row.get("verified", "yes") != "yes" or row.get("online", "yes") != "yes":
            continue
        host = host_of_url(row.get("url", ""))
        if host:
            hosts.append(host)
    return hosts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--hosts-file",
        help="read hosts from this text file instead of downloading (tests)",
    )
    parser.add_argument("--time", type=int, help="build time to write (tests)")
    args = parser.parse_args()

    stats = {}
    if args.hosts_file:
        with open(args.hosts_file, encoding="utf-8") as f:
            raw_hosts = f.read().splitlines()
        stats["file"] = len(raw_hosts)
        minimum = 0
    else:
        raw_hosts = phishing_database_hosts()
        stats["Phishing.Database"] = len(raw_hosts)
        try:
            tank = phishtank_hosts(os.environ.get("PHISHTANK_APP_KEY", ""))
            stats["PhishTank"] = len(tank)
            raw_hosts += tank
        except Exception as error:  # PhishTank rate-limits and is often down
            print(f"warning: PhishTank skipped: {error}", file=sys.stderr)
            stats["PhishTank"] = 0
        minimum = MIN_HOSTS

    hosts = {h for h in map(normalize_host, raw_hosts) if h}
    if not minimum <= len(hosts) <= MAX_HOSTS:
        print(f"error: {len(hosts)} hosts is outside the safe range", file=sys.stderr)
        return 1

    hashes = sorted({host_hash(h) for h in hosts})
    build_time = int(time.time()) if args.time is None else args.time
    data = encode(hashes, build_time)
    if decode(data) != (hashes, build_time):
        print("error: the file does not decode back to the same list", file=sys.stderr)
        return 1
    with open(args.out, "wb") as f:
        f.write(data)
    print(
        f"sources: {stats}; listed hosts: {len(hosts)}; "
        f"file: {len(data)} bytes -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
