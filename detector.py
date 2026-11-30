import ipaddress
import re
from urllib.parse import urlparse

TLD_BERISIKO = {
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".click",
    ".zip",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "s.id",
}

KATA_KUNCI_PANCINGAN = (
    "login",
    "verify",
    "verifikasi",
    "update",
    "akun",
    "password",
    "reset",
    "secure",
    "bank",
    "hadiah",
    "klaim",
)


def normalisasi_url(url_mentah: str) -> str:
    url_bersih = url_mentah.strip()
    if "://" not in url_bersih:
        url_bersih = "http://" + url_bersih
    return url_bersih


def adalah_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def cek_phishing(url_mentah: str) -> dict:
    url_normal = normalisasi_url(url_mentah)
    parsed = urlparse(url_normal)

    skema = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path_dan_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    skor = 0
    indikator = []

    if skema != "https":
        skor += 20
        indikator.append("Tidak menggunakan HTTPS (+20)")

    if host and adalah_ip(host):
        skor += 35
        indikator.append("Menggunakan alamat IP sebagai host (+35)")

    if "@" in url_normal:
        skor += 30
        indikator.append("Mengandung karakter '@' pada URL (+30)")

    if host and not adalah_ip(host):
        if host.count(".") >= 3:
            skor += 15
            indikator.append("Memiliki subdomain berlapis (>= 3 titik) (+15)")

        if host.count("-") >= 2:
            skor += 20
            indikator.append("Mengandung banyak tanda hubung '-' pada domain (+20)")

        if "xn--" in host:
            skor += 25
            indikator.append("Mengandung Punycode ('xn--') yang berpotensi menyamarkan karakter (+25)")

        for domain_pendek in SHORTENER_DOMAINS:
            if host == domain_pendek or host.endswith("." + domain_pendek):
                skor += 15
                indikator.append("Menggunakan layanan pemendek URL (tujuan asli tersembunyi) (+15)")
                break

    if len(url_normal) > 75:
        skor += 15
        indikator.append("Panjang URL melebihi 75 karakter (+15)")

    if host and not adalah_ip(host):
        for tld in TLD_BERISIKO:
            if host.endswith(tld):
                skor += 25
                indikator.append(f"Menggunakan TLD berisiko tinggi ({tld}) (+25)")
                break

    if any(kata in path_dan_query for kata in KATA_KUNCI_PANCINGAN):
        skor += 15
        indikator.append("Mengandung kata kunci pancingan pada path/query (+15)")

    if not indikator:
        indikator.append("Tidak ditemukan indikator risiko mencurigakan")

    if skor >= 50:
        status = "Berisiko Tinggi"
        badge_class = "badge-tinggi"
    elif skor >= 25:
        status = "Waspada / Mencurigakan"
        badge_class = "badge-waspada"
    else:
        status = "Relatif Aman"
        badge_class = "badge-aman"

    return {
        "url": url_normal,
        "skor": skor,
        "status": status,
        "badge_class": badge_class,
        "indikator": indikator,
        "jumlah_indikator": len(indikator)
        if indikator != ["Tidak ditemukan indikator risiko mencurigakan"]
        else 0,
    }