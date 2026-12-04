"""Heurísticas de reputación de dominios (señales para el analista; NO bloquean por sí solas)."""
from __future__ import annotations

import ipaddress
import math
from collections import Counter

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim",
    "work", "support", "rest", "loan", "cyou", "icu", "sbs", "cfd", "monster", "buzz",
}

# Infraestructura legítima con nombres aleatorios (evita falsos positivos de entropía).
CDN_SAFE = {
    "cloudfront.net", "akamaihd.net", "akamaiedge.net", "azureedge.net", "fastly.net",
    "amazonaws.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "trafficmanager.net",
    "windows.net", "msedge.net", "cloudflare.com", "cloudflare.net", "edgekey.net",
    "github.io", "githubusercontent.com", "vercel.app", "netlify.app", "workers.dev",
}

BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me", "paypalobjects.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com",
                  "windows.com", "windows.net", "azure.com", "azureedge.net", "msn.com", "bing.com",
                  "skype.com", "sharepoint.com", "onedrive.com", "xbox.com", "msedge.net",
                  "windowsupdate.com", "msftconnecttest.com", "visualstudio.com"),
    "outlook": ("outlook.com", "office365.com", "office.com", "live.com", "microsoft.com"),
    "google": ("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com",
               "gmail.com", "googlevideo.com", "ggpht.com", "googlesyndication.com", "gvt1.com"),
    "apple": ("apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com"),
    "icloud": ("icloud.com", "apple.com"),
    "amazon": ("amazon.com", "amazonaws.com", "amazon-adsystem.com", "media-amazon.com",
               "ssl-images-amazon.com"),
    "netflix": ("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"),
    "facebook": ("facebook.com", "fbcdn.net", "fb.com", "facebook.net", "fbsbx.com"),
    "instagram": ("instagram.com", "cdninstagram.com"),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com", "licdn.com"),
    "dropbox": ("dropbox.com", "dropboxusercontent.com", "dropboxstatic.com"),
    "binance": ("binance.com", "binance.us", "bnbstatic.com"),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "steam": ("steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com",
              "steamusercontent.com"),
    "discord": ("discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media"),
    "github": ("github.com", "githubusercontent.com", "github.io", "githubassets.com", "githubapp.com"),
    "bbva": ("bbva.com",),
    "santander": ("santander.com",),
    "bancolombia": ("bancolombia.com", "grupobancolombia.com"),
}

_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}

_WEIGHTS = {
    "suplantación-marca": 3, "punycode": 2, "alta-entropía": 2, "tld-riesgo": 1,
    "muy-largo": 1, "muchos-subdominios": 1, "ip-directa": 1,
}


def _entropy(text: str) -> float:
    counts = Counter(text)
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def registrable(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_official(host: str, officials: tuple[str, ...]) -> bool:
    return any(host == o or host.endswith("." + o) for o in officials)


def analyze_domain(domain: str) -> list[str]:
    try:
        ipaddress.ip_address(domain)
        return ["ip-directa"]
    except ValueError:
        pass

    flags: list[str] = []
    labels = domain.split(".")
    tld = labels[-1]
    reg = registrable(domain)
    reg_labels = reg.split(".")
    sld = reg_labels[-2] if len(reg_labels) >= 2 else reg

    if any(label.startswith("xn--") for label in labels):
        flags.append("punycode")
    if tld in SUSPICIOUS_TLDS:
        flags.append("tld-riesgo")

    tokens = set(domain.replace("-", ".").split("."))
    for brand, officials in BRANDS.items():
        if brand in tokens and not _is_official(domain, officials):
            if not (sld == brand and tld not in SUSPICIOUS_TLDS):
                flags.append("suplantación-marca")
                break

    if reg not in CDN_SAFE:
        for label in labels[:-1]:
            if len(label) >= 12 and any(ch.isdigit() for ch in label) and _entropy(label) >= 3.5:
                flags.append("alta-entropía")
                break

    if len(domain) > 70:
        flags.append("muy-largo")
    if len(labels) >= 6:
        flags.append("muchos-subdominios")
    return flags


def risk_level(flags: list[str]) -> str:
    score = sum(_WEIGHTS.get(f, 1) for f in flags)
    if score >= 3:
        return "alto"
    if score == 2:
        return "medio"
    if score == 1:
        return "bajo"
    return "ninguno"
