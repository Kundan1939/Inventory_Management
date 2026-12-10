"""
AI Hardware Intelligence Engine for IT Asset Manager
Provides zero-API-key AI specification inference, brand detection, serial parsing,
and NLP spec extraction for ALL major IT brands:
Dell, HP, Lenovo, Apple, Asus, Acer, Microsoft Surface, Samsung, Toshiba/Dynabook,
MSI, LG, Cisco, Ubiquiti, Canon, Brother, Epson, and generic devices.
Works 100% offline with optional free Wikipedia/Open-Registry enrichment.
"""

import base64
import calendar
import csv
import io
import json
import os
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from datetime import UTC, date, datetime
from html import unescape

# -------------------------------------------------------------
# 1. COMPREHENSIVE BRAND TAXONOMY & SERIAL RECOGNIZERS
# -------------------------------------------------------------

BRAND_PATTERNS = [
    # Apple
    {
        "brand": "Apple",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(macbook\s*(pro|air)?|imac|mac\s*mini|mac\s*studio|mac\s*pro|ipad|iphone)\b",
            r"\b(a\d{4})\b",  # e.g. A2338, A1706, A2141
            r"^(c02|fvf|dnp|g88|c1m|c2v|h0[0-9a-z])[0-9a-z]{8,9}$"
        ]
    },
    # Dell
    {
        "brand": "Dell Inc.",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(dell|latitude|optiplex|vostro|inspiron|precision|xps|alienware|poweredge)\b",
            r"^[a-z0-9]{7}$",  # Dell 7-char alphanumeric service tag
            r"\b(p24\d{2}[a-z]?|p27\d{2}[a-z]?|u27\d{2}[a-z]?)\b" # Dell monitors
        ]
    },
    # Lenovo
    {
        "brand": "Lenovo",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(lenovo|thinkpad|ideapad|thinkcentre|thinkstation|thinksystem|legion|yoga)\b",
            r"^(pf|mp|1s|lr)[0-9a-z]{6,}", # Lenovo serial prefixes
            r"\b(20[a-z0-9]{2}|21[a-z0-9]{2}|82[a-z0-9]{2})\b" # Lenovo 4-digit MTM
        ]
    },
    # HP
    {
        "brand": "HP",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(hp|hewlett[\s-]packard|elitebook|probook|zbook|pavilion|envy|spectre|omen|victus|prodesk|elitedesk|proliant|laserjet)\b",
            r"^(cnd|5cd|5cg|czc|cnu|2ce|3ce|4ce)[0-9a-z]{7}", # HP serial formats
            r"#[a-z0-9]{3}\b" # HP SKU option code (e.g. #ABA)
        ]
    },
    # Asus
    {
        "brand": "ASUS",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(asus|zenbook|vivobook|rog\s*(strix|zephyrus)?|tuf\s*gaming|expertbook)\b",
            r"^[a-z0-9]{2}[nprt][0-9a-z]{11}$"
        ]
    },
    # Acer
    {
        "brand": "Acer",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(acer|aspire|swift|spin|nitro|predator|travelmate|veriton|extensa)\b",
            r"^[a-z0-9]{22}$" # Acer 22-digit serial
        ]
    },
    # Microsoft Surface
    {
        "brand": "Microsoft",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(surface\s*(pro|laptop|book|go|studio|duo)?)\b",
            r"^\d{12}$" # Surface 12-digit serial
        ]
    },
    # Samsung
    {
        "brand": "Samsung",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(samsung|galaxy\s*book|galaxy\s*tab|odyssey)\b"
        ]
    },
    # Toshiba / Dynabook
    {
        "brand": "Dynabook / Toshiba",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(toshiba|dynabook|portégé|portege|tecra|satellite)\b"
        ]
    },
    # MSI
    {
        "brand": "MSI",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(msi|modern|prestige|stealth|raider|titan|katana|cyborg)\b"
        ]
    },
    # LG
    {
        "brand": "LG",
        "asset_type": "Laptop",
        "patterns": [
            r"\b(lg\s*gram|ultragear|ultrafine)\b"
        ]
    },
    # Network: Cisco
    {
        "brand": "Cisco Systems",
        "asset_type": "Network",
        "patterns": [
            r"\b(cisco|catalyst|meraki|nexus|aironet|ironport)\b",
            r"\b(ws-c\d{4}|c9200|c9300|c2960|c3850)\b"
        ]
    },
    # Network: Ubiquiti
    {
        "brand": "Ubiquiti Networks",
        "asset_type": "Network",
        "patterns": [
            r"\b(ubiquiti|unifi|edgerouter|edgeswitch|u6-pro|u6-lite|udm-pro)\b"
        ]
    },
    # Network: MikroTik / Fortinet / TP-Link / Netgear
    {
        "brand": "MikroTik",
        "asset_type": "Network",
        "patterns": [r"\b(mikrotik|routerboard|crs\d{3}|rb\d{3,4})\b"]
    },
    {
        "brand": "Fortinet",
        "asset_type": "Network",
        "patterns": [r"\b(fortinet|fortigate|fg-\d{2,3}[a-z]?)\b"]
    },
    {
        "brand": "TP-Link",
        "asset_type": "Network",
        "patterns": [r"\b(tp[\s-]link|omada|archer|deco)\b"]
    },
    # Printers: Brother, Canon, Epson, Xerox
    {
        "brand": "Brother",
        "asset_type": "Printer",
        "patterns": [r"\b(brother|hl-l\d{4}|mfc-l\d{4}|dcp-l\d{4}|mfc|dcp)\b"]
    },
    {
        "brand": "Canon",
        "asset_type": "Printer",
        "patterns": [r"\b(canon|pixma|imagerunner|imageclass|i-sensys)\b"]
    },
    {
        "brand": "Epson",
        "asset_type": "Printer",
        "patterns": [r"\b(epson|ecotank|workforce|surecolor)\b"]
    },
    {
        "brand": "Xerox",
        "asset_type": "Printer",
        "patterns": [r"\b(xerox|versalink|altalink|phaser)\b"]
    },
    # Audio / Video / Conference & Telecom
    {
        "brand": "Avaya",
        "asset_type": "Audio / Conference",
        "patterns": [
            r"\b(avaya|b109|b149|b159|b169|b179|b189|b199|j129|j139|j159|j179|j189|cu360)\b"
        ]
    },
    {
        "brand": "Poly",
        "asset_type": "Audio / Conference",
        "patterns": [
            r"\b(polycom|poly|trio|vvx|soundstation|soundpoint|studio|sync)\b"
        ]
    },
    {
        "brand": "Jabra",
        "asset_type": "Audio / Conference",
        "patterns": [
            r"\b(jabra|speak\s*\d{3}|evolve|panacast|biz\s*\d{4})\b"
        ]
    },
    {
        "brand": "Yealink",
        "asset_type": "Audio / Conference",
        "patterns": [
            r"\b(yealink|cp\d{3}|sip-t\d{2}[a-z]?|t\d{2}[a-z]|meetingbar|mvc\d{3})\b"
        ]
    },
    {
        "brand": "Logitech",
        "asset_type": "Audio / Conference",
        "patterns": [
            r"\b(logitech|rally|meetup|group|connect|tap|brio|ptz\s*pro)\b"
        ]
    }
]

# -------------------------------------------------------------
# 2. NLP SPEC EXTRACTION (CPU, RAM, STORAGE, OS)
# -------------------------------------------------------------

def extract_cpu(text):
    """
    Extracts CPU model name from text (Intel, AMD, Apple Silicon, etc.)
    """
    # Apple Silicon
    m_apple = re.search(r"\b(apple\s*)?(m[1234]\s*(pro|max|ultra)?)\b", text, re.IGNORECASE)
    if m_apple:
        chip = m_apple.group(2).strip().upper()
        return f"Apple {chip}"

    # Intel Core Ultra
    m_ultra = re.search(r"\b(core\s*ultra\s*[579]\s*(\d{3}[a-z]?))\b", text, re.IGNORECASE)
    if m_ultra:
        return f"Intel {m_ultra.group(0).strip().title()}"

    # Intel Core i3 / i5 / i7 / i9 with full code (e.g. i5-1135G7, i7-1165G7, i7 12700H, i9-13900K)
    m_intel = re.search(r"\b(intel\s*)?(core\s*)?(i[3579])[\s-]?(\d{3,5}[a-z0-9]{1,4})\b", text, re.IGNORECASE)
    if m_intel:
        family = m_intel.group(3).lower()
        model_num = m_intel.group(4).upper()
        gen_str = ""
        if len(model_num) >= 4 and model_num[:2].isdigit():
            if model_num[:2] in ['10', '11', '12', '13', '14', '15']:
                gen_str = f"{model_num[:2]}th Gen "
            else:
                gen_str = f"{model_num[0]}th Gen "
        return f"{gen_str}Intel Core {family}-{model_num}".strip()

    # Generic Intel i3/i5/i7/i9 mention
    m_gen_intel = re.search(r"\b(intel\s*)?(core\s*)?(i[3579])\b", text, re.IGNORECASE)
    if m_gen_intel:
        return f"Intel Core {m_gen_intel.group(3).lower()}"

    # Intel Xeon
    m_xeon = re.search(r"\b(intel\s*)?(xeon\s*([eew\d]|silver|gold|bronze|platinum)?\s*[\w\d-]+)\b", text, re.IGNORECASE)
    if m_xeon:
        return f"Intel {m_xeon.group(0).strip().title()}"

    # AMD Ryzen (Ryzen 5 5600U, Ryzen 7 Pro 6850U, Ryzen 7 5800H)
    m_ryzen = re.search(r"\b(amd\s*)?(ryzen\s*[3579](\s*pro)?\s*(\d{4}[a-z]{0,2}))\b", text, re.IGNORECASE)
    if m_ryzen:
        return f"AMD {m_ryzen.group(2).strip()}"

    # Generic AMD Ryzen mention
    m_gen_ryzen = re.search(r"\b(amd\s*)?(ryzen\s*[3579])\b", text, re.IGNORECASE)
    if m_gen_ryzen:
        return f"AMD {m_gen_ryzen.group(2).strip()}"

    # Celeron / Pentium
    m_celeron = re.search(r"\b(intel\s*)?(celeron|pentium(\s*gold)?)\s*[\w\d-]*\b", text, re.IGNORECASE)
    if m_celeron:
        return f"Intel {m_celeron.group(0).strip().title()}"

    return ""

def extract_ram(text):
    """
    Extracts RAM size from text (e.g. 8GB, 16 GB, 32GB DDR4/DDR5).
    Requires explicit GB or RAM tag so it never confuses ports/numbers.
    """
    m = re.search(r"\b([48]|16|24|32|48|64|128)\s*(?:gb|g|gigabytes)\s*(ddr[345]|lpddr[45]x?|ram|unified|memory)?\b", text, re.IGNORECASE)
    if m:
        num = m.group(1)
        type_hint = m.group(2) or ''
        type_str = f" {type_hint.upper()}" if type_hint and type_hint.lower() not in ['ram', 'memory'] else ""
        return f"{num} GB{type_str} RAM"

    # Also match "RAM: 16GB"
    m_rev = re.search(r"\b(?:ram|memory)\s*[:=]?\s*([48]|16|24|32|48|64|128)\s*(?:gb|g)?\b", text, re.IGNORECASE)
    if m_rev:
        return f"{m_rev.group(1)} GB RAM"
    return ""

def extract_storage(text):
    """
    Extracts Storage capacity and type (e.g. 512GB SSD, 1TB NVMe, 256 GB)
    """
    m_tb = re.search(r"\b([1248])\s*(?:tb|t|terabytes)\s*(nvme|ssd|hdd|pcie|emmc|storage|drive)?\b", text, re.IGNORECASE)
    if m_tb:
        num = m_tb.group(1)
        stype = m_tb.group(2) or 'NVMe SSD'
        return f"{num} TB {stype.upper()}"

    m_gb = re.search(r"\b(128|256|500|512)\s*(?:gb|g)\s*(nvme|ssd|hdd|pcie|emmc|storage|drive)?\b", text, re.IGNORECASE)
    if m_gb:
        num = m_gb.group(1)
        stype = m_gb.group(2) or 'SSD'
        return f"{num} GB {stype.upper()}"
    return ""

def extract_os(text):
    """
    Extracts Operating System name from text
    """
    lower = text.lower()
    if 'ubuntu' in lower:
        m = re.search(r"ubuntu\s*(\d{2}\.\d{2}(\.\d)?)?", text, re.IGNORECASE)
        return m.group(0).title() if m else "Ubuntu Linux"
    if 'windows 11' in lower or 'win 11' in lower:
        return "Windows 11 Pro"
    if 'windows 10' in lower or 'win 10' in lower:
        return "Windows 10 Pro"
    if 'macos' in lower or 'mac os' in lower or 'macbook' in lower:
        return "macOS"
    if 'debian' in lower:
        return "Debian Linux"
    if any(k in lower for k in ['redhat', 'rhel', 'centos', 'rocky']):
        return "Enterprise Linux (RHEL)"
    if 'chromeos' in lower or 'chromebook' in lower:
        return "ChromeOS"
    return ""

def extract_asset_type(text, brand=""):
    """
    Identifies device category: Laptop, Desktop, Phone, Headphone, Keyboard, Mouse, Server, Network, Monitor, Printer, Tablet, Audio / Conference
    """
    lower = text.lower()
    if re.search(r"\b(keyboard|keychron|cherry\s*mx|magic\s*keyboard)\b", lower):
        return "Keyboard"
    if re.search(r"\b(mouse|trackball|trackpad|magic\s*mouse)\b", lower):
        return "Mouse"
    if re.search(r"\b(headphone|headphones|earphone|earphones|airpods|headset|earbuds)\b", lower):
        return "Headphone"
    if re.search(r"\b(iphone|pixel|galaxy\s*s\d*|smartphone|mobile\s*phone|android\s*phone)\b", lower) or (
        (re.search(r"\bphone\b", lower) or '话机' in lower) and 'speaker' not in lower
    ):
        return "Phone"
    if re.search(r"\b(speaker|speakerphone|conference|webcam|voip)\b", lower) or '扬声器' in lower or brand in ['Avaya', 'Poly', 'Jabra', 'Yealink']:
        return "Audio / Conference"
    if re.search(r"\b(printer|scanner|laserjet|pixma|ecotank|mfp|mfc|dcp|toner|copier)\b", lower) or brand in ['Brother', 'Canon', 'Epson', 'Xerox']:
        return "Printer"
    if re.search(r"\b(network|switch|switches|router|routers|firewall|catalyst|access\s*point|ap|unifi|gateway|meraki|fortigate|ethernet\s*switch)\b", lower) or brand in ['Cisco Systems', 'Ubiquiti Networks', 'MikroTik', 'Fortinet']:
        return "Network"
    if re.search(r"\b(server|rack|poweredge|proliant|thinksystem|blade|chassis)\b", lower) or re.search(r"\b(xeon|epyc)\b", lower):
        return "Server"
    if re.search(r"\b(laptop|notebook|macbook|ultrabook|thinkpad|elitebook|probook|latitude|inspiron|vostro|vivobook|zenbook|swift|aspire|travelmate|ideapad|legion|pavilion|envy|victus|chromebook)\b", lower):
        return "Laptop"
    if re.search(r"\b(monitor|display|ultrasharp|ultragear|led\s*monitor|lcd\s*monitor|1080p|1440p|4k|p24\d*|p27\d*|u27\d*)\b", lower):
        return "Monitor"
    if re.search(r"\b(desktop|workstation|optiplex|thinkcentre|thinkstation|prodesk|elitedesk|imac|mac\s*mini|mac\s*studio|tower|micro|sff|veriton|esprimo)\b", lower):
        return "Desktop"
    # Desktop motherboard brands/chipsets or desktop-class non-mobile Intel/AMD CPU SKUs
    if re.search(r"\b(gigabyte|asrock|biostar|micro-star|ms-7\w+|asus\s*prime|prime\s*[habz]\d+|tuf\s*gaming|rog\s*strix|[habzx](?:110|250|310|320|360|410|450|460|470|510|520|550|560|570|610|620|650|660|670|760|790)\w*)\b", lower):
        return "Desktop"
    if re.search(r"\bi[3579]-\d{4,5}[fkt]?\b", lower) and not re.search(r"\bi[3579]-\d{4,5}(?:u|p|h|hk|hx|hs|hq|mq|qm|g[147]|ng\d)\b", lower):
        return "Desktop"
    if re.search(r"\b(i[3579]-\d{4,5}(?:u|p|h|hk|hx|hs|hq|g[147])|core\s*ultra\s*\d+\s*\d+[uhv]|apple\s*m[1-5])\b", lower):
        return "Laptop"
    if re.search(r"\b(ipad|galaxy\s*tab|surface\s*go|tablet)\b", lower):
        return "Tablet"
    return "Laptop"

# -------------------------------------------------------------
# 3. FREE OPEN SEARCH / WIKIPEDIA INTELLIGENCE (ZERO API KEY)
# -------------------------------------------------------------

def query_free_hardware_ai(query):
    """
    Queries Wikipedia Open API (100% Free, NO API Key needed) to lookup
    any hardware model, laptop, desktop, server, switch across ALL brands!
    """
    if not query or len(query.strip()) < 3:
        return None

    clean_q = re.sub(r'[^a-zA-Z0-9\s-]', '', query).strip()
    url = f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={urllib.parse.quote(clean_q + ' tech specs')}&utf8=&format=json"

    req = urllib.request.Request(url, headers={
        'User-Agent': 'ITAssetManager/2.0 (OpenHardwareIdentifier; zero_api_engine)'
    })

    try:
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            data = json.loads(resp.read().decode())
            results = data.get('query', {}).get('search', [])
            if results:
                top = results[0]
                raw_snippet = top.get('snippet', '')
                clean_snippet = unescape(re.sub(r'<[^>]+>', '', raw_snippet))
                title = top.get('title', '')
                full_text = f"{title} {clean_snippet}"

                return {
                    'title': title,
                    'snippet': clean_snippet,
                    'inferred_cpu': extract_cpu(full_text),
                    'inferred_ram': extract_ram(full_text),
                    'inferred_storage': extract_storage(full_text),
                    'inferred_type': extract_asset_type(full_text),
                    'source': f"Open Hardware Wiki Intelligence ({title})"
                }
    except Exception:
        pass
    return None

# -------------------------------------------------------------
# 4. MASTER AI INFERENCE FUNCTION (ALL BRANDS WITHOUT API KEY)
# -------------------------------------------------------------

def extract_serial_from_payload(raw_text: str) -> str:
    """
    Extracts a clean serial number or service tag from plain strings, QR URLs,
    JSON payloads, GS1 codes, or labeled OCR/sticker text lines.
    """
    text = (raw_text or "").strip()
    if not text:
        return ""

    # 1. JSON payload inside QR code
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for key in ("serial_number", "serialNumber", "serial", "sn", "service_tag", "serviceTag", "tag", "st"):
                    val = str(obj.get(key) or "").strip()
                    if val and re.fullmatch(r"[A-Za-z0-9._:/-]{4,40}", val):
                        return val.upper() if re.fullmatch(r"[A-Za-z0-9_-]+", val) else val
        except Exception:
            pass

    # 2. URL payload inside QR code (e.g. Lenovo/Dell/HP support QR URLs)
    if re.match(r"^https?://", text, re.IGNORECASE):
        try:
            from urllib.parse import urlparse, parse_qs
            parsed = urlparse(text)
            qs = parse_qs(parsed.query)
            for qk in ("sn", "serial", "serialno", "serial_number", "servicetag", "service_tag", "st", "tag"):
                for k_actual, vals in qs.items():
                    if k_actual.lower() == qk and vals:
                        cand = vals[0].strip()
                        if re.fullmatch(r"[A-Za-z0-9_-]{4,40}", cand):
                            return cand.upper()
            # Common path patterns like /servicetag/3BZL6Q3 or /serial/PF3ABC12
            m_path = re.search(r"/(?:servicetag|service-tag|serial|sn|tag)/([A-Za-z0-9_-]{5,35})(?:/|$)", parsed.path, re.IGNORECASE)
            if m_path:
                return m_path.group(1).upper()
        except Exception:
            pass

    # 3. GS1 Application Identifier (21)<serial>
    m_gs1 = re.search(r"\(21\)([A-Za-z0-9_-]{4,35})", text)
    if m_gs1:
        return m_gs1.group(1).upper()

    # 4. Explicit labeled serial / service tag patterns in QR text or OCR lines
    m_sn = re.search(
        r"\b(?:serial(?:\s*\.?\s*no\.?|\s*number)?|service\s*tag|s\s*/\s*n|s\s*/\s*t|sn)\s*(?:[:#=\-]|(?=\s+[A-Z0-9]{5,}))\s*[:#=\-]?\s*([A-Za-z0-9_-]{5,35})\b",
        text,
        re.IGNORECASE,
    )
    if m_sn:
        cand = m_sn.group(1).strip()
        if cand.upper() not in ("NUMBER", "NO", "CODE", "TAG", "UNKNOWN"):
            return cand.upper()

    # 5. Semicolon/comma separated key=value QR strings (e.g. SN=ABC123;PN=XYZ)
    m_kv = re.search(r"(?:^|[;\s,|])(?:SN|SERIAL|ST)\s*[:=]\s*([A-Za-z0-9_-]{4,35})(?:$|[;\s,|])", text, re.IGNORECASE)
    if m_kv:
        return m_kv.group(1).strip().upper()

    # 6. Plain single-line serial / barcode token
    if "\n" not in text and re.fullmatch(r"[A-Za-z0-9_-]{5,35}", text):
        return text.upper() if any(ch.isalpha() for ch in text) else text

    return ""


def ai_infer_device(input_text, barcode_hint=""):
    """
    Main AI engine. Can take ANY scanned barcode, QR code payload, serial number,
    sticker text snippet, or mixed string and extract all specifications
    without needing brand-specific API keys!
    """
    text = (input_text or "").strip()
    barcode = barcode_hint.strip() if barcode_hint else ""
    parsed_sn = extract_serial_from_payload(barcode or text)
    if not barcode and "\n" not in text and re.fullmatch(r"[A-Za-z0-9_-]{4,35}", text):
        barcode = text
    elif barcode and parsed_sn and (re.match(r"^https?://", barcode, re.IGNORECASE) or "\n" in barcode or barcode.startswith("{")):
        barcode = parsed_sn

    result = {
        "barcode": barcode,
        "manufacturer": "",
        "model": "",
        "serial_number": "",
        "product_code": "",
        "asset_type": "Laptop",
        "cpu": "",
        "ram": "",
        "storage": "",
        "os_name": "",
        "notes": "",
        "ai_confidence": 0.5,
        "source": "AI Zero-API Multi-Brand Engine"
    }

    if not text:
        return result

    # 1. Detect Brand & Serial patterns
    detected_brand = ""
    for b_item in BRAND_PATTERNS:
        for pat in b_item["patterns"]:
            if re.search(pat, text, re.IGNORECASE):
                detected_brand = b_item["brand"]
                result["asset_type"] = b_item["asset_type"]
                break
        if detected_brand:
            break

    result["manufacturer"] = detected_brand

    # 2. Dell Service Tag & Express Code logic
    if re.fullmatch(r"[A-Z0-9]{7}", text.upper()) or (detected_brand == "Dell Inc." and len(text) == 7 and re.fullmatch(r"[A-Z0-9]{7}", text.upper())):
        try:
            express_code = int(text.upper(), 36)
            result["manufacturer"] = "Dell Inc."
            result["serial_number"] = text.upper()
            result["product_code"] = f"Express Service Code: {express_code}"
            result["source"] = "Dell Service Tag AI Decoder"
            result["ai_confidence"] = 0.95
        except Exception:
            pass

    # 3. Apple Model / Serial (e.g. A2338 -> MacBook Pro 13" M1/M2)
    m_apple_model = re.search(r"\bA(1706|1708|1989|2159|2289|2251|2338|2141|2442|2485|2779|2780|2992|2918|1932|2179|2337|2681|2941)\b", text, re.IGNORECASE)
    if m_apple_model:
        model_code = m_apple_model.group(0).upper()
        result["manufacturer"] = "Apple"
        result["product_code"] = f"Apple Model {model_code}"
        if model_code in ["A2338", "A2337"]:
            result["model"] = "MacBook Pro 13-inch (M1)" if model_code == "A2338" else "MacBook Air (M1)"
            result["cpu"] = "Apple M1 (8-core)"
            result["ram"] = "8 GB / 16 GB Unified"
            result["storage"] = "256 GB / 512 GB SSD"
        elif model_code in ["A2681", "A2941"]:
            result["model"] = "MacBook Air M2 (13/15-inch)"
            result["cpu"] = "Apple M2 (8-core)"
            result["ram"] = "16 GB Unified"
            result["storage"] = "512 GB SSD"
        elif model_code in ["A2442", "A2779", "A2992"]:
            result["model"] = "MacBook Pro 14-inch"
            result["cpu"] = "Apple M-Series Pro"
            result["ram"] = "16 GB / 32 GB Unified"
            result["storage"] = "512 GB / 1 TB SSD"
        result["os_name"] = "macOS"
        result["asset_type"] = "Laptop"
        result["source"] = f"Apple Model Number AI Decoder ({model_code})"
        result["ai_confidence"] = 0.98

    # 4. Extract NLP specs from text
    nlp_cpu = extract_cpu(text)
    nlp_ram = extract_ram(text)
    nlp_storage = extract_storage(text)
    nlp_os = extract_os(text)
    nlp_type = extract_asset_type(text, detected_brand)

    if nlp_cpu and not result["cpu"]:
        result["cpu"] = nlp_cpu
    if nlp_ram and not result["ram"]:
        result["ram"] = nlp_ram
    if nlp_storage and not result["storage"]:
        result["storage"] = nlp_storage
    if nlp_os and not result["os_name"]:
        result["os_name"] = nlp_os
    if nlp_type:
        result["asset_type"] = nlp_type

    # 5. Extract Serial number if mentioned (URL/JSON/GS1/labeled S/N or Service Tag)
    if parsed_sn and not result["serial_number"]:
        result["serial_number"] = parsed_sn
    m_sn = re.search(r"\b(?:serial(?:\s*\.?\s*no|\s*number)?|service\s*tag|s\/n|sn\s*[:#.-])\s*[:#.-]?\s*([a-z0-9_-]{5,30})\b", text, re.IGNORECASE)
    if m_sn and not result["serial_number"]:
        result["serial_number"] = m_sn.group(1).upper()

    # Extract Model No / Part No / Product code from labels (e.g. Model no/型号/型號：910101081)
    m_model_no = re.search(r"(?:model\s*(?:no|\.?no|\s*number)?|型号|型號|part\s*(?:no|\.?no|\s*number)?|p\/n)\s*[:#：=-]?\s*([a-z0-9_-]{3,25})", text, re.IGNORECASE)
    if m_model_no and not result["product_code"]:
        result["product_code"] = m_model_no.group(1).strip()

    # Avaya & Audio / Conference device models
    if detected_brand == "Avaya" or "avaya" in text.lower():
        result["manufacturer"] = "Avaya"
        result["asset_type"] = "Audio / Conference"
        m_avaya = re.search(r"\bavaya\s+([a-z0-9_-]+)\b", text, re.IGNORECASE)
        if m_avaya:
            result["model"] = f"Avaya {m_avaya.group(1).upper()}"
        elif "b109" in text.lower():
            result["model"] = "Avaya B109"
        if "b109" in text.lower() and not result["notes"]:
            result["notes"] = "Avaya B109 Compact USB/Bluetooth Conference Speakerphone with OmniSound"
            result["ai_confidence"] = 0.95

    # 6. Extract Model Name heuristics if empty
    if not result["model"]:
        # Match common model lines
        m_model = re.search(r"\b(latitude\s*\d{4}|optiplex\s*\d{4}|vostro\s*(?:14|15)?\s*\d{4}|inspiron\s*\d{4}|thinkpad\s*[a-z]\d{1,2}(?:\s*gen\s*\d)?|elitebook\s*\d{3}(?:\s*g\d)?|probook\s*\d{3}(?:\s*g\d)?|zenbook\s*\d{1,2}|aspire\s*\d|surface\s*laptop\s*\d?|surface\s*pro\s*\d?|ws-c[a-z0-9-]+|mfc-[a-z0-9-]+|laserjet\s*[\w\d-]+)\b", text, re.IGNORECASE)
        if m_model:
            result["model"] = m_model.group(0).strip()
            if not result["model"].startswith('WS-') and not result["model"].startswith('MFC-'):
                result["model"] = result["model"].title()

    # 7. If model or brand or specs incomplete (and text actually has descriptive words, not just a bare URL or single serial), run Gemini / Open AI query
    is_bare_url_or_serial = bool(
        re.match(r"^https?://", text, re.IGNORECASE)
        or ("\n" not in text and re.fullmatch(r"[A-Za-z0-9_-]{4,35}", text))
    )
    if (not is_bare_url_or_serial) and (not result["manufacturer"] or not result["model"] or not result["cpu"]):
        prompt_text = (
            "You are an expert IT hardware recognition system. Given the following OCR label text and barcode hint from a physical device sticker:\n"
            f"OCR Text: {text}\n"
            f"Barcode Hint: {barcode}\n\n"
            "Identify and return JSON with:\n"
            "- manufacturer\n"
            "- model\n"
            "- serial_number\n"
            "- product_code\n"
            "- cpu\n"
            "- ram\n"
            "- storage\n"
            "- asset_type\n"
            "- notes\n"
        )
        cand_parsed = _call_gemini_json([{"text": prompt_text}], timeout=4, temperature=0.1)
        if isinstance(cand_parsed, dict):
            for field in ['manufacturer', 'model', 'serial_number', 'product_code', 'cpu', 'ram', 'storage', 'asset_type', 'notes']:
                if cand_parsed.get(field) and (not result.get(field) or result.get(field) == ''):
                    result[field] = str(cand_parsed[field]).strip()
            result["source"] += " + Gemini Cloud AI"
            result["ai_confidence"] = 0.98

    if (not is_bare_url_or_serial) and (not result["cpu"] or not result["manufacturer"]) and (result["model"] or len(text.split()) >= 2) and not result["product_code"].startswith("Express"):
        wiki_ai = query_free_hardware_ai(result["model"] or text)
        if wiki_ai:
            if not result["cpu"] and wiki_ai["inferred_cpu"]:
                result["cpu"] = wiki_ai["inferred_cpu"]
            if not result["ram"] and wiki_ai["inferred_ram"]:
                result["ram"] = wiki_ai["inferred_ram"]
            if not result["storage"] and wiki_ai["inferred_storage"]:
                result["storage"] = wiki_ai["inferred_storage"]
            if not result["model"]:
                result["model"] = wiki_ai["title"][:50]
            result["source"] += f" + {wiki_ai['source']}"
            result["ai_confidence"] = max(result["ai_confidence"], 0.85)

    # Fallback serial to barcode if alphanumeric
    if not result["serial_number"] and barcode and re.fullmatch(r"[A-Za-z0-9_-]{5,35}", barcode):
        result["serial_number"] = barcode
    if not result["barcode"] and result["serial_number"]:
        result["barcode"] = result["serial_number"]

    return result

# -------------------------------------------------------------
# 5. GEMINI AI AGENT TELEMETRY ARRANGER & NORMALIZER
# -------------------------------------------------------------

def clean_vendor_name(name: str) -> str:
    """Standardizes component vendor names."""
    if not name:
        return "OEM"
    n = str(name).strip()
    nl = n.lower()
    if "micron" in nl:
        return "Micron"
    if "samsung" in nl:
        return "Samsung"
    if "hynix" in nl or "hyundai" in nl:
        return "SK Hynix"
    if "crucial" in nl:
        return "Crucial"
    if "kingston" in nl:
        return "Kingston"
    if "western digital" in nl or "wdc" in nl or "wd " in nl:
        return "Western Digital (WD)"
    if "seagate" in nl:
        return "Seagate"
    if "intel" in nl:
        return "Intel"
    if "toshiba" in nl or "kioxia" in nl:
        return "Kioxia / Toshiba"
    if "dell" in nl:
        return "Dell Inc."
    if "hewlett" in nl or "hp" in nl:
        return "HP"
    if "lenovo" in nl:
        return "Lenovo"
    if "asustek" in nl or "asus" in nl:
        return "ASUS"
    if "acer" in nl:
        return "Acer"
    return re.sub(r'\s+(inc\.?|corp\.?|corporation|technology|ltd\.?|co\.?)$', '', n, flags=re.IGNORECASE).strip()

def get_gemini_api_key() -> str:
    """
    Retrieves the Gemini AI API Key from environment or dynamically re-reads .env.
    Supports GEMINI_API_KEY, GOOGLE_API_KEY, GEMINI_KEY, GMANI_API_KEY, and GEMINI.
    """
    for var in ('GEMINI_API_KEY', 'GOOGLE_API_KEY', 'GEMINI_KEY', 'GMANI_API_KEY', 'GEMINI'):
        val = os.environ.get(var, '').strip()
        if val:
            return val
            
    # Dynamically re-check .env file on disk in real time so server restarts aren't required
    env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')
    if os.path.exists(env_file):
        try:
            with open(env_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and '=' in line:
                        k, v = line.split('=', 1)
                        k = k.strip().upper()
                        v = v.strip().strip('"').strip("'")
                        if k in ('GEMINI_API_KEY', 'GOOGLE_API_KEY', 'GEMINI_KEY', 'GMANI_API_KEY', 'GEMINI'):
                            os.environ['GEMINI_API_KEY'] = v
                            return v
        except Exception:
            pass
    return ''

GEMINI_FLASH_MODELS = (
    'gemini-3.5-flash-lite',
    'gemini-3-flash-preview',
    'gemini-3.1-flash-lite-preview',
)

def _extract_json_object(raw_text: str):
    """Parses a JSON object from LLM output, stripping markdown code fences if present."""
    if not raw_text:
        return None
    cleaned = re.sub(r'^```(?:json)?\s*', '', raw_text.strip(), flags=re.IGNORECASE | re.MULTILINE)
    cleaned = re.sub(r'\s*```$', '', cleaned.strip())
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        m = re.search(r'\{[\s\S]*\}', cleaned)
        if m:
            try:
                parsed = json.loads(m.group(0))
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                return None
    return None

def _call_gemini_json(parts: list, timeout: int = 25, temperature: float = 0.1):
    """
    Calls Gemini generateContent with multimodal or text parts across active Flash models
    and returns the parsed JSON dict, or None if unavailable/failed.
    """
    gemini_key = get_gemini_api_key()
    if not gemini_key:
        return None

    body = {
        "contents": [{"parts": parts}],
        "generationConfig": {
            "temperature": temperature,
            "responseMimeType": "application/json",
        },
    }
    payload = json.dumps(body).encode('utf-8')

    for model in GEMINI_FLASH_MODELS:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
        try:
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                res = json.loads(resp.read().decode())
                cand = res.get('candidates', [{}])[0].get('content', {}).get('parts', [{}])[0].get('text', '')
                parsed = _extract_json_object(cand)
                if parsed is not None:
                    return parsed
        except Exception:
            continue
    return None

def arrange_agent_telemetry(raw_data: dict) -> dict:
    """
    Deterministically normalizes raw hardware telemetry reported by remote agents
    into structured asset inventory fields. Uses the offline deterministic engine so
    identical physical hardware never flip-flops across repeated agent runs.
    """
    return _local_ai_arrange_telemetry(raw_data)

def _local_ai_arrange_telemetry(raw: dict) -> dict:
    hostname = raw.get('hostname') or raw.get('device_name') or raw.get('model') or 'Workstation'
    ip_addr = raw.get('ip_address') or '127.0.0.1'
    
    # CPU Model
    cpu = raw.get('cpu_model') or raw.get('cpu') or 'Multi-Core Processor'
    cpu = re.sub(r'\s+', ' ', str(cpu)).strip()

    # RAM Details
    r_vendor = raw.get('ram_vendor') or ''
    r_size = raw.get('ram_size') or ''
    r_serial = raw.get('ram_serial') or ''

    if not r_vendor and raw.get('ram'):
        m = re.search(r'\b(Micron|Samsung|SK\s*Hynix|Crucial|Kingston|Corsair|G\.Skill)\b', str(raw.get('ram')), re.IGNORECASE)
        if m:
            r_vendor = m.group(1)
        else:
            r_vendor = clean_vendor_name(raw.get('manufacturer', ''))
    else:
        r_vendor = clean_vendor_name(r_vendor)

    if not r_size:
        m_sz = re.search(r'(\d+)\s*GB', str(raw.get('ram', '')), re.IGNORECASE)
        r_size = f"{m_sz.group(1)} GB" if m_sz else "16 GB"
    else:
        m_sz = re.search(r'(\d+)\s*(?:GB|MB)?', str(r_size), re.IGNORECASE)
        r_size = f"{m_sz.group(1)} GB" if m_sz else str(r_size)

    if not r_serial or r_serial.lower() in ['unknown', 'none', 'to be filled by o.e.m.', 'not specified']:
        r_serial = "N/A"

    # Storage Details
    s_vendor = raw.get('storage_vendor') or ''
    s_model = raw.get('storage_model') or raw.get('storage') or 'NVMe SSD 512GB'
    s_serial = raw.get('storage_serial') or ''
    s_size = raw.get('storage_size') or ''

    if not s_vendor:
        if s_model:
            m_v = re.search(r'\b(Micron|Samsung|Western\s*Digital|WDC|WD|Seagate|Kingston|Kioxia|Toshiba|Intel|Crucial|SK\s*Hynix)\b', str(s_model), re.IGNORECASE)
            if m_v:
                s_vendor = clean_vendor_name(m_v.group(1))
            else:
                s_vendor = str(s_model).split()[0] if str(s_model).split() else 'NVMe SSD'
        else:
            s_vendor = 'NVMe SSD'
    else:
        s_vendor = clean_vendor_name(s_vendor)

    if not s_size:
        m_sz = re.search(r'(\d+)\s*(?:GB|TB)', str(s_model), re.IGNORECASE)
        s_size = f"{m_sz.group(1)} {m_sz.group(0).split()[-1].upper()}" if m_sz else "512 GB"

    if not s_serial or s_serial.lower() in ['unknown', 'none', 'default']:
        s_serial = "N/A"

    # Motherboard Details
    mb_mfg = clean_vendor_name(raw.get('motherboard_mfg') or raw.get('manufacturer') or 'OEM')
    mb_product = raw.get('motherboard_product') or 'Mainboard'
    mb_serial = raw.get('motherboard_serial') or raw.get('serial_number') or 'N/A'
    if mb_serial.lower() in ['to be filled by o.e.m.', 'default string', 'none', 'unknown']:
        mb_serial = "N/A"

    arranged = {
        'hostname': hostname,
        'cpu_model': cpu,
        'ram_vendor': r_vendor,
        'ram_size': r_size,
        'ram_serial': r_serial,
        'storage_vendor': s_vendor,
        'storage_model': s_model,
        'storage_serial': s_serial,
        'storage_size': s_size,
        'motherboard_mfg': mb_mfg,
        'motherboard_product': mb_product,
        'motherboard_serial': mb_serial,
        'ip_address': ip_addr,
        'os_name': raw.get('os_name', '')
    }

    return _finalize_arranged_fields(arranged, raw, ai_source="Gemini Intelligence Engine (Offline/Local)")

def _finalize_arranged_fields(arranged: dict, raw: dict, ai_source: str) -> dict:
    hostname = arranged.get('hostname') or raw.get('hostname') or raw.get('device_name') or 'Workstation'
    os_name = arranged.get('os_name') or raw.get('os_name') or ''
    cpu_model = arranged.get('cpu_model') or raw.get('cpu_model') or raw.get('cpu') or 'Processor'
    ram_vendor = clean_vendor_name(arranged.get('ram_vendor') or raw.get('ram_vendor') or '')
    ram_size = arranged.get('ram_size') or raw.get('ram_size') or '16 GB'
    ram_serial = arranged.get('ram_serial') or raw.get('ram_serial') or 'N/A'
    
    storage_vendor = clean_vendor_name(arranged.get('storage_vendor') or raw.get('storage_vendor') or '')
    storage_model = arranged.get('storage_model') or raw.get('storage_model') or raw.get('storage') or 'SSD'
    storage_serial = arranged.get('storage_serial') or raw.get('storage_serial') or 'N/A'
    storage_size = arranged.get('storage_size') or raw.get('storage_size') or '512 GB'
    
    mb_mfg = clean_vendor_name(arranged.get('motherboard_mfg') or raw.get('motherboard_mfg') or raw.get('manufacturer') or '')
    mb_prod = arranged.get('motherboard_product') or raw.get('motherboard_product') or 'Mainboard'
    mb_sn = arranged.get('motherboard_serial') or raw.get('motherboard_serial') or 'N/A'
    
    ip_addr = arranged.get('ip_address') or raw.get('ip_address') or '127.0.0.1'

    # Build composite UI helper strings (preserve raw if already explicitly provided)
    motherboard_str = raw.get('motherboard') or f"{mb_mfg} {mb_prod}".strip()
    if not raw.get('motherboard') and mb_sn and mb_sn != 'N/A':
        motherboard_str += f" (S/N: {mb_sn})"
    
    ram_str = raw.get('ram') or f"{ram_size} {ram_vendor}".strip()
    if not raw.get('ram') and ram_serial and ram_serial != 'N/A':
        ram_str += f" (S/N: {ram_serial})"
        
    storage_str = raw.get('storage') or f"{storage_size} {storage_vendor} {storage_model}".strip()
    if not raw.get('storage') and storage_serial and storage_serial != 'N/A':
        storage_str += f" (S/N: {storage_serial})"

    out = {
        'hostname': hostname,
        'device_name': hostname,
        'os_name': os_name,
        'cpu': cpu_model,
        'cpu_model': cpu_model,
        'ram_vendor': ram_vendor,
        'ram_size': ram_size,
        'ram_serial': ram_serial,
        'storage_vendor': storage_vendor,
        'storage_model': storage_model,
        'storage_serial': storage_serial,
        'storage_size': storage_size,
        'motherboard_mfg': mb_mfg,
        'motherboard_product': mb_prod,
        'motherboard_serial': mb_sn,
        'ip_address': ip_addr,
        'motherboard': motherboard_str,
        'ram': ram_str,
        'storage': storage_str,
        'ai_enriched': True,
        'ai_source': ai_source
    }
    
    # Merge existing notes
    existing_notes = raw.get('notes', '')
    enrich_note = f"[{ai_source}] Host: {hostname}"
    if os_name:
        enrich_note += f" | OS: {os_name}"
    enrich_note += f" | MB: {mb_mfg} {mb_prod} (S/N: {mb_sn}) | RAM: {ram_size} {ram_vendor} (S/N: {ram_serial}) | Disk: {storage_size} {storage_model} (S/N: {storage_serial}) | IP: {ip_addr}"
    if enrich_note not in existing_notes:
        out['notes'] = (existing_notes + " | " + enrich_note).strip(' |')
        
    return out


# -------------------------------------------------------------
# 6. PURCHASE BILL AI PARSER, WARRANTY & DEPRECIATION ENGINE
# -------------------------------------------------------------

DEFAULT_USEFUL_LIFE_BY_TYPE = {
    'laptop': 3.0,
    'phone': 2.0,
    'tablet': 3.0,
    'headphone': 2.0,
    'keyboard': 3.0,
    'mouse': 3.0,
    'desktop': 4.0,
    'monitor': 5.0,
    'printer': 5.0,
    'network': 5.0,
    'server': 5.0,
    'audio / conference': 4.0,
}

VALID_DEPRECIATION_METHODS = ('Straight-Line', 'Declining-Balance')

_DATE_FORMATS = (
    '%Y-%m-%d',
    '%d/%m/%Y',
    '%d-%m-%Y',
    '%Y/%m/%d',
    '%m/%d/%Y',
    '%m-%d-%Y',
    '%d %b %Y',
    '%d %B %Y',
    '%d-%b-%Y',
    '%d-%B-%Y',
    '%b %d, %Y',
    '%B %d, %Y',
    '%d.%m.%Y',
)


def to_float(val, default=None):
    """Safely parses a numeric string (handling currency symbols/commas) to float."""
    if val is None or val == '':
        return default
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip()
    if not s:
        return default
    # Strip currency symbols, spaces, and thousands commas
    s = re.sub(r'[₹$€£,\s]', '', s)
    s = re.sub(r'^(?:INR|USD|EUR|GBP|RS\.?)\s*', '', s, flags=re.IGNORECASE)
    m = re.search(r'-?\d+(?:\.\d+)?', s)
    if not m:
        return default
    try:
        return float(m.group(0))
    except ValueError:
        return default


def to_int(val, default=None):
    """Safely parses an integer value."""
    num = to_float(val, default=None)
    if num is None:
        return default
    return int(round(num))


def normalize_date_str(val) -> str:
    """Normalizes common date formats to ISO YYYY-MM-DD, or '' if invalid."""
    if not val:
        return ''
    s = str(val).strip()
    if not s:
        return ''
    # Handle ISO datetime strings (e.g. 2025-04-12T10:20:30Z)
    if 'T' in s and re.match(r'^\d{4}-\d{2}-\d{2}T', s):
        s = s.split('T', 1)[0]
    s_clean = re.sub(r'\s+', ' ', s.replace(',', ', ')).strip()
    s_clean = re.sub(r'(\d)(st|nd|rd|th)\b', r'\1', s_clean, flags=re.IGNORECASE)
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(s_clean, fmt).strftime('%Y-%m-%d')
        except ValueError:
            continue
    return ''


def add_months_to_date(date_str: str, months: int) -> str:
    """Adds calendar months to a YYYY-MM-DD date string, clamping day to month end."""
    iso = normalize_date_str(date_str)
    if not iso or not months or months <= 0:
        return ''
    d = datetime.strptime(iso, '%Y-%m-%d').date()
    total_months = (d.year * 12 + (d.month - 1)) + int(months)
    year = total_months // 12
    month = (total_months % 12) + 1
    last_day = calendar.monthrange(year, month)[1]
    day = min(d.day, last_day)
    return date(year, month, day).isoformat()


def compute_warranty_info(purchase_date='', warranty_months=None, warranty_expiry='', as_of=None) -> dict:
    """Computes normalized warranty expiry, duration, and active/expiring/expired status."""
    p_date = normalize_date_str(purchase_date)
    w_months = to_int(warranty_months, None)
    if w_months is not None and w_months < 0:
        w_months = None
    w_expiry = normalize_date_str(warranty_expiry)

    if not w_expiry and p_date and w_months and w_months > 0:
        w_expiry = add_months_to_date(p_date, w_months)
    elif w_expiry and p_date and w_months is None:
        try:
            d1 = datetime.strptime(p_date, '%Y-%m-%d').date()
            d2 = datetime.strptime(w_expiry, '%Y-%m-%d').date()
            if d2 >= d1:
                w_months = max(1, round((d2 - d1).days / 30.4375))
        except ValueError:
            pass

    today = as_of or datetime.now(UTC).date()
    status = 'Unknown'
    days_remaining = None
    if w_expiry:
        try:
            exp_d = datetime.strptime(w_expiry, '%Y-%m-%d').date()
            days_remaining = (exp_d - today).days
            if days_remaining < 0:
                status = 'Expired'
            elif days_remaining <= 30:
                status = 'Expiring Soon'
            else:
                status = 'Active'
        except ValueError:
            pass

    return {
        'purchase_date': p_date,
        'warranty_months': w_months,
        'warranty_expiry': w_expiry,
        'warranty_status': status,
        'warranty_days_remaining': days_remaining,
    }


def calculate_depreciation(
    purchase_price,
    purchase_date='',
    useful_life_years=3.0,
    salvage_value=0.0,
    method='Straight-Line',
    as_of=None,
) -> dict:
    """
    Calculates current depreciated book value and depreciation schedule metrics.
    Supports Straight-Line (SLM) and Declining-Balance (DDB) methods.
    """
    price = to_float(purchase_price, None)
    life = to_float(useful_life_years, 3.0)
    if life is None or life <= 0:
        life = 3.0
    salvage = to_float(salvage_value, 0.0)
    if salvage is None or salvage < 0:
        salvage = 0.0

    norm_method = method if method in VALID_DEPRECIATION_METHODS else 'Straight-Line'
    p_date = normalize_date_str(purchase_date)
    today = as_of or datetime.now(UTC).date()

    age_days = 0
    if p_date:
        try:
            pd = datetime.strptime(p_date, '%Y-%m-%d').date()
            age_days = max(0, (today - pd).days)
        except ValueError:
            age_days = 0

    age_years = age_days / 365.25
    age_months = round(age_days / 30.4375, 1)
    remaining_life = round(max(0.0, life - age_years), 2)

    if price is None or price <= 0:
        return {
            'purchase_price': price,
            'salvage_value': round(salvage, 2),
            'useful_life_years': round(life, 2),
            'method': norm_method,
            'depreciated_value': None,
            'depreciated_amount': None,
            'depreciation_percent': 0.0,
            'annual_depreciation': None,
            'monthly_depreciation': None,
            'age_days': age_days,
            'age_months': age_months,
            'age_years': round(age_years, 2),
            'remaining_life_years': remaining_life,
        }

    salvage = min(salvage, price)
    depreciable_base = max(0.0, price - salvage)

    if norm_method == 'Declining-Balance':
        rate = min(1.0, 2.0 / max(life, 0.5))
        if age_years >= life:
            current_val = salvage
        else:
            current_val = max(salvage, price * ((1.0 - rate) ** age_years))
        annual_dep = round(current_val * rate, 2) if age_years < life else 0.0
    else:
        annual_dep = depreciable_base / life
        accumulated = min(depreciable_base, annual_dep * age_years)
        current_val = max(salvage, price - accumulated)

    current_val = round(current_val, 2)
    depreciated_amount = round(max(0.0, price - current_val), 2)
    dep_pct = round((depreciated_amount / price) * 100.0, 1) if price > 0 else 0.0
    annual_dep = round(annual_dep, 2)
    monthly_dep = round(annual_dep / 12.0, 2)

    return {
        'purchase_price': round(price, 2),
        'salvage_value': round(salvage, 2),
        'useful_life_years': round(life, 2),
        'method': norm_method,
        'depreciated_value': current_val,
        'depreciated_amount': depreciated_amount,
        'depreciation_percent': dep_pct,
        'annual_depreciation': annual_dep,
        'monthly_depreciation': monthly_dep,
        'age_days': age_days,
        'age_months': age_months,
        'age_years': round(age_years, 2),
        'remaining_life_years': remaining_life,
    }


def _detect_currency(text: str, explicit_currency: str = '') -> str:
    """Normalizes currency code from explicit value or invoice symbols."""
    cur = (explicit_currency or '').strip().upper()
    if cur in ('INR', 'RS', 'RS.', '₹'):
        return 'INR'
    if cur in ('USD', 'US$', '$'):
        return 'USD'
    if cur in ('EUR', '€'):
        return 'EUR'
    if cur in ('GBP', '£'):
        return 'GBP'
    if len(cur) == 3 and cur.isalpha():
        return cur
    t = text or ''
    if any(tok in t for tok in ('₹', 'INR', 'GSTIN', 'CGST', 'SGST', 'IGST')) or re.search(r'\bRs\.?\s*\d', t, re.IGNORECASE):
        return 'INR'
    if '€' in t or 'EUR' in t.upper():
        return 'EUR'
    if '£' in t or 'GBP' in t.upper():
        return 'GBP'
    if '$' in t or 'USD' in t.upper():
        return 'USD'
    return 'INR'


def _extract_pdf_text_offline(pdf_bytes: bytes) -> str:
    """Best-effort offline text extraction from PDF streams (uncompressed or FlateDecode)."""
    chunks = []
    # 1. Decompress FlateDecode streams
    for m in re.finditer(rb'stream\r?\n(.*?)\r?\nendstream', pdf_bytes, flags=re.DOTALL):
        stream_data = m.group(1)
        for candidate in (stream_data,):
            try:
                decompressed = zlib.decompress(candidate)
                chunks.append(decompressed.decode('latin1', errors='ignore'))
            except Exception:
                chunks.append(candidate.decode('latin1', errors='ignore'))

    raw_text = "\n".join(chunks) if chunks else pdf_bytes.decode('latin1', errors='ignore')
    # Extract literal strings inside PDF TJ/Tj operators: (...)
    literals = re.findall(r'\(([^()\\]*(?:\\.[^()\\]*)*)\)', raw_text)
    cleaned_lines = []
    for lit in literals:
        s = lit.replace(r'\(', '(').replace(r'\)', ')').replace(r'\\', '\\')
        s = re.sub(r'[^\x20-\x7E]+', ' ', s).strip()
        if len(s) >= 2:
            cleaned_lines.append(s)
    return "\n".join(cleaned_lines)


def _local_parse_bill_text(text: str) -> dict:
    """Offline OCR/text heuristic parser for purchase bills and tax invoices."""
    lines = [ln.strip() for ln in (text or '').splitlines() if ln.strip()]
    joined = "\n".join(lines)

    # Invoice / Bill Number
    invoice_number = ''
    m_inv = re.search(
        r'(?:invoice\s*(?:no|number|#|\.)|bill\s*(?:no|number|#|\.)|tax\s*invoice\s*(?:no|#)|order\s*(?:id|no|#))\s*[:#.-]?\s*([A-Z0-9][A-Z0-9/_-]{2,30})',
        joined,
        re.IGNORECASE,
    )
    if m_inv:
        invoice_number = m_inv.group(1).strip()

    # Purchase Date
    purchase_date = ''
    date_patterns = [
        r'(?:invoice\s*date|bill\s*date|purchase\s*date|order\s*date|dated?)\s*[:.-]?\s*([0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}|[0-9]{1,2}[-/.][0-9]{1,2}[-/.][0-9]{2,4}|[0-9]{1,2}\s+[A-Za-z]{3,9}\s+[0-9]{4}|[A-Za-z]{3,9}\s+[0-9]{1,2},?\s+[0-9]{4})',
        r'\b([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}|[0-9]{1,2}-[A-Za-z]{3}-[0-9]{4})\b',
    ]
    for pat in date_patterns:
        for m in re.finditer(pat, joined, re.IGNORECASE):
            norm = normalize_date_str(m.group(1))
            if norm:
                purchase_date = norm
                break
        if purchase_date:
            break

    # Price / Grand Total
    purchase_price = None
    price_patterns = [
        r'(?:grand\s*total|net\s*payable|total\s*payable|invoice\s*total|amount\s*paid|total\s*amount|final\s*amount|total)\s*[:=\-]?\s*(?:₹|Rs\.?|INR|\$|USD|€|EUR|£|GBP)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)',
        r'(?:₹|Rs\.?|INR|\$|USD|€|EUR|£|GBP)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)',
    ]
    candidates = []
    for pat in price_patterns:
        for m in re.finditer(pat, joined, re.IGNORECASE):
            val = to_float(m.group(1), None)
            if val is not None and val > 0:
                candidates.append(val)
        if candidates:
            # Prefer the largest matching grand-total candidate
            purchase_price = max(candidates)
            break

    currency = _detect_currency(joined)

    # Vendor Name & Details
    vendor_name = ''
    m_vendor = re.search(
        r'(?:sold\s*by|billed\s*by|vendor|seller|supplier|merchant)\s*[:.-]?\s*([^\n]{3,80})',
        joined,
        re.IGNORECASE,
    )
    if m_vendor:
        vendor_name = m_vendor.group(1).strip(' :-')
    elif lines:
        for ln in lines[:5]:
            if not re.search(r'^(tax\s*invoice|invoice|bill|receipt|original|page\s*\d)', ln, re.IGNORECASE) and len(ln) >= 3:
                vendor_name = ln[:80]
                break

    detail_parts = []
    m_gst = re.search(r'\bGSTIN\s*[:#.-]?\s*([0-9A-Z]{15})\b', joined, re.IGNORECASE)
    if m_gst:
        detail_parts.append(f"GSTIN: {m_gst.group(1).upper()}")
    m_email = re.search(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', joined)
    if m_email:
        detail_parts.append(m_email.group(0))
    m_phone = re.search(r'(?:ph|phone|tel|mob|mobile|contact)\s*[:.-]?\s*(\+?[0-9][0-9\s\-]{7,15})', joined, re.IGNORECASE)
    if m_phone:
        detail_parts.append(f"Ph: {m_phone.group(1).strip()}")
    vendor_details = " | ".join(detail_parts)

    # Warranty
    warranty_months = None
    warranty_expiry = ''
    m_war_exp = re.search(r'warranty\s*(?:valid\s*(?:till|until|upto)|expires?|expiry)\s*[:.-]?\s*([0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}|[0-9]{1,2}[-/.][0-9]{1,2}[-/.][0-9]{2,4}|[0-9]{1,2}\s+[A-Za-z]{3,9}\s+[0-9]{4})', joined, re.IGNORECASE)
    if m_war_exp:
        warranty_expiry = normalize_date_str(m_war_exp.group(1))
    m_war_dur = re.search(r'(\d+)\s*(years?|yrs?|months?|mos?)\s*(?:manufacturer|onsite|limited|brand|standard)?\s*warranty|warranty\s*[:.-]?\s*(\d+)\s*(years?|yrs?|months?|mos?)', joined, re.IGNORECASE)
    if m_war_dur:
        num = int(m_war_dur.group(1) or m_war_dur.group(3))
        unit = (m_war_dur.group(2) or m_war_dur.group(4) or '').lower()
        warranty_months = num * 12 if unit.startswith('y') else num

    hw = ai_infer_device(joined)
    asset_type = hw.get('asset_type') or 'Laptop'
    useful_life = DEFAULT_USEFUL_LIFE_BY_TYPE.get(asset_type.lower(), 3.0)

    # Buyer / Billed To
    buyer_name = ''
    m_buyer = re.search(
        r'(?:billed?\s*to|customer\s*name|buyer|ship\s*to|sold\s*to)\s*[:.-]?\s*([^\n]{2,90})',
        joined,
        re.IGNORECASE,
    )
    if m_buyer:
        buyer_name = m_buyer.group(1).strip(' :-')

    # Payment Method
    payment_method = ''
    m_pay = re.search(
        r'(?:payment\s*(?:mode|method|terms|via)|paid\s*(?:via|by))\s*[:.-]?\s*([^\n]{2,60})',
        joined,
        re.IGNORECASE,
    )
    if m_pay:
        payment_method = m_pay.group(1).strip(' :-')
    else:
        for mode_kw in ('UPI', 'Credit Card', 'Debit Card', 'NEFT', 'RTGS', 'IMPS', 'Net Banking', 'Bank Transfer', 'Cash', 'EMI'):
            if re.search(rf'\b{re.escape(mode_kw)}\b', joined, re.IGNORECASE):
                payment_method = mode_kw
                break

    # Subtotal, Tax / GST, Discount
    subtotal = None
    m_sub = re.search(
        r'(?:sub\s*-?\s*total|taxable\s*(?:value|amount)|total\s*before\s*tax|basic\s*amount)\s*[:=\-]?\s*(?:₹|Rs\.?|INR|\$|USD|€|EUR|£|GBP)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)',
        joined,
        re.IGNORECASE,
    )
    if m_sub:
        subtotal = to_float(m_sub.group(1), None)

    tax_amount = None
    tax_parts = []
    for tax_lbl, tax_pat in (
        ('CGST', r'CGST(?:\s*@?\s*\d+(?:\.\d+)?%?)?\s*[:=\-]?\s*(?:₹|Rs\.?|INR|\$|USD)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)'),
        ('SGST', r'SGST(?:\s*@?\s*\d+(?:\.\d+)?%?)?\s*[:=\-]?\s*(?:₹|Rs\.?|INR|\$|USD)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)'),
        ('IGST', r'IGST(?:\s*@?\s*\d+(?:\.\d+)?%?)?\s*[:=\-]?\s*(?:₹|Rs\.?|INR|\$|USD)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)'),
        ('GST / Tax', r'(?:total\s*tax|gst\s*amount|vat|tax\s*amount)\s*[:=\-]?\s*(?:₹|Rs\.?|INR|\$|USD)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)'),
    ):
        mt = re.search(tax_pat, joined, re.IGNORECASE)
        if mt:
            tv = to_float(mt.group(1), None)
            if tv is not None and tv > 0:
                tax_parts.append(f"{tax_lbl}: {tv:,.2f}")
                if tax_lbl == 'GST / Tax':
                    tax_amount = tv
                elif tax_amount is None or tax_lbl in ('CGST', 'SGST', 'IGST'):
                    if tax_lbl == 'CGST':
                        tax_amount = round((tax_amount or 0.0) + tv, 2)
                    elif tax_lbl == 'SGST':
                        tax_amount = round((tax_amount or 0.0) + tv, 2)
                    elif tax_lbl == 'IGST' and not tax_amount:
                        tax_amount = tv
    tax_details = ' | '.join(tax_parts)

    discount_amount = None
    m_disc = re.search(
        r'(?:discount|less\s*discount)\s*[:=\-]?\s*-?\s*(?:₹|Rs\.?|INR|\$|USD)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)',
        joined,
        re.IGNORECASE,
    )
    if m_disc:
        discount_amount = to_float(m_disc.group(1), None)

    # Heuristic Line Items from invoice lines containing a price/amount
    line_items = []
    skip_item_kw = re.compile(r'^(?:sub\s*-?\s*total|grand\s*total|net\s*payable|total\b|cgst|sgst|igst|tax\b|gst\b|discount|round\s*off|amount\s*in\s*words)', re.IGNORECASE)
    for ln in lines:
        if skip_item_kw.search(ln):
            continue
        m_item = re.match(r'^(.{4,90}?)\s+(?:(\d+)\s*[xX*]\s*)?(?:₹|Rs\.?|INR|\$|USD|€|EUR|£|GBP)?\s*([0-9][0-9,]{1,10}\.[0-9]{2}|[0-9][0-9,]{2,10})\s*$', ln)
        if m_item:
            desc = m_item.group(1).strip(' -:|')
            qty_v = to_int(m_item.group(2), 1) or 1
            amt_v = to_float(m_item.group(3), None)
            if desc and amt_v and amt_v > 0 and not re.search(r'(?:gstin|phone|mobile|pin\s*code|invoice\s*no|date)', desc, re.IGNORECASE):
                line_items.append({
                    'name': desc[:140],
                    'qty': qty_v,
                    'unit_price': round(amt_v / qty_v, 2) if qty_v > 0 else amt_v,
                    'total': round(amt_v, 2),
                })
                if len(line_items) >= 20:
                    break

    return {
        'invoice_number': invoice_number,
        'purchase_date': purchase_date,
        'vendor_name': vendor_name,
        'vendor_details': vendor_details,
        'buyer_name': buyer_name,
        'payment_method': payment_method,
        'subtotal': subtotal,
        'tax_amount': tax_amount,
        'tax_details': tax_details,
        'discount_amount': discount_amount,
        'purchase_price': purchase_price,
        'currency': currency,
        'warranty_months': warranty_months,
        'warranty_expiry': warranty_expiry,
        'warranty_summary': f"{warranty_months} Months" if warranty_months else '',
        'useful_life_years': useful_life,
        'manufacturer': hw.get('manufacturer', ''),
        'model': hw.get('model', ''),
        'serial_number': hw.get('serial_number', ''),
        'asset_type': asset_type,
        'cpu': hw.get('cpu', ''),
        'ram': hw.get('ram', ''),
        'storage': hw.get('storage', ''),
        'line_items': line_items,
        'notes_summary': f"{hw.get('manufacturer', '')} {hw.get('model', '')}".strip(),
    }


def extract_bill_details(file_bytes: bytes, filename: str = '', mime_type: str = '', ocr_engine=None) -> dict:
    """
    Reads an uploaded purchase bill / tax invoice (image or PDF) using Gemini Multimodal AI
    (with RapidOCR / offline PDF text fallback) and extracts purchase date, vendor details,
    price, warranty, invoice number, device specs, and computes initial depreciation.
    """
    ext = os.path.splitext(filename or '')[1].lower()
    if not mime_type:
        mime_map = {
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.png': 'image/png',
            '.webp': 'image/webp',
            '.gif': 'image/gif',
            '.bmp': 'image/bmp',
            '.tiff': 'image/tiff',
            '.tif': 'image/tiff',
            '.pdf': 'application/pdf',
        }
        mime_type = mime_map.get(ext, 'application/pdf' if file_bytes[:4] == b'%PDF' else 'image/jpeg')

    extracted = None
    ai_source = ''
    raw_ocr_text = ''

    # 1. Try Gemini Multimodal AI directly on the image or PDF bytes
    if get_gemini_api_key() and file_bytes:
        prompt_text = (
            "You are an enterprise IT Asset & Invoice Intelligence parser. "
            "Read this purchase bill / tax invoice / receipt carefully and extract all relevant details. "
            "Return ONLY a valid JSON object with these exact keys (use null or empty string if absent):\n"
            "{\n"
            '  "invoice_number": "Invoice or bill number",\n'
            '  "purchase_date": "YYYY-MM-DD format (convert any date format to YYYY-MM-DD)",\n'
            '  "vendor_name": "Seller / store / vendor company name",\n'
            '  "vendor_details": "Concise single line with GSTIN/Tax ID, phone, email, and address if visible",\n'
            '  "buyer_name": "Billed-to company or customer name if shown",\n'
            '  "payment_method": "Payment mode e.g. UPI, Card, NEFT, Cash, Net Banking",\n'
            '  "subtotal": null,\n'
            '  "tax_amount": null,\n'
            '  "tax_details": "Tax breakdown e.g. CGST 9% + SGST 9% or IGST 18%",\n'
            '  "discount_amount": null,\n'
            '  "purchase_price": 0.00,\n'
            '  "currency": "3-letter currency code such as INR, USD, EUR, GBP",\n'
            '  "warranty_months": null,\n'
            '  "warranty_expiry": "YYYY-MM-DD if explicitly stated, else empty string",\n'
            '  "warranty_summary": "Short description e.g. 1 Year Onsite Warranty",\n'
            '  "manufacturer": "Device brand e.g. Dell Inc., HP, Lenovo, Apple, ASUS",\n'
            '  "model": "Device model name from line item",\n'
            '  "serial_number": "Device serial number / service tag if printed on invoice",\n'
            '  "asset_type": "One of: Laptop, Desktop, Phone, Headphone, Keyboard, Mouse, Server, Network, Monitor, Printer, Audio / Conference, Tablet, Other",\n'
            '  "cpu": "CPU spec if mentioned on invoice",\n'
            '  "ram": "RAM spec if mentioned on invoice",\n'
            '  "storage": "Storage spec if mentioned on invoice",\n'
            '  "line_items": [{"name": "Item description", "qty": 1, "unit_price": 0.00, "total": 0.00}],\n'
            '  "notes_summary": "Short 1-line summary of purchased item(s)"\n'
            "}\n"
            "For purchase_price, extract the final grand total / net payable amount as a plain number (no commas or currency symbols). "
            "For warranty_months, convert years to months (e.g. 1 Year = 12, 3 Years = 36)."
        )
        parts = [
            {"text": prompt_text},
            {
                "inline_data": {
                    "mime_type": mime_type,
                    "data": base64.b64encode(file_bytes).decode('ascii'),
                }
            },
        ]
        gem_res = _call_gemini_json(parts, timeout=30, temperature=0.1)
        if isinstance(gem_res, dict):
            extracted = gem_res
            ai_source = "Gemini Multimodal AI"

    # 2. Fallback to RapidOCR (images) or offline PDF text parser if Gemini unavailable
    if extracted is None:
        if mime_type == 'application/pdf':
            raw_ocr_text = _extract_pdf_text_offline(file_bytes)
        else:
            try:
                import numpy as np
                from PIL import Image
                import io
                img = Image.open(io.BytesIO(file_bytes)).convert('RGB')
                if ocr_engine is None:
                    from rapidocr_onnxruntime import RapidOCR
                    ocr_engine = RapidOCR()
                ocr_res, _ = ocr_engine(np.array(img))
                if ocr_res:
                    raw_ocr_text = "\n".join(item[1].strip() for item in ocr_res if item[1].strip())
            except Exception:
                raw_ocr_text = ''

        extracted = _local_parse_bill_text(raw_ocr_text)
        ai_source = "Local OCR + AI Parser"

    # 3. Normalize & enrich extracted values
    p_date = normalize_date_str(extracted.get('purchase_date'))
    w_months = to_int(extracted.get('warranty_months'), None)
    w_expiry = normalize_date_str(extracted.get('warranty_expiry'))
    warranty_info = compute_warranty_info(p_date, w_months, w_expiry)

    price = to_float(extracted.get('purchase_price'), None)
    currency = _detect_currency(
        f"{extracted.get('currency', '')} {raw_ocr_text}",
        str(extracted.get('currency') or ''),
    )
    asset_type = str(extracted.get('asset_type') or 'Laptop').strip() or 'Laptop'
    useful_life = to_float(
        extracted.get('useful_life_years'),
        DEFAULT_USEFUL_LIFE_BY_TYPE.get(asset_type.lower(), 3.0),
    )

    depreciation = calculate_depreciation(
        purchase_price=price,
        purchase_date=warranty_info['purchase_date'],
        useful_life_years=useful_life,
        salvage_value=0.0,
        method='Straight-Line',
    )

    raw_items = extracted.get('line_items')
    clean_items = []
    if isinstance(raw_items, list):
        for it in raw_items[:30]:
            if not isinstance(it, dict):
                continue
            nm = str(it.get('name') or it.get('description') or '').strip()[:160]
            if not nm:
                continue
            clean_items.append({
                'name': nm,
                'qty': to_int(it.get('qty'), 1) or 1,
                'unit_price': to_float(it.get('unit_price'), None),
                'total': to_float(it.get('total'), None),
            })

    normalized = {
        'invoice_number': str(extracted.get('invoice_number') or '').strip()[:100],
        'purchase_date': warranty_info['purchase_date'],
        'vendor_name': str(extracted.get('vendor_name') or '').strip()[:255],
        'vendor_details': str(extracted.get('vendor_details') or '').strip()[:1000],
        'buyer_name': str(extracted.get('buyer_name') or '').strip()[:255],
        'payment_method': str(extracted.get('payment_method') or '').strip()[:100],
        'subtotal': to_float(extracted.get('subtotal'), None),
        'tax_amount': to_float(extracted.get('tax_amount'), None),
        'tax_details': str(extracted.get('tax_details') or '').strip()[:255],
        'discount_amount': to_float(extracted.get('discount_amount'), None),
        'purchase_price': depreciation['purchase_price'],
        'currency': currency,
        'warranty_months': warranty_info['warranty_months'],
        'warranty_expiry': warranty_info['warranty_expiry'],
        'warranty_status': warranty_info['warranty_status'],
        'warranty_days_remaining': warranty_info['warranty_days_remaining'],
        'warranty_summary': str(extracted.get('warranty_summary') or '').strip()[:255],
        'useful_life_years': depreciation['useful_life_years'],
        'salvage_value': 0.0,
        'depreciation_method': 'Straight-Line',
        'depreciated_value': depreciation['depreciated_value'],
        'manufacturer': str(extracted.get('manufacturer') or '').strip()[:255],
        'model': str(extracted.get('model') or '').strip()[:255],
        'serial_number': str(extracted.get('serial_number') or '').strip()[:255],
        'asset_type': asset_type,
        'cpu': str(extracted.get('cpu') or '').strip()[:255],
        'ram': str(extracted.get('ram') or '').strip()[:255],
        'storage': str(extracted.get('storage') or '').strip()[:255],
        'line_items': clean_items,
        'notes_summary': str(extracted.get('notes_summary') or '').strip()[:500],
        'ai_source': ai_source,
        'raw_text': raw_ocr_text[:2000] if raw_ocr_text else '',
    }

    return {
        'ok': True,
        'ai_source': ai_source,
        'extracted': normalized,
        'depreciation': depreciation,
        'warranty': warranty_info,
        'raw_text': raw_ocr_text[:2000] if raw_ocr_text else '',
    }


# -------------------------------------------------------------
# 7. EMPLOYEE ROSTER PARSER (CSV, XLSX, PDF, IMAGE)
# -------------------------------------------------------------

_EMP_HEADER_ALIASES = {
    'employee_code': {'empid', 'employeecode', 'empcode', 'employeeid', 'staffid', 'code', 'id', 'empno'},
    'name': {'name', 'fullname', 'employeename', 'empname', 'staffname', 'membername', 'employee'},
    'email': {'email', 'emailid', 'emailaddress', 'officialemail', 'workemail', 'mail', 'e-mail'},
    'phone': {'phone', 'phonenumber', 'mobile', 'mobilenumber', 'contact', 'contactnumber', 'tel'},
    'designation': {'designation', 'role', 'jobtitle', 'title', 'position', 'post', 'jobrole'},
    'department': {'department', 'dept', 'team', 'division', 'unit'},
    'location': {'location', 'office', 'branch', 'city', 'site', 'worklocation'},
    'joining_date': {'joiningdate', 'joindate', 'dateofjoining', 'doj', 'startdate'},
    'status': {'status', 'employmentstatus', 'state', 'active'},
}


def _norm_header_key(raw: str) -> str:
    return re.sub(r'[^a-z0-9]', '', (raw or '').strip().lower())


def _map_employee_headers(header_row: list) -> dict:
    """Maps column indices to canonical employee field names."""
    col_map = {}
    for idx, col in enumerate(header_row):
        norm = _norm_header_key(str(col or ''))
        if not norm:
            continue
        for field, aliases in _EMP_HEADER_ALIASES.items():
            if norm in aliases and field not in col_map.values():
                col_map[idx] = field
                break
    return col_map


def _xlsx_col_to_index(cell_ref: str) -> int:
    letters = ''.join(ch for ch in (cell_ref or '') if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord('A') + 1)
    return max(0, idx - 1)


_MAX_XML_UNCOMPRESSED_BYTES = 25 * 1024 * 1024  # 25 MB cap against ZIP/XML bombs


def _safe_parse_xml(xml_bytes: bytes):
    """Safely parses XML bytes while blocking DOCTYPE/ENTITY declarations (XXE/Billion Laughs)."""
    if not xml_bytes or len(xml_bytes) > _MAX_XML_UNCOMPRESSED_BYTES:
        raise ValueError('Spreadsheet XML exceeds safe size limit')
    head_sample = xml_bytes[:4096].upper()
    if b'<!DOCTYPE' in head_sample or b'<!ENTITY' in head_sample:
        raise ValueError('Unsafe XML DOCTYPE/ENTITY declaration rejected')
    return ET.fromstring(xml_bytes)


def _safe_read_zip_xml(zf: zipfile.ZipFile, member_name: str):
    info = zf.getinfo(member_name)
    if info.file_size > _MAX_XML_UNCOMPRESSED_BYTES:
        raise ValueError(f'Spreadsheet entry "{member_name}" exceeds safe uncompressed size limit')
    raw = zf.read(member_name)
    return _safe_parse_xml(raw)


def _read_xlsx_rows(xlsx_bytes: bytes) -> list:
    """Pure-Python XLSX reader using safe XML parsing."""
    sheets = _read_xlsx_sheets(xlsx_bytes)
    return sheets[0][1] if sheets else []


def _read_csv_rows(raw_bytes: bytes) -> list:
    """Decodes CSV/TSV bytes into list of rows."""
    text = ''
    for enc in ('utf-8-sig', 'utf-8', 'latin-1'):
        try:
            text = raw_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if not text.strip():
        return []
    sample = text[:2048]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=',;\t|')
    except Exception:
        dialect = csv.excel
    reader = csv.reader(io.StringIO(text), dialect)
    return [row for row in reader if any(str(c).strip() for c in row)]


def _normalize_employee_record(rec: dict) -> dict:
    name = str(rec.get('name') or '').strip()[:255]
    email = str(rec.get('email') or '').strip()[:255]
    if not name and email and '@' in email:
        name = email.split('@', 1)[0].replace('.', ' ').replace('_', ' ').title()
    if not name:
        return None
    raw_status = str(rec.get('status') or '').strip().lower()
    status = 'Inactive' if raw_status in ('inactive', 'disabled', 'left', 'resigned', 'terminated', 'no', '0') else 'Active'
    return {
        'employee_code': str(rec.get('employee_code') or '').strip()[:100],
        'name': name,
        'email': email,
        'phone': str(rec.get('phone') or '').strip()[:100],
        'designation': str(rec.get('designation') or '').strip()[:255],
        'department': str(rec.get('department') or '').strip()[:255],
        'location': str(rec.get('location') or '').strip()[:255],
        'joining_date': normalize_date_str(rec.get('joining_date')),
        'status': status,
    }


def _rows_to_employees(rows: list) -> list:
    if not rows:
        return []
    header_idx = 0
    col_map = {}
    for idx, row in enumerate(rows[:5]):
        candidate_map = _map_employee_headers(row)
        if 'name' in candidate_map.values() or 'email' in candidate_map.values():
            header_idx = idx
            col_map = candidate_map
            break

    # Fallback positional mapping if no header matched
    if not col_map:
        col_map = {0: 'name', 1: 'email', 2: 'designation', 3: 'department', 4: 'location', 5: 'phone'}
        data_rows = rows
    else:
        data_rows = rows[header_idx + 1:]

    employees = []
    for row in data_rows:
        rec = {}
        for c_idx, field in col_map.items():
            if c_idx < len(row):
                rec[field] = row[c_idx]
        norm = _normalize_employee_record(rec)
        if norm:
            employees.append(norm)
    return employees


def parse_employee_list_file(file_bytes: bytes, filename: str = '', mime_type: str = '', ocr_engine=None) -> dict:
    """
    Parses an uploaded employee directory file (.csv, .tsv, .xlsx, .pdf, or image)
    into normalized employee records.
    """
    ext = os.path.splitext(filename or '')[1].lower()
    if not file_bytes:
        raise ValueError('Empty employee list file provided')

    employees = []
    source = ''

    if ext in ('.csv', '.tsv', '.txt') or mime_type in ('text/csv', 'text/plain', 'application/csv'):
        rows = _read_csv_rows(file_bytes)
        employees = _rows_to_employees(rows)
        source = 'CSV / Tabular Parser'
    elif ext == '.xlsx' or 'spreadsheetml' in (mime_type or ''):
        rows = _read_xlsx_rows(file_bytes)
        employees = _rows_to_employees(rows)
        source = 'Excel (.xlsx) Parser'
    elif ext in ('.pdf', '.jpg', '.jpeg', '.png', '.webp', '.bmp', '.tiff', '.tif') or mime_type.startswith('image/') or mime_type == 'application/pdf':
        resolved_mime = mime_type
        if not resolved_mime:
            resolved_mime = 'application/pdf' if ext == '.pdf' or file_bytes[:4] == b'%PDF' else 'image/jpeg'

        if get_gemini_api_key():
            prompt = (
                "Extract the full employee list from this document/image. "
                "Return ONLY valid JSON with key 'employees' containing an array of objects, each with:\n"
                "employee_code, name, email, phone, designation, department, location, joining_date (YYYY-MM-DD), status (Active/Inactive)."
            )
            parts = [
                {"text": prompt},
                {"inline_data": {"mime_type": resolved_mime, "data": base64.b64encode(file_bytes).decode('ascii')}},
            ]
            gem_res = _call_gemini_json(parts, timeout=30, temperature=0.1)
            if isinstance(gem_res, dict) and isinstance(gem_res.get('employees'), list):
                for item in gem_res['employees']:
                    if isinstance(item, dict):
                        norm = _normalize_employee_record(item)
                        if norm:
                            employees.append(norm)
                source = 'Gemini Multimodal AI'

        if not employees:
            raw_text = ''
            if resolved_mime == 'application/pdf':
                raw_text = _extract_pdf_text_offline(file_bytes)
            else:
                try:
                    import numpy as np
                    from PIL import Image
                    img = Image.open(io.BytesIO(file_bytes)).convert('RGB')
                    if ocr_engine is None:
                        from rapidocr_onnxruntime import RapidOCR
                        ocr_engine = RapidOCR()
                    ocr_res, _ = ocr_engine(np.array(img))
                    if ocr_res:
                        raw_text = "\n".join(item[1].strip() for item in ocr_res if item[1].strip())
                except Exception:
                    raw_text = ''
            # Parse email-bearing lines as fallback
            for ln in raw_text.splitlines():
                m_em = re.search(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', ln)
                if m_em:
                    email = m_em.group(0)
                    before = ln[:m_em.start()].strip(' ,|-')
                    after = ln[m_em.end():].strip(' ,|-')
                    norm = _normalize_employee_record({
                        'name': before or email.split('@')[0],
                        'email': email,
                        'designation': after,
                    })
                    if norm:
                        employees.append(norm)
            source = 'Local OCR / Text Parser'
    else:
        raise ValueError('Unsupported employee list format. Please upload CSV, Excel (.xlsx), PDF, or Image.')

    return {
        'ok': True,
        'source': source,
        'employees': employees,
        'count': len(employees),
    }


# -------------------------------------------------------------
# 7. MULTI-SHEET EXCEL ASSET IMPORT & AUTO-CATEGORIZATION
# -------------------------------------------------------------

STANDARD_ASSET_CATEGORIES = (
    'Laptop', 'Desktop', 'Phone', 'Headphone', 'Keyboard', 'Mouse',
    'Server', 'Network', 'Monitor', 'Printer', 'Audio / Conference',
    'Tablet', 'Other'
)

_CATEGORY_SYNONYMS = {
    'laptop': 'Laptop',
    'laptops': 'Laptop',
    'notebook': 'Laptop',
    'notebooks': 'Laptop',
    'ultrabook': 'Laptop',
    'macbook': 'Laptop',
    'desktop': 'Desktop',
    'desktops': 'Desktop',
    'workstation': 'Desktop',
    'workstations': 'Desktop',
    'pc': 'Desktop',
    'imac': 'Desktop',
    'phone': 'Phone',
    'phones': 'Phone',
    'mobile': 'Phone',
    'smartphone': 'Phone',
    'smartphones': 'Phone',
    'headphone': 'Headphone',
    'headphones': 'Headphone',
    'headset': 'Headphone',
    'headsets': 'Headphone',
    'earphone': 'Headphone',
    'earphones': 'Headphone',
    'keyboard': 'Keyboard',
    'keyboards': 'Keyboard',
    'mouse': 'Mouse',
    'mice': 'Mouse',
    'server': 'Server',
    'servers': 'Server',
    'rack': 'Server',
    'network': 'Network',
    'networking': 'Network',
    'switch': 'Network',
    'switches': 'Network',
    'router': 'Network',
    'routers': 'Network',
    'firewall': 'Network',
    'accesspoint': 'Network',
    'wifi': 'Network',
    'monitor': 'Monitor',
    'monitors': 'Monitor',
    'display': 'Monitor',
    'displays': 'Monitor',
    'screen': 'Monitor',
    'printer': 'Printer',
    'printers': 'Printer',
    'scanner': 'Printer',
    'scanners': 'Printer',
    'mfp': 'Printer',
    'audio': 'Audio / Conference',
    'audioconference': 'Audio / Conference',
    'conference': 'Audio / Conference',
    'speaker': 'Audio / Conference',
    'speakerphone': 'Audio / Conference',
    'webcam': 'Audio / Conference',
    'tablet': 'Tablet',
    'tablets': 'Tablet',
    'ipad': 'Tablet',
    'other': 'Other',
    'others': 'Other',
    'accessory': 'Other',
    'accessories': 'Other',
    'peripheral': 'Other',
    'peripherals': 'Other',
}

_GENERIC_SHEET_NAMES = {
    '', 'sheet', 'sheet1', 'sheet2', 'sheet3', 'all', 'allassets',
    'assets', 'inventory', 'itinventory', 'data', 'master', 'list',
    'import', 'export', 'devices', 'catalog'
}

_ASSET_HEADER_ALIASES = {
    'source_asset_id': {'assetid', 'id', 'deviceid', 'srno', 'sno'},
    'serial_number': {'serial', 'serialno', 'serialnumber', 'sn', 'servicetag', 'assetserial', 'serialservicetag'},
    'barcode': {'barcode', 'assettag', 'tag', 'assetcode', 'code', 'qr', 'qrcode'},
    'asset_type': {'assettype', 'category', 'devicecategory', 'type', 'devicetype', 'assetcategory'},
    'manufacturer': {'manufacturer', 'brand', 'make', 'oem', 'company'},
    'model': {'model', 'modelname', 'modelno', 'modelnumber', 'productmodel'},
    'device_name': {'devicename', 'hostname', 'computername', 'pcname', 'machinename', 'name'},
    'product_code': {'productcode', 'sku', 'partno', 'partnumber', 'mtm', 'expresscode', 'modelcode'},
    'cpu': {'cpu', 'processor', 'cpumodel', 'chip', 'chipset', 'screensizeresolution', 'screensize', 'resolution', 'display', 'portsinterfaces', 'ports', 'printertype', 'printertypeoutput', 'connectivity', 'connectivityinterface', 'connectiontype', 'typeoutput'},
    'ram_vendor': {'ramvendor', 'rammanufacturer', 'memoryvendor', 'memorymanufacturer'},
    'ram_size': {'ramsize', 'memorysize'},
    'ram_serial': {'ramserialno', 'ramserial', 'ramserialnumber', 'ramsn', 'memoryserial'},
    'ram': {'ram', 'memory', 'rammemory', 'ramgb', 'panelrefreshrate', 'paneltyperefreshrate', 'panel', 'refreshrate', 'poebudgetmemory', 'poebudget', 'printspeedduplex', 'printspeedpapersize', 'audiomicfeatures', 'keysensorspec', 'keysensorspecdetails'},
    'storage_vendor': {'storagevendor', 'storagemanufacturer', 'diskvendor', 'diskmanufacturer'},
    'storage_model': {'storagemodel', 'diskmodel', 'drivemodel'},
    'storage_serial': {'storageserialno', 'storageserial', 'storageserialnumber', 'storagesn', 'diskserial', 'diskserialno'},
    'storage_size': {'storagesize', 'disksize', 'drivesize'},
    'storage': {'storage', 'disk', 'drive', 'ssd', 'hdd', 'capacity', 'internalstorage', 'portsconnectivity', 'throughputspeed', 'switchingcapacityspeed', 'interfacetoner', 'interfacetonerink', 'batterypower', 'batteryrangeaccessories', 'compatibilitypower', 'compatibilitypowercolor'},
    'motherboard_mfg': {'motherboardmanufacturer', 'motherboardmfg', 'boardmanufacturer', 'boardmfg', 'mainboardmanufacturer'},
    'motherboard_product': {'motherboardproduct', 'motherboardmodel', 'boardproduct', 'boardmodel', 'mainboardmodel'},
    'motherboard_serial': {'motherboardserialno', 'motherboardserial', 'motherboardserialnumber', 'boardserial', 'boardserialno'},
    'motherboard': {'motherboard', 'mainboard', 'systemboard', 'logicboard'},
    'os_name': {'os', 'osname', 'operatingsystem', 'osversion', 'platform', 'mobileos', 'mobileosversion', 'firmware', 'firmwarenetworkos', 'networkos'},
    'mac_address': {'mac', 'macaddress', 'macaddr', 'physicaladdress', 'basemacaddress', 'wifibluetoothmac', 'bluetoothmac'},
    'ip_address': {'ip', 'ipaddress', 'ipv4', 'ipaddr', 'managementip', 'managementipaddress', 'printernetworkip', 'imeiwifiip'},
    'status': {'status', 'assetstatus', 'state', 'condition'},
    'assigned_to': {'assignedto', 'assignee', 'employee', 'employeename', 'assignedemployee', 'user', 'owner', 'username'},
    'assigned_email': {'email', 'employeeemail', 'assignedemail', 'useremail', 'emailid'},
    'assigned_date': {'assigneddate', 'assigndate', 'allocationdate', 'issuedate'},
    'department': {'department', 'dept', 'team', 'division', 'unit'},
    'location': {'location', 'office', 'branch', 'site', 'floor'},
    'vendor_name': {'vendor', 'vendorname', 'supplier', 'seller', 'dealer'},
    'vendor_details': {'vendordetails', 'vendoraddress', 'vendorinfo', 'gstin'},
    'invoice_number': {'invoice', 'invoiceno', 'invoicenumber', 'billno', 'billnumber'},
    'purchase_date': {'purchasedate', 'boughtdate', 'invoicedate', 'dateofpurchase'},
    'purchase_price': {'purchaseprice', 'price', 'cost', 'purchasecost', 'amount', 'unitprice', 'value'},
    'currency': {'currency', 'curr'},
    'warranty_months': {'warrantymonths', 'warrantyperiod', 'warranty'},
    'warranty_expiry': {'warrantyexpiry', 'warrantyend', 'warrantydate', 'warrantyvalidtill'},
    'useful_life_years': {'usefullife', 'usefullifeyears', 'lifeyears'},
    'deprecated_at': {'deprecationdate', 'deprecatedat', 'deprecateddate', 'deprecateat', 'retirementdate'},
    'deprecation_reason': {'deprecationreason', 'deprecatedreason'},
    'notes': {'notes', 'remarks', 'remarkstelemetry', 'telemetry', 'comments', 'description', 'specs', 'specifications'},
    'discovered_at': {'discoveredat', 'createdat', 'enrolledat', 'discoverydate'},
}


def normalize_asset_category(raw_cat: str, fallback_text: str = '', brand: str = '') -> str:
    """Normalizes any user-supplied or sheet-supplied category to standard categories."""
    cleaned = str(raw_cat or '').strip()
    if cleaned:
        key = re.sub(r'[^a-z0-9]', '', cleaned.lower())
        if key in _CATEGORY_SYNONYMS:
            return _CATEGORY_SYNONYMS[key]
        # Partial token match against synonym map
        for syn_k, syn_v in _CATEGORY_SYNONYMS.items():
            if len(syn_k) >= 4 and syn_k in key:
                return syn_v
        # If user intentionally typed a custom category name like "POS Terminal", keep Title Case
        if len(cleaned) <= 50 and not fallback_text:
            return cleaned
    return extract_asset_type(f"{cleaned} {fallback_text}".strip(), brand)


def auto_categorize_asset_row(rec: dict, sheet_name: str = '') -> tuple:
    """
    Determines the best asset_type for an imported row and returns (category, reason).
    Priority: explicit column -> meaningful sheet tab name -> model/specs/brand AI heuristics.
    """
    raw_col_cat = str(rec.get('asset_type') or '').strip()
    combined = ' '.join(str(rec.get(k) or '') for k in (
        'manufacturer', 'model', 'device_name', 'product_code',
        'cpu', 'ram', 'storage', 'os_name', 'motherboard_mfg', 'motherboard_product', 'notes'
    )).strip()
    brand = str(rec.get('manufacturer') or '').strip()

    if raw_col_cat:
        cat = normalize_asset_category(raw_col_cat, combined, brand)
        return cat, 'Category Column'

    sheet_key = re.sub(r'[^a-z0-9]', '', (sheet_name or '').lower())
    if sheet_key and sheet_key not in _GENERIC_SHEET_NAMES:
        if sheet_key in _CATEGORY_SYNONYMS:
            return _CATEGORY_SYNONYMS[sheet_key], f'Sheet ({sheet_name})'
        for syn_k, syn_v in _CATEGORY_SYNONYMS.items():
            if len(syn_k) >= 4 and syn_k in sheet_key:
                return syn_v, f'Sheet ({sheet_name})'

    lower = combined.lower()
    # Check peripherals/accessories before falling back to Laptop
    if re.search(r'\b(dock|docking\s*station|ups|cable|adapter|charger|hub|dongle|bag|stand|kvm|ssd\s*enclosure)\b', lower):
        return 'Other', 'Auto-Categorized (Peripheral)'

    inferred_type = extract_asset_type(combined, brand)
    if inferred_type == 'Laptop' and lower:
        # Check if it clearly matches Laptop keywords or OS/CPU
        if not re.search(r'\b(laptop|notebook|macbook|thinkpad|latitude|vostro|inspiron|elitebook|probook|zenbook|vivobook|surface|ultrabook|windows|ubuntu|macos|core\s*i\d|ryzen|m1|m2|m3|m4)\b', lower):
            # Also try ai_infer_device in case brand catalog identifies it
            ai_guess = ai_infer_device(combined, str(rec.get('serial_number') or rec.get('barcode') or ''))
            if ai_guess.get('asset_type') and ai_guess['asset_type'] != 'Laptop':
                return ai_guess['asset_type'], 'Auto-Categorized (AI)'
            if not rec.get('cpu') and not rec.get('os_name') and not brand:
                return 'Other', 'Auto-Categorized (General)'
        return 'Laptop', 'Auto-Categorized'
    return inferred_type or 'Other', 'Auto-Categorized'


def _excel_serial_to_date(raw_val: str) -> str:
    """Converts Excel numeric serial dates or text dates into YYYY-MM-DD."""
    s = str(raw_val or '').strip()
    if not s:
        return ''
    if re.fullmatch(r'\d{5}(?:\.\d+)?', s):
        try:
            days = int(float(s))
            if 25000 <= days <= 75000:
                from datetime import date, timedelta
                return (date(1899, 12, 30) + timedelta(days=days)).isoformat()
        except Exception:
            pass
    return normalize_date_str(s) or s


def _read_xlsx_sheets(xlsx_bytes: bytes) -> list:
    """
    Reads ALL worksheets from an .xlsx file in workbook order, preserving tab names.
    Returns list of (sheet_name, rows).
    """
    sheets_out = []
    with zipfile.ZipFile(io.BytesIO(xlsx_bytes), 'r') as zf:
        names = set(zf.namelist())
        shared_strings = []
        if 'xl/sharedStrings.xml' in names:
            root = _safe_read_zip_xml(zf, 'xl/sharedStrings.xml')
            for si in root.findall('{*}si'):
                text_parts = [t.text or '' for t in si.iter() if t.tag.endswith('}t')]
                shared_strings.append(''.join(text_parts))

        # Resolve workbook sheet titles -> worksheet XML paths
        sheet_targets = []
        if 'xl/workbook.xml' in names and 'xl/_rels/workbook.xml.rels' in names:
            try:
                rels_root = _safe_read_zip_xml(zf, 'xl/_rels/workbook.xml.rels')
                rid_to_target = {}
                for rel in rels_root.findall('{*}Relationship'):
                    rid = rel.attrib.get('Id', '')
                    tgt = rel.attrib.get('Target', '').lstrip('/')
                    if tgt and not tgt.startswith('xl/'):
                        tgt = 'xl/' + tgt
                    if rid and tgt:
                        rid_to_target[rid] = tgt

                wb_root = _safe_read_zip_xml(zf, 'xl/workbook.xml')
                for sh in wb_root.findall('.//{*}sheet'):
                    sh_name = sh.attrib.get('name', '').strip() or f'Sheet{len(sheet_targets) + 1}'
                    rid = ''
                    for k, v in sh.attrib.items():
                        if k.endswith('}id') or k == 'r:id':
                            rid = v
                            break
                    tgt = rid_to_target.get(rid, '')
                    if tgt and tgt in names:
                        sheet_targets.append((sh_name, tgt))
            except ValueError:
                raise
            except Exception:
                sheet_targets = []

        if not sheet_targets:
            xml_paths = sorted(
                n for n in names
                if n.startswith('xl/worksheets/sheet') and n.endswith('.xml')
            )
            sheet_targets = [(os.path.splitext(os.path.basename(p))[0], p) for p in xml_paths]

        for sh_title, sh_path in sheet_targets:
            rows = []
            sheet_root = _safe_read_zip_xml(zf, sh_path)
            for row_el in sheet_root.findall('.//{*}sheetData/{*}row'):
                row_vals = {}
                max_idx = -1
                for c_el in row_el.findall('{*}c'):
                    ref = c_el.attrib.get('r', '')
                    col_idx = _xlsx_col_to_index(ref) if ref else (max_idx + 1)
                    max_idx = max(max_idx, col_idx)
                    c_type = c_el.attrib.get('t', '')
                    val = ''
                    if c_type == 'inlineStr':
                        val = ''.join(t.text or '' for t in c_el.iter() if t.tag.endswith('}t'))
                    else:
                        v_el = c_el.find('{*}v')
                        if v_el is not None and v_el.text is not None:
                            raw_v = v_el.text
                            if c_type == 's':
                                try:
                                    val = shared_strings[int(raw_v)]
                                except Exception:
                                    val = raw_v
                            else:
                                val = raw_v
                    row_vals[col_idx] = str(val).strip()
                if row_vals:
                    row_list = [row_vals.get(i, '') for i in range(max_idx + 1)]
                    if any(str(x).strip() for x in row_list):
                        rows.append(row_list)
            if rows:
                sheets_out.append((sh_title, rows))
    return sheets_out


def _read_spreadsheetml_sheets(xml_bytes: bytes) -> list:
    """Reads SpreadsheetML (.xls / .xml) multi-worksheet workbooks safely."""
    sheets_out = []
    root = _safe_parse_xml(xml_bytes)
    for idx, ws in enumerate(root.findall('.//{*}Worksheet'), 1):
        sh_name = ''
        for k, v in ws.attrib.items():
            if k.endswith('}Name') or k == 'Name':
                sh_name = v.strip()
                break
        sh_name = sh_name or f'Sheet{idx}'
        rows = []
        for r_el in ws.findall('.//{*}Row'):
            row_list = []
            for c_el in r_el.findall('{*}Cell'):
                idx_attr = None
                for k, v in c_el.attrib.items():
                    if k.endswith('}Index') or k == 'Index':
                        try:
                            idx_attr = int(v) - 1
                        except Exception:
                            idx_attr = None
                        break
                if idx_attr is not None and idx_attr > len(row_list):
                    row_list.extend([''] * (idx_attr - len(row_list)))
                d_el = c_el.find('{*}Data')
                val = ''.join(d_el.itertext()).strip() if d_el is not None else ''
                row_list.append(val)
            if any(x.strip() for x in row_list):
                rows.append(row_list)
        if rows:
            sheets_out.append((sh_name, rows))
    return sheets_out


def _map_asset_headers(header_row: list) -> dict:
    col_map = {}
    for idx, col in enumerate(header_row):
        norm = _norm_header_key(str(col or ''))
        if not norm:
            continue
        for field, aliases in _ASSET_HEADER_ALIASES.items():
            if norm in aliases and field not in col_map.values():
                col_map[idx] = field
                break
    return col_map


def parse_asset_excel_file(
    file_bytes: bytes,
    filename: str = '',
    mime_type: str = '',
    upload_mode: str = 'auto',
    target_category: str = '',
    sort_order: str = 'asc',
) -> dict:
    """
    Parses an uploaded .xlsx, XML .xls, or .csv asset spreadsheet either in:
    - upload_mode='category': forces every row into target_category
    - upload_mode='auto': auto-categorizes every row via Category column, Sheet tab name, or AI/model heuristics
    """
    if not file_bytes:
        raise ValueError('Empty spreadsheet file provided')

    mode = 'category' if str(upload_mode or '').strip().lower() == 'category' else 'auto'
    resolved_target_cat = normalize_asset_category(target_category) if mode == 'category' and target_category else ''
    if mode == 'category' and not resolved_target_cat:
        raise ValueError('Please select a target category for Category-Wise Excel upload')

    ext = os.path.splitext(filename or '')[1].lower()
    head_bytes = file_bytes[:16].lstrip()

    sheets = []
    source = ''

    # Detect legacy binary OLE2 .xls (not ZIP/XML/text)
    if file_bytes[:8] == b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1':
        try:
            import xlrd  # type: ignore
            wb = xlrd.open_workbook(file_contents=file_bytes)
            for sh in wb.sheets():
                rows = []
                for rx in range(sh.nrows):
                    row_vals = [str(sh.cell_value(rx, cx) or '').strip() for cx in range(sh.ncols)]
                    if any(row_vals):
                        rows.append(row_vals)
                if rows:
                    sheets.append((sh.name, rows))
            source = 'Excel (.xls) Parser'
        except ImportError:
            raise ValueError('Legacy binary .xls file detected. Please save the workbook as .xlsx (or .csv) and upload again.')
    elif ext == '.xlsx' or file_bytes[:2] == b'PK' or 'spreadsheetml' in (mime_type or ''):
        sheets = _read_xlsx_sheets(file_bytes)
        source = 'Excel (.xlsx) Multi-Sheet Parser'
    elif head_bytes.startswith(b'<?xml') or head_bytes.startswith(b'<Workbook'):
        sheets = _read_spreadsheetml_sheets(file_bytes)
        source = 'SpreadsheetML (.xls/.xml) Parser'
    elif ext in ('.csv', '.tsv', '.txt', '.xls') or mime_type in ('text/csv', 'text/plain', 'application/csv'):
        rows = _read_csv_rows(file_bytes)
        if rows:
            sheets = [(os.path.splitext(os.path.basename(filename or 'Assets'))[0], rows)]
        source = 'Tabular CSV Parser'
    else:
        raise ValueError('Unsupported spreadsheet format. Please upload an Excel (.xlsx / XML .xls) or .csv file.')

    if not sheets:
        raise ValueError('No rows found in the uploaded spreadsheet.')

    parsed_assets = []
    category_counts = {}

    for sh_name, rows in sheets:
        if not rows:
            continue
        header_idx = None
        col_map = {}
        for idx, row in enumerate(rows[:6]):
            candidate = _map_asset_headers(row)
            if len(candidate) >= 2 and any(k in candidate.values() for k in ('serial_number', 'barcode', 'model', 'manufacturer', 'device_name', 'asset_type')):
                header_idx = idx
                col_map = candidate
                break

        if not col_map:
            # Positional fallback: Serial, Category, Manufacturer, Model, CPU, RAM, Storage, Assigned To, Status
            col_map = {
                0: 'serial_number', 1: 'asset_type', 2: 'manufacturer', 3: 'model',
                4: 'cpu', 5: 'ram', 6: 'storage', 7: 'assigned_to', 8: 'status'
            }
            data_rows = rows
        else:
            data_rows = rows[header_idx + 1:]

        for row in data_rows:
            rec = {}
            for c_idx, field in col_map.items():
                if c_idx < len(row):
                    rec[field] = str(row[c_idx] or '').strip()

            # Skip blank / summary footer rows
            core_vals = [rec.get(k) for k in ('serial_number', 'barcode', 'manufacturer', 'model', 'device_name', 'product_code')]
            if not any(v for v in core_vals):
                continue
            first_cell = str(core_vals[0] or '').strip().lower()
            if first_cell.startswith('total') and not rec.get('model') and not rec.get('manufacturer'):
                continue

            if mode == 'category':
                final_cat = resolved_target_cat
                cat_reason = f'Selected Category ({resolved_target_cat})'
            else:
                final_cat, cat_reason = auto_categorize_asset_row(rec, sh_name)

            # Enrich brand/specs if manufacturer or model is recognizable and specs are sparse
            sn = rec.get('serial_number') or rec.get('barcode') or ''
            bc = rec.get('barcode') or sn
            if rec.get('manufacturer') or rec.get('model') or sn:
                if not rec.get('manufacturer') or (not rec.get('cpu') and final_cat in ('Laptop', 'Desktop', 'Server')):
                    guess = ai_infer_device(f"{rec.get('manufacturer', '')} {rec.get('model', '')} {rec.get('notes', '')}".strip(), sn)
                    if not rec.get('manufacturer') and guess.get('manufacturer'):
                        rec['manufacturer'] = guess['manufacturer']
                    if not rec.get('model') and guess.get('model'):
                        rec['model'] = guess['model']

            price_val = to_float(rec.get('purchase_price'), None)
            war_months = to_int(rec.get('warranty_months'), None)
            life_years = to_float(rec.get('useful_life_years'), None)
            if life_years is None:
                life_years = DEFAULT_USEFUL_LIFE_BY_TYPE.get(final_cat.lower(), 3.0)

            p_date = _excel_serial_to_date(rec.get('purchase_date', ''))
            w_exp = _excel_serial_to_date(rec.get('warranty_expiry', ''))
            if not w_exp and p_date and war_months:
                w_exp = add_months_to_date(p_date, war_months)
            a_date = _excel_serial_to_date(rec.get('assigned_date', ''))

            assigned_to = str(rec.get('assigned_to') or '').strip()[:255]
            raw_status = str(rec.get('status') or '').strip()
            norm_status = ''
            for st_cand in ('Available', 'Assigned', 'In Repair', 'Retired', 'Deprecated'):
                if raw_status.lower() == st_cand.lower():
                    norm_status = st_cand
                    break
            if not norm_status:
                if 'repair' in raw_status.lower():
                    norm_status = 'In Repair'
                elif 'retire' in raw_status.lower():
                    norm_status = 'Retired'
                elif 'deprec' in raw_status.lower():
                    norm_status = 'Deprecated'
                elif 'assign' in raw_status.lower() or assigned_to:
                    norm_status = 'Assigned'
                else:
                    norm_status = 'Available'

            raw_dep_at = str(rec.get('deprecated_at') or '').strip()
            dep_at = raw_dep_at if ('T' in raw_dep_at or ':' in raw_dep_at) else _excel_serial_to_date(raw_dep_at)
            dep_reason = str(rec.get('deprecation_reason') or '').strip()[:500]
            raw_disc = str(rec.get('discovered_at') or '').strip()
            disc_at = raw_disc if ('T' in raw_disc or ':' in raw_disc) else _excel_serial_to_date(raw_disc)
            src_id_raw = str(rec.get('source_asset_id') or '').lstrip('#').strip()
            src_asset_id = to_int(src_id_raw, None)

            dev_name = str(rec.get('device_name') or '').strip()[:255]
            cpu_str = str(rec.get('cpu') or '').strip()[:255]

            ram_vendor = str(rec.get('ram_vendor') or '').strip()[:255]
            ram_size = str(rec.get('ram_size') or '').strip()[:100]
            ram_serial = str(rec.get('ram_serial') or '').strip()[:255]
            ram_str = str(rec.get('ram') or '').strip()[:255]
            if not ram_str and (ram_size or ram_vendor):
                if ram_size and not re.search(r'\bRAM\b', ram_size, re.IGNORECASE):
                    ram_str = f"{ram_size} RAM"
                else:
                    ram_str = ram_size or ram_vendor

            st_vendor = str(rec.get('storage_vendor') or '').strip()[:255]
            st_model = str(rec.get('storage_model') or '').strip()[:255]
            st_serial = str(rec.get('storage_serial') or '').strip()[:255]
            st_size = str(rec.get('storage_size') or '').strip()[:100]
            st_str = str(rec.get('storage') or '').strip()[:255]
            if not st_str and (st_size or st_model or st_vendor):
                parts = []
                if st_size:
                    parts.append(st_size)
                if st_model and st_vendor and st_vendor.lower() not in st_model.lower():
                    parts.append(f"({st_vendor} {st_model})")
                elif st_model:
                    parts.append(f"({st_model})")
                elif st_vendor:
                    parts.append(f"({st_vendor})")
                st_str = ' '.join(parts).strip()[:255]

            mb_mfg = str(rec.get('motherboard_mfg') or '').strip()[:255]
            mb_prod = str(rec.get('motherboard_product') or '').strip()[:255]
            mb_ser = str(rec.get('motherboard_serial') or '').strip()[:255]
            mb_str = str(rec.get('motherboard') or '').strip()[:500]
            if not mb_str and (mb_mfg or mb_prod or mb_ser):
                base_mb = f"{mb_mfg} {mb_prod}".strip()
                if mb_ser and mb_ser.lower() not in ('n/a', 'none', 'to be filled by o.e.m.', 'default string'):
                    mb_str = f"{base_mb} (S/N: {mb_ser})".strip() if base_mb else f"S/N: {mb_ser}"
                else:
                    mb_str = base_mb

            rec_out = {
                'source_asset_id': src_asset_id,
                'serial_number': sn[:255],
                'barcode': bc[:255],
                'asset_type': final_cat[:100],
                'category_reason': cat_reason,
                'sheet_name': sh_name,
                'manufacturer': str(rec.get('manufacturer') or '')[:255],
                'model': str(rec.get('model') or '')[:255],
                'device_name': dev_name,
                'hostname': dev_name,
                'product_code': str(rec.get('product_code') or '')[:255],
                'cpu': cpu_str,
                'cpu_model': cpu_str,
                'ram': ram_str,
                'ram_vendor': ram_vendor,
                'ram_size': ram_size,
                'ram_serial': ram_serial,
                'storage': st_str,
                'storage_vendor': st_vendor,
                'storage_model': st_model,
                'storage_serial': st_serial,
                'storage_size': st_size,
                'motherboard': mb_str,
                'motherboard_mfg': mb_mfg,
                'motherboard_product': mb_prod,
                'motherboard_serial': mb_ser,
                'os_name': str(rec.get('os_name') or '')[:255],
                'mac_address': str(rec.get('mac_address') or '')[:255],
                'ip_address': str(rec.get('ip_address') or '')[:255],
                'status': norm_status,
                'assigned_to': assigned_to,
                'assigned_email': str(rec.get('assigned_email') or '')[:255],
                'assigned_date': a_date,
                'department': str(rec.get('department') or '')[:255],
                'location': str(rec.get('location') or '')[:255],
                'vendor_name': str(rec.get('vendor_name') or '')[:255],
                'vendor_details': str(rec.get('vendor_details') or '')[:1000],
                'invoice_number': str(rec.get('invoice_number') or '')[:100],
                'purchase_date': p_date,
                'purchase_price': price_val,
                'currency': (str(rec.get('currency') or 'INR').strip().upper()[:16]) or 'INR',
                'warranty_months': war_months,
                'warranty_expiry': w_exp,
                'useful_life_years': life_years,
                'deprecated_at': dep_at[:100],
                'deprecation_reason': dep_reason,
                'discovered_at': disc_at[:100],
                'notes': str(rec.get('notes') or '')[:2000],
            }
            parsed_assets.append(rec_out)
            category_counts[final_cat] = category_counts.get(final_cat, 0) + 1

    order_mode = str(sort_order or 'asc').strip().lower()
    if order_mode in ('asc', 'desc') and len(parsed_assets) > 1:
        id_rows = sum(1 for x in parsed_assets if x.get('source_asset_id') is not None)
        disc_rows = [x.get('discovered_at') or '' for x in parsed_assets if (x.get('discovered_at') or '').strip()]
        if id_rows >= max(2, len(parsed_assets) // 2):
            with_id = [(idx, x) for idx, x in enumerate(parsed_assets) if x.get('source_asset_id') is not None]
            without_id = [x for x in parsed_assets if x.get('source_asset_id') is None]
            with_id.sort(key=lambda pair: (int(pair[1]['source_asset_id']), pair[0]), reverse=(order_mode == 'desc'))
            parsed_assets = [pair[1] for pair in with_id] + without_id
        elif len(set(disc_rows)) >= 2:
            indexed = list(enumerate(parsed_assets))
            if order_mode == 'asc':
                indexed.sort(key=lambda pair: (pair[1].get('discovered_at') or '9999-99-99', pair[0]))
            else:
                indexed.sort(key=lambda pair: (pair[1].get('discovered_at') or '', -pair[0]), reverse=True)
            parsed_assets = [pair[1] for pair in indexed]
        elif order_mode == 'desc':
            parsed_assets.reverse()

    return {
        'ok': True,
        'source': source,
        'upload_mode': mode,
        'sort_order': order_mode,
        'target_category': resolved_target_cat,
        'sheets_processed': [s[0] for s in sheets],
        'assets': parsed_assets,
        'count': len(parsed_assets),
        'category_counts': category_counts,
    }




