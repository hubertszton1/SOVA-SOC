#!/usr/bin/env python3
"""SOVA SOC parser - tails Suricata eve.json, enriches alerts, notifies Discord."""
import json
import time
import os
import urllib.request
from urllib.error import URLError
from urllib.parse import urlencode
import ipaddress


def _load_env(path=".env"):
    """Load key=value pairs from a local .env file into the environment."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), path)
    if os.path.exists(p):
        for line in open(p):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


_load_env()

EVE_PATH = os.path.expanduser("~/monitoring/suricata_logs/eve.json")
WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY")

# Internal asset mapping (CMDB simulation)
ASSET_MAP = {
    "192.168.20.50": "MES workstation (DMZ)",
    "192.168.40.10": "Main PLC (OT Production)",
    "192.168.10.10": "Corporate Management PC",
    "192.168.77.86": "OPNsense Firewall (Gateway)",
}


def get_asset_tag(ip):
    """Resolve an IP to a friendly asset name, if known."""
    if ip in ASSET_MAP:
        return f"{ASSET_MAP[ip]} ({ip})"
    return ip


def check_abuseipdb(ip):
    """Check IP reputation via AbuseIPDB, but only for public addresses."""
    try:
        # Skip private (RFC 1918) lab addresses - they have no external reputation
        if ipaddress.ip_address(ip).is_private:
            return "Internal", "N/A"

        url = "https://api.abuseipdb.com/api/v2/check"
        params = {"ipAddress": ip, "maxAgeInDays": "90"}
        req_url = f"{url}?{urlencode(params)}"

        req = urllib.request.Request(req_url, headers={
            "Key": ABUSEIPDB_API_KEY,
            "Accept": "application/json",
        })

        with urllib.request.urlopen(req, timeout=5) as response:
            result = json.loads(response.read().decode("utf-8"))
            data = result.get("data", {})
            country = data.get("countryCode", "Unknown")
            score = data.get("abuseConfidenceScore", 0)
            return country, f"{score}%"
    except Exception as e:
        print(f"[-] AbuseIPDB check failed: {e}")
        return "Unknown", "Error"


def format_timestamp(raw_ts):
    """Convert an ISO timestamp into a readable 'YYYY-MM-DD HH:MM:SS UTC' string."""
    try:
        date_part, remainder = raw_ts.split("T")
        time_part = remainder.split(".")[0]
        return f"{date_part} {time_part} UTC"
    except Exception:
        return raw_ts


def send_to_discord(timestamp, signature, severity, src, dest, port, proto, app_proto, country, abuse_score):
    """Format and deliver an enriched alert embed to the Discord webhook."""
    src_enriched = get_asset_tag(src)
    dest_enriched = get_asset_tag(dest)

    fields = [
        {"name": "Signature", "value": f"**{signature}**", "inline": False},
        {"name": "Time", "value": timestamp, "inline": True},
        {"name": "Severity", "value": str(severity), "inline": True},
        {"name": "Source Asset", "value": src_enriched, "inline": False},
        {"name": "Destination Asset", "value": f"{dest_enriched} on Port {port}", "inline": False},
    ]

    if country != "Internal":
        fields.append({"name": "Source Location", "value": f":flag_{country.lower()}: {country}", "inline": True})
        fields.append({"name": "Abuse Score", "value": f"🚨 {abuse_score}", "inline": True})

    fields.append({"name": "Protocol", "value": f"{proto} ({app_proto})", "inline": False})

    payload = {
        "username": "SOVA SOC",
        "embeds": [{
            "title": "⚠️ SECURITY ALERT DETECTED",
            "color": 15158332,
            "fields": fields,
            "footer": {"text": "SOVA - Network Security Monitoring Lab"},
        }],
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        WEBHOOK_URL, data=data,
        headers={"Content-Type": "application/json", "User-Agent": "SOVA-Bot"},
    )
    try:
        urllib.request.urlopen(req)
        print("[✓] Notification successfully sent to Discord!")
    except URLError as e:
        print(f"[!] Discord connection error: {e}")


def parse_alerts():
    """Poll eve.json for changes and process new alerts (deduplicated by content hash)."""
    print(f"[+] SOVA Monitor started. Tailing file: {EVE_PATH}")
    last_mtime = 0
    last_size = 0
    seen_timestamps = set()
    first_run = True

    while True:
        try:
            stat = os.stat(EVE_PATH)
            current_mtime = stat.st_mtime
            current_size = stat.st_size

            if current_mtime != last_mtime or current_size != last_size:
                time.sleep(0.5)

                with open(EVE_PATH, "r") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        try:
                            data = json.loads(line)
                            if data.get("event_type") == "alert":
                                ts = data.get("timestamp")
                                alert = data.get("alert", {})

                                clean_ts = format_timestamp(ts)
                                sig = alert.get("signature", "Unknown")
                                src = data.get("src_ip")
                                dst = data.get("dest_ip")

                                alert_hash = f"{clean_ts}_{sig}_{src}_{dst}"

                                if alert_hash not in seen_timestamps:
                                    seen_timestamps.add(alert_hash)

                                    if not first_run:
                                        sev = alert.get("severity", "Unknown")
                                        port = data.get("dest_port")
                                        proto = data.get("proto")
                                        app_proto = data.get("app_proto", "L4")

                                        # Enrich with AbuseIPDB reputation
                                        country, abuse_score = check_abuseipdb(src)

                                        print("\n" + "=" * 60)
                                        print("[⚠️ NEW SECURITY ALERT]")
                                        print(f"Time:        {clean_ts}")
                                        print(f"Signature:   {sig}")
                                        print(f"Severity:    {sev}")
                                        print(f"Source:      {get_asset_tag(src)}")
                                        print(f"Destination: {get_asset_tag(dst)} (Port: {port})")
                                        if country != "Internal":
                                            print(f"Location:    {country} (Abuse Score: {abuse_score})")
                                        print(f"Protocol:    {proto} ({app_proto})")
                                        print("=" * 60)

                                        send_to_discord(clean_ts, sig, sev, src, dst, port, proto, app_proto, country, abuse_score)

                        except json.JSONDecodeError:
                            continue

                last_mtime = current_mtime
                last_size = current_size

                if first_run:
                    print("[i] Historical alerts loaded into memory (skipped sending).")
                    first_run = False

        except FileNotFoundError:
            pass

        time.sleep(1)


if __name__ == "__main__":
    parse_alerts()