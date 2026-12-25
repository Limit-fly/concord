"""Refresh Google service IPs using Google's public IP ranges, excluding Cloud tenants."""
import ipaddress
import json
from pathlib import Path
from urllib.request import urlopen


def fetch(name):
    with urlopen(f"https://www.gstatic.com/ipranges/{name}.json", timeout=30) as response:
        data = json.load(response)
    networks = [
        ipaddress.ip_network(item.get("ipv4Prefix") or item["ipv6Prefix"])
        for item in data["prefixes"]
    ]
    if not networks:
        raise ValueError(name)
    return data["syncToken"], networks


def subtract(ranges, excluded):
    for cloud in excluded:
        remaining = []
        for network in ranges:
            if network.version != cloud.version or not network.overlaps(cloud):
                remaining.append(network)
            elif not network.subnet_of(cloud):
                remaining.extend(network.address_exclude(cloud))
        ranges = remaining
    for version in (4, 6):
        yield from ipaddress.collapse_addresses(n for n in ranges if n.version == version)


if __name__ == "__main__":
    token, google = fetch("goog")
    cloud_token, tenants = fetch("cloud")
    if token != cloud_token:
        raise ValueError("Google IP snapshots differ, retry later")
    output = Path(__file__).with_name("ranges.txt")
    output.write_text("".join(f"{net}\n" for net in subtract(google, tenants)), encoding="ascii", newline="\n")
