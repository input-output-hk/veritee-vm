"""Private, proxy-only network for the native service."""

import json
import os
from pathlib import Path
import re
import subprocess

from native_app import APP_IP
from proxy_policy import APP_PROXY_GATEWAY, APP_PROXY_PORT

NAMESPACE = "veritee-app"
BRIDGE = "br-vt-native"
CADDY = "172.30.255.2"
LINK = "vt-app"


def caddy_endpoint():
    network = json.loads(subprocess.check_output(
        ["docker", "network", "inspect", "veritee-native-app"]
    ))[0]
    endpoints = network["Containers"]
    ipam = network["IPAM"]["Config"]
    if (network["Driver"] != "bridge" or not network["Internal"]
            or network["Options"]["com.docker.network.bridge.name"] != BRIDGE or len(endpoints) != 1):
        raise RuntimeError("Unexpected native app bridge")
    if (len(ipam) != 1 or ipam[0].get("Subnet") != "172.30.255.0/24"
            or ipam[0].get("Gateway") != APP_PROXY_GATEWAY
            or ipam[0].get("AuxiliaryAddresses") != {NAMESPACE: APP_IP}):
        raise RuntimeError("Unexpected native app bridge address allocation")
    container, endpoint = next(iter(endpoints.items()))
    mac = endpoint["MacAddress"]
    if (endpoint["IPv4Address"] != f"{CADDY}/24"
            or not re.fullmatch(r"[a-f0-9]{2}(:[a-f0-9]{2}){5}", mac)
            or subprocess.check_output(["docker", "inspect", "--format",
                '{{index .Config.Labels "com.docker.compose.service"}}', container], text=True).strip() != "caddy"):
        raise RuntimeError("Expected Caddy on the private bridge")
    return container, mac


def create_namespace():
    caddy_endpoint()
    # The only peer is on the internal bridge. No default route or published port.
    if Path("/run/netns", NAMESPACE).exists():
        subprocess.run(["ip", "netns", "del", NAMESPACE], check=True)
    subprocess.run(["ip", "netns", "add", NAMESPACE], check=True)
    subprocess.run(["ip", "link", "add", LINK, "type", "veth", "peer", "name", "eth0",
                    "netns", NAMESPACE], check=True)
    subprocess.run(["ip", "link", "set", LINK, "master", BRIDGE, "up"], check=True)
    subprocess.run(["ip", "-n", NAMESPACE, "addr", "add", f"{APP_IP}/24", "dev", "eth0"], check=True)
    for device in ("lo", "eth0"):
        subprocess.run(["ip", "-n", NAMESPACE, "link", "set", device, "up"], check=True)


def apply_filters(binary, mac):
    # The unit's pre-start command runs in the target network namespace.
    # Never touch the guest firewall if systemd could not enter that namespace.
    if (not os.path.samefile("/proc/self/ns/net", f"/run/netns/{NAMESPACE}")
            or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")):
        raise RuntimeError("Missing isolated native app network")
    deny = ["*filter", ":INPUT DROP [0:0]", ":OUTPUT DROP [0:0]", ":FORWARD DROP [0:0]"]
    rules = [
        "-A INPUT -i lo -j ACCEPT",
        "-A OUTPUT -o lo -j ACCEPT",
        "-A INPUT -i eth0 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
        "-A OUTPUT -o eth0 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
        f"-A OUTPUT -o eth0 -p tcp -s {APP_IP} -d {APP_PROXY_GATEWAY} --dport {APP_PROXY_PORT} -j ACCEPT",
    ]
    for port in sorted({binary["ports"][0], *binary["routes"].values()}):
        rules.append(f"-A INPUT -i eth0 -s {CADDY} -d {APP_IP} -m mac --mac-source {mac} "
                     f"-p tcp --dport {port} -j ACCEPT")
    for tool, family_rules in (("ip6tables-restore", []), ("iptables-restore", rules)):
        subprocess.run([tool], check=True, text=True, input="\n".join([*deny, *family_rules, "COMMIT", ""]))
