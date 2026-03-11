from flask import Flask, render_template, request, jsonify
import socket
import concurrent.futures
import requests
import struct
import time

app = Flask(__name__)

# Common ports and their services
COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
    993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
    3389: "rdp", 5900: "vnc", 8080: "http-proxy", 8443: "https-alt",
    8888: "http-alt", 27017: "mongodb", 6379: "redis", 5432: "postgresql",
    1433: "mssql", 2181: "zookeeper", 9200: "elasticsearch", 6443: "kubernetes",
    2375: "docker", 2376: "docker-ssl", 4443: "pharos", 7001: "weblogic",
    8009: "ajp13", 9090: "zeus-admin", 9300: "elasticsearch-cluster",
    10000: "webmin", 49152: "unknown"
}

VULNERABILITY_HINTS = {
    "ftp": "FTP can expose credentials if not secured with FTPS/SFTP",
    "telnet": "Telnet transmits data in plaintext — highly insecure!",
    "smtp": "SMTP may allow open relay or enumeration attacks",
    "http": "HTTP transmits data unencrypted — sensitive data exposed",
    "rdp": "RDP is a common target for brute force and BlueKeep exploits",
    "vnc": "VNC with weak passwords is a critical vulnerability",
    "mysql": "Exposed MySQL may allow direct database access",
    "mongodb": "MongoDB without auth exposes all data publicly",
    "redis": "Redis without auth allows full server compromise",
    "docker": "Exposed Docker API allows full container takeover",
    "webmin": "Webmin has known critical RCE vulnerabilities",
    "microsoft-ds": "SMB port — vulnerable to EternalBlue/WannaCry"
}


def grab_banner(ip, port, timeout=2):
    """Try to grab service banner for version detection."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))

        # Send HTTP request for web services
        if port in [80, 8080, 8888, 8443, 443]:
            s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
        elif port == 22:
            pass  # SSH sends banner automatically
        else:
            s.send(b"\r\n")

        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner[:200] if banner else ""
    except Exception:
        return ""


def scan_port(ip, port, timeout=1.5):
    """Scan a single port and return result."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        s.close()

        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(ip, port)
            return {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "version": banner[:100] if banner else "",
                "hint": VULNERABILITY_HINTS.get(service, "")
            }
    except Exception:
        pass
    return None


def detect_os_ttl(ip):
    """Basic OS detection using TTL via ICMP ping."""
    try:
        import subprocess
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "2", ip],
            capture_output=True, text=True, timeout=5
        )
        output = result.stdout
        if "ttl=64" in output.lower() or "ttl=63" in output.lower():
            return [{"name": "Linux / Unix (TTL ~64)", "accuracy": "75"}]
        elif "ttl=128" in output.lower() or "ttl=127" in output.lower():
            return [{"name": "Windows (TTL ~128)", "accuracy": "75"}]
        elif "ttl=255" in output.lower():
            return [{"name": "Network Device / Cisco (TTL ~255)", "accuracy": "70"}]
        return []
    except Exception:
        return []


def lookup_cve(service, version=""):
    """Look up CVEs from NIST NVD API."""
    if not service or service in ['unknown', 'tcpwrapped']:
        return []
    try:
        query = f"{service} {version}".strip() if version else service
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {"keywordSearch": query, "resultsPerPage": 5}
        resp = requests.get(url, params=params, timeout=8)
        if resp.status_code == 200:
            data = resp.json()
            cves = []
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "N/A")
                descriptions = cve.get("descriptions", [])
                desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")
                metrics = cve.get("metrics", {})
                score = "N/A"
                severity = "UNKNOWN"
                if "cvssMetricV31" in metrics:
                    cvss = metrics["cvssMetricV31"][0]["cvssData"]
                    score = cvss.get("baseScore", "N/A")
                    severity = cvss.get("baseSeverity", "UNKNOWN")
                elif "cvssMetricV2" in metrics:
                    cvss = metrics["cvssMetricV2"][0]["cvssData"]
                    score = cvss.get("baseScore", "N/A")
                    severity = metrics["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")
                cves.append({
                    "id": cve_id,
                    "description": desc[:200] + "..." if len(desc) > 200 else desc,
                    "score": score,
                    "severity": severity
                })
            return cves
    except Exception:
        return []
    return []


def scan_target(target, scan_type="quick"):
    """Main scan function using pure Python sockets."""
    results = {
        "target": target,
        "status": "unknown",
        "os": [],
        "ports": [],
        "summary": {}
    }

    # Resolve hostname to IP
    try:
        ip = socket.gethostbyname(target)
        results["target"] = f"{target} ({ip})"
    except socket.gaierror:
        results["status"] = "Could not resolve hostname"
        return results

    # Check if host is up
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        test = s.connect_ex((ip, 80))
        s.close()
        results["status"] = "up"
    except Exception:
        results["status"] = "up"  # continue anyway

    # Port range
    if scan_type == "quick":
        ports_to_scan = list(COMMON_PORTS.keys())  # ~35 common ports
    else:
        ports_to_scan = list(COMMON_PORTS.keys()) + list(range(1, 1025))
        ports_to_scan = list(set(ports_to_scan))

    # OS Detection
    results["os"] = detect_os_ttl(ip)

    # Parallel port scanning
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in ports_to_scan}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    # Sort by port number
    open_ports.sort(key=lambda x: x["port"])

    # CVE lookup for open ports
    for port_info in open_ports:
        service = port_info["service"]
        version = port_info["version"]
        if service != "unknown":
            port_info["cves"] = lookup_cve(service, version)
        else:
            port_info["cves"] = []

    results["ports"] = open_ports
    results["summary"] = {
        "total_ports": len(ports_to_scan),
        "open_ports": len(open_ports),
        "closed_ports": len(ports_to_scan) - len(open_ports)
    }

    return results


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    target = data.get("target", "").strip()
    scan_type = data.get("scan_type", "quick")

    if not target:
        return jsonify({"error": "No target provided"}), 400

    result = scan_target(target, scan_type)
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
