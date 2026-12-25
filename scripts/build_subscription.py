#!/usr/bin/env python3
"""Collect public proxy URIs, test them through Xray, and write a v2rayN Base64 feed."""
import argparse
import base64
import concurrent.futures
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_NODES = 250
TEST_URL = "https://www.gstatic.com/generate_204"

def fetch_source(url):
    req = urllib.request.Request(url, headers={"User-Agent": "free-node-auto/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = r.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError("source exceeds 8 MiB limit")
    text = data.decode("utf-8-sig", errors="ignore").strip()
    # Subscription providers commonly return Base64-encoded URI lists.
    if "://" not in text:
        compact = re.sub(r"\s+", "", text)
        try:
            decoded = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore")
            if "://" in decoded:
                text = decoded
        except Exception:
            pass
    return [x.strip() for x in text.splitlines() if "://" in x and not x.lstrip().startswith("#")]

def decode_vmess(uri):
    raw = uri[8:]
    raw += "=" * (-len(raw) % 4)
    return json.loads(base64.urlsafe_b64decode(raw.encode()).decode())

def xray_outbound(uri):
    p = urllib.parse.urlsplit(uri)
    scheme = p.scheme.lower()
    q = urllib.parse.parse_qs(p.query)
    host = p.hostname
    port = p.port
    if not host or not port or not (1 <= port <= 65535):
        raise ValueError("invalid endpoint")
    name = urllib.parse.unquote(p.fragment)[:80] or scheme + "-" + host
    stream = {"network": "tcp", "security": "none"}
    if scheme == "vmess":
        v = decode_vmess(uri)
        host, port = v.get("add"), int(v.get("port", 0))
        user_id = v.get("id")
        if not host or not port or not user_id:
            raise ValueError("invalid VMess")
        net = v.get("net", "tcp")
        stream["network"] = "ws" if net in ("ws", "http") else ("grpc" if net == "grpc" else "tcp")
        if stream["network"] == "ws":
            stream["wsSettings"] = {"path": v.get("path", "/"), "headers": {"Host": v.get("host", "")}}
        if stream["network"] == "grpc":
            stream["grpcSettings"] = {"serviceName": v.get("path", "")}
        tls = v.get("tls", "").lower() == "tls"
        if tls:
            stream["security"] = "tls"
            stream["tlsSettings"] = {"serverName": v.get("sni") or v.get("host") or host, "allowInsecure": str(v.get("allowInsecure", "0")) == "1"}
        return {"tag": "proxy", "protocol": "vmess", "settings": {"vnext": [{"address": host, "port": int(port), "users": [{"id": user_id, "alterId": int(v.get("aid", 0)), "security": v.get("scy") or "auto"}]}]}, "streamSettings": stream}, name
    if scheme == "vless":
        user = urllib.parse.unquote(p.username or "")
        if not user:
            raise ValueError("missing VLESS UUID")
        sec = (q.get("security", ["none"])[0] or "none").lower()
        net = (q.get("type", ["tcp"])[0] or "tcp").lower()
        stream["network"] = net if net in ("tcp", "ws", "grpc") else "tcp"
        if sec in ("tls", "reality"):
            stream["security"] = sec
            if sec == "tls":
                stream["tlsSettings"] = {"serverName": q.get("sni", [host])[0], "alpn": q.get("alpn", [""])[0].split(",") if q.get("alpn") else []}
            else:
                stream["realitySettings"] = {"serverName": q.get("sni", [host])[0], "fingerprint": q.get("fp", ["chrome"])[0], "publicKey": q.get("pbk", [""])[0], "shortId": q.get("sid", [""])[0], "spiderX": q.get("spx", ["/"])[0]}
        if stream["network"] == "ws":
            stream["wsSettings"] = {"path": q.get("path", ["/"])[0], "headers": {"Host": q.get("host", [""])[0]}}
        if stream["network"] == "grpc":
            stream["grpcSettings"] = {"serviceName": q.get("serviceName", q.get("serviceName", [""]))[0]}
        flow = q.get("flow", [""])[0]
        user_obj = {"id": user, "encryption": q.get("encryption", ["none"])[0]}
        if flow:
            user_obj["flow"] = flow
        return {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]}, "streamSettings": stream}, name
    if scheme == "trojan":
        password = urllib.parse.unquote(p.username or "")
        if not password:
            raise ValueError("missing Trojan password")
        net = q.get("type", ["tcp"])[0]
        stream["network"] = net if net in ("tcp", "ws", "grpc") else "tcp"
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": q.get("sni", [host])[0], "allowInsecure": q.get("allowInsecure", ["0"])[0] == "1"}
        if stream["network"] == "ws":
            stream["wsSettings"] = {"path": q.get("path", ["/"])[0], "headers": {"Host": q.get("host", [""])[0]}}
        if stream["network"] == "grpc":
            stream["grpcSettings"] = {"serviceName": q.get("serviceName", [""])[0]}
        return {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": host, "port": port, "password": password}]}, "streamSettings": stream}, name
    if scheme == "ss":
        # SIP002: method:password may be in userinfo, base64-encoded or plain.
        userinfo = urllib.parse.unquote(p.netloc.rsplit("@", 1)[0])
        if ":" not in userinfo:
            try:
                userinfo = base64.urlsafe_b64decode(userinfo + "=" * (-len(userinfo) % 4)).decode()
            except Exception:
                pass
        if ":" not in userinfo:
            raise ValueError("unsupported Shadowsocks URI")
        method, password = userinfo.split(":", 1)
        return {"tag": "proxy", "protocol": "shadowsocks", "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]}}, name
    raise ValueError("unsupported protocol")

def test_one(item, xray, index):
    uri, name = item
    try:
        outbound, label = xray_outbound(uri)
        # Each worker gets an isolated loopback port and temporary Xray config.
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            local_port = s.getsockname()[1]
        cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [{"listen": "127.0.0.1", "port": local_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [outbound, {"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "proxy"}]}
        }
        cfg["inbounds"][0]["tag"] = "in"
        with tempfile.TemporaryDirectory() as td:
            config_path = Path(td) / "config.json"
            config_path.write_text(json.dumps(cfg), encoding="utf-8")
            check = subprocess.run([xray, "run", "-test", "-c", str(config_path)], capture_output=True, text=True, timeout=5)
            if check.returncode != 0:
                detail = (check.stderr or check.stdout).strip().splitlines()[-1:] 
                return (None, "config: " + (" | ".join(detail)[:240] if detail else "invalid Xray config"))
            proc = subprocess.Popen([xray, "run", "-c", str(config_path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            try:
                ready = False
                for _ in range(20):
                    if proc.poll() is not None:
                        err = (proc.stderr.read() if proc.stderr else "").strip().splitlines()[-1:]
                        return (None, "startup: " + (" | ".join(err)[:240] if err else "Xray exited"))
                    try:
                        with socket.create_connection(("127.0.0.1", local_port), timeout=0.2):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.1)
                if not ready:
                    return (None, "startup: SOCKS inbound did not become ready")
                r = subprocess.run(["curl", "-fsS", "--max-time", "8", "--socks5-hostname", f"127.0.0.1:{local_port}", "-o", os.devnull, "-w", "%{http_code} %{time_total}", TEST_URL], capture_output=True, text=True, timeout=10)
                if r.returncode == 0:
                    ms = int(float(r.stdout.split()[-1]) * 1000)
                    return ((ms, uri), None)
                return (None, "HTTPS test: " + (r.stderr.strip()[:200] or "curl exit " + str(r.returncode)))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
    except Exception as e:
        return (None, type(e).__name__ + ": " + str(e)[:200])
    return (None, "unknown test failure")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="sources.txt")
    ap.add_argument("--output", default="nodes.txt")
    ap.add_argument("--xray", default="xray")
    args = ap.parse_args()
    urls = [x.strip() for x in Path(args.sources).read_text().splitlines() if x.strip() and not x.startswith("#")]
    candidates = []
    for url in urls:
        try:
            found = fetch_source(url)
            print(f"Fetched {len(found)} candidate lines from {urllib.parse.urlparse(url).netloc}")
            candidates.extend((u, "") for u in found[:100])
        except Exception as e:
            print(f"Source fetch failed ({urllib.parse.urlparse(url).netloc}): {type(e).__name__}")
    unique = {}
    for uri, _ in candidates:
        unique.setdefault(uri.strip(), (uri.strip(), ""))
    items = list(unique.values())[:MAX_NODES]
    print(f"Testing {len(items)} unique candidates with Xray")
    good = []
    failures = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(test_one, item, args.xray, i) for i, item in enumerate(items)]
        for f in concurrent.futures.as_completed(futures):
            result, error = f.result()
            if result:
                good.append(result)
            elif error:
                key = error.split(": ", 1)[0]
                failures[key] = failures.get(key, 0) + 1
                if sum(failures.values()) <= 12:
                    print(f"Node test failed: {error}")
    if failures:
        print("Failure summary: " + ", ".join(f"{k}={v}" for k, v in sorted(failures.items())))
    good.sort(key=lambda x: x[0])
    uris = [u for _, u in good]
    if not uris:
        raise SystemExit("No nodes passed the real HTTPS proxy test; refusing to overwrite the published feed.")
    raw = "\n".join(uris).encode("utf-8")
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(base64.b64encode(raw).decode("ascii") + "\n", encoding="ascii")
    print(f"Published {len(uris)} Xray-tested nodes; fastest measured latency: {good[0][0]} ms")

if __name__ == "__main__":
    main()
