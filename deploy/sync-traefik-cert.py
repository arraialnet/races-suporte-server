#!/usr/bin/env python3
"""Copy the RACES certificate from Traefik and gracefully reload HAProxy."""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time

DOMAIN = "windows.sw2.com.br"
SOURCE = Path("/home/ubuntu/portainer/acme.json")
TLS_DIR = Path("/etc/races/tls")
TARGETS = ("api.pem", "relay.pem")


def certificate_bundle(document):
    matches = [
        item for item in document.get("leresolver", {}).get("Certificates", [])
        if DOMAIN in [item.get("domain", {}).get("main"),
                      *(item.get("domain", {}).get("sans") or [])]
    ]
    if len(matches) != 1:
        raise ValueError("Expected exactly one certificate for the RACES domain")
    item = matches[0]
    cert = base64.b64decode(item["certificate"], validate=True)
    key = base64.b64decode(item["key"], validate=True)
    return cert.rstrip() + b"\n", key.rstrip() + b"\n"


def run(*args):
    subprocess.run(args, check=True, timeout=25, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


def atomic_write(path, content):
    fd, name = tempfile.mkstemp(prefix=".races-cert-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def served_certificate_matches(expected_der, ports=(24443, 24444, 22118)):
    context = ssl.create_default_context()
    try:
        for port in ports:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                with context.wrap_socket(raw, server_hostname=DOMAIN) as conn:
                    if conn.getpeercert(binary_form=True) != expected_der:
                        return False
        return True
    except (OSError, ssl.SSLError):
        return False


def reload_proxy():
    run("docker", "exec", "races-tls", "haproxy", "-c",
        "-f", "/etc/races/haproxy.cfg")
    run("docker", "kill", "--signal=USR2", "races-tls")


def install_bundle(bundle, expected_der):
    previous = {name: (TLS_DIR / name).read_bytes() for name in TARGETS}
    if all(value == bundle for value in previous.values()):
        if served_certificate_matches(expected_der):
            print("RACES certificate already synchronized.")
            return
    try:
        for name in TARGETS:
            atomic_write(TLS_DIR / name, bundle)
        reload_proxy()
        for attempt in range(12):
            if served_certificate_matches(expected_der):
                print("RACES certificate synchronized and verified on all TLS ports.")
                return
            time.sleep(1)
        raise RuntimeError("New certificate was not served on all TLS ports")
    except Exception:
        for name, content in previous.items():
            atomic_write(TLS_DIR / name, content)
        reload_proxy()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="Validate the source without changing HAProxy")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise PermissionError("Run this script as root")
    os.umask(0o077)
    with open("/run/races-cert-sync.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cert, key = certificate_bundle(json.loads(SOURCE.read_text()))
        with tempfile.TemporaryDirectory(prefix=".check-", dir=TLS_DIR) as folder:
            cert_path = Path(folder) / "chain.pem"
            key_path = Path(folder) / "key.pem"
            cert_path.write_bytes(cert)
            key_path.write_bytes(key)
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert_path, key_path)
            run("openssl", "verify", "-purpose", "sslserver",
                "-verify_hostname", DOMAIN,
                "-CAfile", "/etc/ssl/certs/ca-certificates.crt",
                "-untrusted", str(cert_path), str(cert_path))
            run("openssl", "x509", "-in", str(cert_path),
                "-noout", "-checkend", "86400")
        marker = b"-----END CERTIFICATE-----"
        leaf = cert.split(marker, 1)[0] + marker + b"\n"
        expected_der = ssl.PEM_cert_to_DER_cert(leaf.decode("ascii"))
        if not served_certificate_matches(expected_der, (443,)):
            raise RuntimeError("Traefik does not serve the expected certificate")
        if args.check:
            run("docker", "exec", "races-tls", "haproxy", "-c",
                "-f", "/etc/races/haproxy.cfg")
            print("Traefik certificate and HAProxy configuration verified.")
            return
        install_bundle(cert + key, expected_der)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Do not include certificate contents, keys or the ACME account in logs.
        print("RACES certificate synchronization failed: " + type(error).__name__)
        raise SystemExit(1)
