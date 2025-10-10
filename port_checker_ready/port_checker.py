#!/usr/bin/env python3
"""
Port Checker - A simple, safe TCP port scanner for Kali/Linux (educational use)

Features:
- Check one or multiple ports on a target (IP or hostname)
- Accept single ports, comma-separated list, ranges (e.g. 22,80,443,8000-8010)
- Optional common ports preset (--top)
- Concurrent scanning using threads for speed
- Timeout control and output to text file
- Friendly CLI and clear results table

IMPORTANT: Use this tool responsibly. Only scan systems you own or have explicit permission to test.
"""

import argparse
import socket
import threading
import queue
import sys
from datetime import datetime

COMMON_PORTS = [
    20,21,22,23,25,53,67,68,69,80,110,123,137,138,139,
    143,161,162,389,443,445,465,514,587,631,993,995,3306,
    3389,5900,8080,8443
]

def parse_ports(ports_str):
    ports = set()
    if not ports_str:
        return ports
    parts = ports_str.split(',')
    for p in parts:
        p = p.strip()
        if '-' in p:
            a,b = p.split('-',1)
            try:
                a = int(a); b = int(b)
                for i in range(min(a,b), max(a,b)+1):
                    if 1 <= i <= 65535:
                        ports.add(i)
            except ValueError:
                continue
        else:
            try:
                n = int(p)
                if 1 <= n <= 65535:
                    ports.add(n)
            except ValueError:
                continue
    return sorted(ports)

def worker(q, host, timeout, results):
    while True:
        try:
            port = q.get_nowait()
        except queue.Empty:
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            code = s.connect_ex((host, port))
            if code == 0:
                results.append((port, True))
            else:
                results.append((port, False))
        except Exception as e:
            results.append((port, False))
        finally:
            try:
                s.close()
            except:
                pass
            q.task_done()

def scan_ports(host, ports, timeout=1.0, threads=100):
    q = queue.Queue()
    for p in ports:
        q.put(p)
    results = []
    thread_count = min(threads, max(1, len(ports)))
    workers = []
    for _ in range(thread_count):
        t = threading.Thread(target=worker, args=(q, host, timeout, results))
        t.daemon = True
        t.start()
        workers.append(t)
    q.join()
    # sort results by port
    results_sorted = sorted(results, key=lambda x: x[0])
    return results_sorted

def resolve_host(hostname):
    try:
        ip = socket.gethostbyname(hostname)
        return ip
    except Exception as e:
        return None

def format_results(results):
    open_ports = [p for p, ok in results if ok]
    lines = []
    lines.append("Port | Status")
    lines.append("-----|-------")
    for p, ok in results:
        lines.append(f"{p:<4} | {'open' if ok else 'closed'}")
    return "\n".join(lines), open_ports

def main():
    parser = argparse.ArgumentParser(description="Port Checker - simple TCP port scanner (educational)")
    parser.add_argument("target", help="Target hostname or IP to scan (only scan with permission)")
    parser.add_argument("-p", "--ports", help="Ports to scan (e.g. 22,80,443,8000-8010). If omitted and --top not used, scans common ports.", default="")
    parser.add_argument("--top", action="store_true", help="Scan common top ports")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("-T", "--threads", type=int, default=100, help="Number of concurrent threads (default: 100)")
    parser.add_argument("-o", "--output", help="Save results to output file")
    args = parser.parse_args()

    print("Port Checker - educational tool")
    print("Target:", args.target)
    ip = resolve_host(args.target)
    if not ip:
        print("Error: could not resolve target hostname.")
        sys.exit(1)
    print("Resolved IP:", ip)
    if args.top:
        ports = COMMON_PORTS
    elif args.ports:
        ports = parse_ports(args.ports)
        if not ports:
            print("No valid ports parsed from input. Exiting.")
            sys.exit(1)
    else:
        ports = COMMON_PORTS

    print(f"Scanning {len(ports)} ports with timeout={args.timeout}s and threads={args.threads} ...")
    start = datetime.now()
    results = scan_ports(ip, ports, timeout=args.timeout, threads=args.threads)
    duration = datetime.now() - start
    table, open_ports = format_results(results)

    print()
    print(table)
    print()
    print(f"Open ports: {', '.join(str(p) for p in open_ports) if open_ports else 'None'}")
    print(f"Scan duration: {duration.total_seconds():.2f} seconds")

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(f"# Port Checker results for {args.target} ({ip})\n\n")
                f.write(f"Scanned ports: {len(ports)}\n\n")
                f.write(table + "\n\n")
                f.write("Open ports: " + (', '.join(str(p) for p in open_ports) if open_ports else 'None') + "\n")
                f.write(f"Scan duration: {duration.total_seconds():.2f} seconds\n")
            print(f"Results saved to: {args.output}")
        except Exception as e:
            print("Failed to write output file:", e)

if __name__ == "__main__":
    main()
