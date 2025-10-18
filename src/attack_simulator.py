#!/usr/bin/env python3
"""
attack_simulator.py

Multi-threaded local attack/scan simulator to generate traffic spikes and port-scan-like behavior
for testing IDS/firewall dashboards. RUN ONLY on systems you own/test.

Usage examples:
  python attack_simulator.py
  python attack_simulator.py --target 192.168.1.10 --threads 40 --attempts 500 --delay 0.005
  python attack_simulator.py --udp --threads 30 --attempts 300
"""

import socket
import threading
import time
import random
import argparse
from datetime import datetime

def log(msg):
    print(f"{datetime.now().strftime('%H:%M:%S')} - {msg}")

def tcp_worker(target_ip, start_port, end_port, attempts, delay):
    for i in range(attempts):
        port = random.randint(start_port, end_port)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.25)
            sock.connect((target_ip, port))
        except (socket.timeout, ConnectionRefusedError, OSError):
            # expected for many ports (closed/refused)
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
        time.sleep(delay)

def udp_worker(target_ip, start_port, end_port, attempts, delay):
    payload = b"X" * 128
    for i in range(attempts):
        port = random.randint(start_port, end_port)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.25)
            sock.sendto(payload, (target_ip, port))
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
        time.sleep(delay)

def run_simulation(target_ip, start_port, end_port, threads, attempts_per_thread, delay, udp):
    log(f"Starting simulation -> target={target_ip} ports={start_port}-{end_port} threads={threads} attempts/thread={attempts_per_thread} delay={delay} udp={udp}")
    workers = []
    for i in range(threads):
        if udp:
            t = threading.Thread(target=udp_worker, args=(target_ip, start_port, end_port, attempts_per_thread, delay), daemon=True)
        else:
            t = threading.Thread(target=tcp_worker, args=(target_ip, start_port, end_port, attempts_per_thread, delay), daemon=True)
        t.start()
        workers.append(t)

    # Wait for all threads to finish
    for t in workers:
        t.join()
    log("Simulation complete. Check the dashboard for spikes/anomalies.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local attack simulator for testing IDS/firewall dashboards. Use only on test hosts.")
    parser.add_argument("--target", default="127.0.0.1", help="Target IP (default: 127.0.0.1)")
    parser.add_argument("--start-port", type=int, default=1, help="Start port")
    parser.add_argument("--end-port", type=int, default=2000, help="End port")
    parser.add_argument("--threads", type=int, default=20, help="Number of concurrent threads")
    parser.add_argument("--attempts", type=int, default=200, help="Attempts per thread")
    parser.add_argument("--delay", type=float, default=0.01, help="Delay between attempts (seconds)")
    parser.add_argument("--udp", action="store_true", help="Use UDP send instead of TCP connect")
    args = parser.parse_args()

    # Basic safety checks
    if args.threads < 1 or args.attempts < 1:
        parser.error("threads and attempts must be >= 1")

    try:
        run_simulation(
            target_ip=args.target,
            start_port=args.start_port,
            end_port=args.end_port,
            threads=args.threads,
            attempts_per_thread=args.attempts,
            delay=args.delay,
            udp=args.udp
        )
    except KeyboardInterrupt:
        log("Interrupted by user. Exiting.")
