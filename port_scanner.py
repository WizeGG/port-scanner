"""A small educational TCP port scanner.

Use this only on systems you own or have explicit permission to test.

What it does:
- Resolves a target host
- Tries a TCP connection to each port
- Reports whether the port is open or closed
- Runs with a bounded timeout and optional concurrency
"""

from __future__ import annotations

import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable

DEFAULT_PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 3306, 3389, 5432, 5900, 6379, 8080]


@dataclass(frozen=True)
class ScanResult:
    port: int
    is_open: bool
    error: str | None = None


def parse_ports(port_text: str) -> list[int]:
    ports: set[int] = set()
    for part in port_text.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            start_text, end_text = part.split('-', 1)
            start = int(start_text)
            end = int(end_text)
            if start > end:
                raise ValueError(f'invalid port range: {part}')
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))

    sorted_ports = sorted(ports)
    for port in sorted_ports:
        if port < 1 or port > 65535:
            raise ValueError(f'port out of range: {port}')
    return sorted_ports


def scan_port(host: str, port: int, timeout: float) -> ScanResult:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ScanResult(port=port, is_open=True)
    except (ConnectionRefusedError, TimeoutError, OSError) as exc:
        return ScanResult(port=port, is_open=False, error=str(exc))


def resolve_host(host: str) -> str:
    return socket.gethostbyname(host)


def scan_ports(host: str, ports: Iterable[int], timeout: float, workers: int) -> list[ScanResult]:
    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(scan_port, host, port, timeout) for port in ports]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda result: result.port)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Educational TCP port scanner')
    parser.add_argument('host', nargs='?', default='127.0.0.1', help='Target host or IP address')
    parser.add_argument('--ports', default='', help='Ports or ranges like 22,80,443 or 1-1024')
    parser.add_argument('--timeout', type=float, default=0.5, help='TCP connect timeout in seconds')
    parser.add_argument('--workers', type=int, default=32, help='Maximum concurrent probes')
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
    if args.workers < 1:
        parser.error('--workers must be at least 1')
    if args.timeout <= 0:
        parser.error('--timeout must be greater than 0')

    try:
        resolved = resolve_host(args.host)
    except socket.gaierror as exc:
        parser.error(f'could not resolve host {args.host!r}: {exc}')

    print(f'Target: {args.host} ({resolved})')
    print(f'Ports: {len(ports)} selected')
    print(f'Timeout: {args.timeout:.2f}s, workers: {args.workers}')
    print()

    results = scan_ports(resolved, ports, args.timeout, args.workers)
    open_ports = [result.port for result in results if result.is_open]

    for result in results:
        status = 'open' if result.is_open else 'closed'
        print(f'{result.port:5d}  {status}')

    print()
    print(f'Open ports: {", ".join(map(str, open_ports)) if open_ports else "none"}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
