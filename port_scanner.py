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
import random
import socket
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from functools import lru_cache
from dataclasses import dataclass
from typing import Iterable

DEFAULT_PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 3306, 3389, 5432, 5900, 6379, 8080]

COMMON_SERVICES = {
    1: 'tcpmux',
    7: 'echo',
    9: 'discard',
    13: 'daytime',
    17: 'qotd',
    19: 'chargen',
    20: 'ftp-data',
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    37: 'time',
    42: 'nameserver',
    43: 'whois',
    49: 'tacacs',
    53: 'domain',
    67: 'bootps',
    68: 'bootpc',
    69: 'tftp',
    70: 'gopher',
    79: 'finger',
    80: 'http',
    88: 'kerberos',
    109: 'pop2',
    110: 'pop3',
    119: 'nntp',
    123: 'ntp',
    137: 'netbios-ns',
    138: 'netbios-dgm',
    111: 'rpcbind',
    135: 'msrpc',
    139: 'netbios-ssn',
    143: 'imap',
    161: 'snmp',
    162: 'snmptrap',
    179: 'bgp',
    194: 'irc',
    389: 'ldap',
    427: 'svrloc',
    443: 'https',
    445: 'microsoft-ds',
    464: 'kpasswd',
    465: 'smtps',
    500: 'isakmp',
    512: 'exec',
    513: 'login',
    514: 'shell',
    515: 'printer',
    520: 'rip',
    546: 'dhcpv6-client',
    547: 'dhcpv6-server',
    554: 'rtsp',
    563: 'nntps',
    631: 'ipp',
    636: 'ldaps',
    873: 'rsync',
    902: 'vmware-auth',
    587: 'submission',
    989: 'ftps-data',
    990: 'ftps',
    993: 'imaps',
    995: 'pop3s',
    1080: 'socks',
    1194: 'openvpn',
    1241: 'nessus',
    1311: 'rxmon',
    1434: 'ms-sql-m',
    1433: 'ms-sql-s',
    1494: 'ica',
    1521: 'oracle',
    1723: 'pptp',
    1812: 'radius',
    1813: 'radius-acct',
    1883: 'mqtt',
    1900: 'ssdp',
    1935: 'rtmp',
    2000: 'cisco-sccp',
    2048: 'dls-monitor',
    2049: 'nfs',
    2082: 'cpanel',
    2083: 'cpanel-ssl',
    2086: 'whm',
    2087: 'whm-ssl',
    2375: 'docker',
    2376: 'docker-ssl',
    2483: 'oracle-em-vp',
    2484: 'oracle-em-vp-ssl',
    25565: 'minecraft',
    27017: 'mongodb',
    28017: 'mongodb-web',
    2869: 'icslap',
    3000: 'nodejs-dev',
    3128: 'squid-http',
    3306: 'mysql',
    3690: 'svn',
    4369: 'epmd',
    4443: 'https-alt',
    5000: 'upnp',
    5060: 'sip',
    5061: 'sips',
    5353: 'mdns',
    5601: 'kibana',
    5672: 'amqp',
    5938: 'teamviewer',
    3389: 'ms-wbt-server',
    5433: 'postgresql-alt',
    5432: 'postgresql',
    5985: 'wsman',
    5986: 'wsmans',
    5900: 'vnc',
    6000: 'x11',
    6379: 'redis',
    6443: 'k8s-api',
    6667: 'irc',
    7001: 'weblogic',
    7070: 'realserver',
    7199: 'cassandra-jmx',
    7443: 'https-admin',
    8000: 'http-alt',
    8080: 'http-alt',
    8081: 'http-alt-2',
    8086: 'influxdb',
    8088: 'radan-http',
    8090: 'ops-mgr',
    8200: 'vault',
    8443: 'https-alt',
    8888: 'jupyter',
    9000: 'sonarqube',
    9042: 'cassandra',
    9092: 'kafka',
    9200: 'elasticsearch',
    9300: 'elasticsearch-node',
    9418: 'git',
    10000: 'webmin',
    11211: 'memcached',
    15672: 'rabbitmq-mgmt',
    27018: 'mongodb-shard',
    27019: 'mongodb-config',
}

ANSI_RESET = '\033[0m'
ANSI_BOLD = '\033[1m'
ANSI_DIM = '\033[2m'
ANSI_GREEN = '\033[32m'
ANSI_RED = '\033[31m'
ANSI_YELLOW = '\033[33m'
ANSI_CYAN = '\033[36m'
ANSI_BLUE = '\033[34m'


@dataclass(frozen=True)
class ScanResult:
    port: int
    is_open: bool
    error: str | None = None
    service: str | None = None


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
            return ScanResult(port=port, is_open=True, service=describe_service(port))
    except (ConnectionRefusedError, TimeoutError, OSError) as exc:
        return ScanResult(port=port, is_open=False, error=str(exc), service=describe_service(port))


def resolve_host(host: str) -> str:
    infos = socket.getaddrinfo(host, None)
    # pick the first address (IPv4 or IPv6)
    if not infos:
        raise socket.gaierror(f'could not resolve host: {host}')
    return infos[0][4][0]


def normalize_service_name(name: str) -> str | None:
    normalized = name.strip().lower()
    if not normalized:
        return None
    valid = set('abcdefghijklmnopqrstuvwxyz0123456789-')
    if any(char not in valid for char in normalized):
        return None
    return normalized


@lru_cache(maxsize=1024)
def describe_service(port: int) -> str | None:
    fallback = COMMON_SERVICES.get(port)
    try:
        service_name = socket.getservbyport(port, 'tcp')
    except OSError:
        return fallback
    return normalize_service_name(service_name) or fallback


def prioritize_ports(ports: Iterable[int]) -> list[int]:
    port_list = sorted(set(ports))
    common_ports = [port for port in port_list if port in COMMON_SERVICES]
    low_ports = [port for port in port_list if port not in COMMON_SERVICES and port <= 1024]
    high_ports = [port for port in port_list if port > 1024]
    return common_ports + low_ports + high_ports


def iter_scan_ports(
    host: str,
    ports: Iterable[int],
    timeout: float,
    workers: int,
    *,
    randomize: bool = False,
    jitter: float = 0.0,
) -> Iterable[ScanResult]:
    port_list = prioritize_ports(ports)
    if randomize:
        random.shuffle(port_list)

    if not port_list:
        return

    with ThreadPoolExecutor(max_workers=workers) as executor:
        pending: dict[Future[ScanResult], int] = {}
        next_index = 0
        timeout_streak = 0
        submit_delay = 0.0

        def submit_next() -> bool:
            nonlocal next_index
            if submit_delay > 0:
                time.sleep(submit_delay)
            if next_index >= len(port_list):
                return False
            port = port_list[next_index]
            next_index += 1
            pending[executor.submit(scan_port, host, port, timeout)] = port
            if jitter > 0:
                time.sleep(random.uniform(0.0, jitter))
            return True

        for _ in range(min(workers, len(port_list))):
            submit_next()

        while pending:
            future = next(as_completed(pending))
            pending.pop(future, None)
            result = future.result()
            yield result

            timed_out = (not result.is_open) and bool(result.error and 'timed out' in result.error.lower())
            if timed_out:
                timeout_streak += 1
                submit_delay = min(0.25, 0.01 * (2 ** min(timeout_streak - 1, 5)))
            else:
                timeout_streak = max(0, timeout_streak - 1)
                if timeout_streak == 0:
                    submit_delay = 0.0

            submit_next()


def scan_ports(
    host: str,
    ports: Iterable[int],
    timeout: float,
    workers: int,
    *,
    randomize: bool = False,
    jitter: float = 0.0,
) -> list[ScanResult]:
    results = list(iter_scan_ports(host, ports, timeout, workers, randomize=randomize, jitter=jitter))
    return sorted(results, key=lambda result: result.port)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Educational TCP port scanner')
    parser.add_argument('host', nargs='?', default='127.0.0.1', help='Target host or IP address')
    parser.add_argument('--ports', default='', help='Ports or ranges like 22,80,443 or 1-1024')
    parser.add_argument('--timeout', type=float, default=0.5, help='TCP connect timeout in seconds')
    parser.add_argument('--workers', type=int, default=32, help='Maximum concurrent probes')
    parser.add_argument('--batch-size', type=int, default=1, help='Number of completed results to print together')
    parser.add_argument('--progress', action='store_true', help='Show scan progress as batches complete')
    parser.add_argument('--stealth', action='store_true', help='Randomize probe order and reduce burstiness')
    parser.add_argument('--verbose', action='store_true', help='Show every scanned port, including closed ports')
    parser.add_argument('--no-color', action='store_true', help='Disable ANSI terminal colors')
    return parser


def classify_status(result: ScanResult) -> str:
    if result.is_open:
        return 'open'
    if result.error and 'timed out' in result.error.lower():
        return 'filtered'
    return 'closed'


def supports_color(disable_color: bool) -> bool:
    return not disable_color and sys.stdout.isatty() and sys.stderr.isatty()


def paint(text: str, color: str, *, use_color: bool) -> str:
    if not use_color:
        return text
    return f'{color}{text}{ANSI_RESET}'


def render_banner(host: str, resolved: str, ports: int, timeout: float, workers: int, batch_size: int, stealth: bool, use_color: bool) -> None:
    title = paint('PORT SCANNER', ANSI_BOLD + ANSI_CYAN, use_color=use_color)
    divider = paint('=' * 72, ANSI_DIM, use_color=use_color)
    mode = 'stealth on' if stealth else 'stealth off'
    print(divider)
    print(f'{title}')
    print(f'  target   : {host} ({resolved})')
    print(f'  ports    : {ports}')
    print(f'  timeout  : {timeout:.2f}s')
    print(f'  workers  : {workers}')
    print(f'  batch    : {batch_size}')
    print(f'  mode     : {mode}')
    print(divider)
    print(f'{paint("PORT", ANSI_BOLD + ANSI_BLUE, use_color=use_color):>5}  {paint("STATE", ANSI_BOLD + ANSI_BLUE, use_color=use_color):<8}  {paint("SERVICE", ANSI_BOLD + ANSI_BLUE, use_color=use_color)}')


def render_result_line(result: ScanResult, use_color: bool) -> str:
    service = result.service or 'unknown'
    status = classify_status(result)
    if status == 'open':
        status_text = paint('open', ANSI_GREEN, use_color=use_color)
    elif status == 'filtered':
        status_text = paint('filtered', ANSI_YELLOW, use_color=use_color)
    else:
        status_text = paint('closed', ANSI_RED, use_color=use_color)
    return f'{result.port:5d}  {status_text:<8}  {service}'


def should_display_result(result: ScanResult, *, total_ports: int, verbose: bool) -> bool:
    if verbose:
        return True
    if total_ports > 50 and classify_status(result) == 'closed':
        return False
    return True


def render_open_service_summary(open_results: list[ScanResult], use_color: bool) -> None:
    label = paint('Open Services', ANSI_BOLD + ANSI_BLUE, use_color=use_color)
    print(f'{label}:')
    if not open_results:
        print('  none')
        return

    for result in sorted(open_results, key=lambda item: item.port):
        service = result.service or 'unknown'
        port_label = paint(f'{result.port:5d}', ANSI_BOLD + ANSI_GREEN, use_color=use_color)
        service_label = paint(service, ANSI_CYAN, use_color=use_color)
        print(f'  {port_label}  {paint("->", ANSI_DIM, use_color=use_color)}  {service_label}')


def render_final_report(host: str, resolved: str, elapsed: float, total_ports: int, status_counts: dict[str, int], open_results: list[ScanResult], use_color: bool) -> None:
    divider = paint('=' * 72, ANSI_DIM, use_color=use_color)
    title = paint('SCAN COMPLETE', ANSI_BOLD + ANSI_CYAN, use_color=use_color)
    print()
    print(divider)
    print(title)
    print(divider)
    print(f'  target   : {host} ({resolved})')
    print(f'  scanned  : {total_ports}')
    print(f'  time     : {elapsed:.3f}s')
    print(f'  result   : open={status_counts["open"]}  filtered={status_counts["filtered"]}  closed={status_counts["closed"]}')
    print(divider)
    render_open_service_summary(open_results, use_color)
    print(divider)


def render_progress(completed: int, total: int, start_time: float, use_color: bool, *, live: bool) -> str:
    fraction = completed / total if total else 1.0
    elapsed = time.monotonic() - start_time
    rate = completed / elapsed if elapsed > 0 else 0.0
    eta = ((total - completed) / rate) if rate > 0 else 0.0

    if not live:
        progress = f'Progress: {completed}/{total} {fraction * 100:5.1f}%  elapsed {elapsed:5.1f}s  eta {eta:5.1f}s'
        return paint(progress, ANSI_DIM, use_color=use_color)

    width = 24
    filled = min(width, int(width * fraction))
    bar = '#' * filled + '-' * (width - filled)
    progress = f'[{bar}] {completed}/{total} {fraction * 100:5.1f}%  elapsed {elapsed:5.1f}s  eta {eta:5.1f}s'
    return paint(progress, ANSI_DIM, use_color=use_color)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS
    if args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            parser.error(f'invalid --ports value: {exc}')
    if args.workers < 1:
        parser.error('--workers must be at least 1')
    if args.workers > 1024:
        parser.error('--workers must be <= 1024')
    if args.batch_size < 1:
        parser.error('--batch-size must be at least 1')
    if args.timeout <= 0:
        parser.error('--timeout must be greater than 0')

    try:
        resolved = resolve_host(args.host)
    except socket.gaierror as exc:
        parser.error(f'could not resolve host {args.host!r}: {exc}')

    effective_workers = min(args.workers, 8) if args.stealth else args.workers
    jitter = 0.02 if args.stealth else 0.0
    randomize = args.stealth
    use_color = supports_color(args.no_color)

    render_banner(
        args.host,
        resolved,
        len(ports),
        args.timeout,
        effective_workers,
        args.batch_size,
        args.stealth,
        use_color,
    )

    open_results: list[ScanResult] = []
    batch: list[ScanResult] = []
    completed = 0
    start_time = time.monotonic()
    live_progress = sys.stderr.isatty()
    progress_end = '\r' if live_progress else '\n'

    status_counts = {'open': 0, 'filtered': 0, 'closed': 0}

    if args.progress:
        print(render_progress(0, len(ports), start_time, use_color, live=live_progress), file=sys.stderr, end=progress_end, flush=True)

    interrupted = False
    try:
        for result in iter_scan_ports(
            resolved,
            ports,
            args.timeout,
            effective_workers,
            randomize=randomize,
            jitter=jitter,
        ):
            batch.append(result)
            completed += 1
            status_counts[classify_status(result)] += 1
            if result.is_open:
                open_results.append(result)

        if len(batch) >= args.batch_size:
            for item in sorted(batch, key=lambda scan_result: scan_result.port):
                if should_display_result(item, total_ports=len(ports), verbose=args.verbose):
                    print(render_result_line(item, use_color))
            batch.clear()
            if args.progress:
                print(render_progress(completed, len(ports), start_time, use_color, live=live_progress), file=sys.stderr, end=progress_end, flush=True)

    except KeyboardInterrupt:
        interrupted = True
        print('\nInterrupted by user, finalizing...', file=sys.stderr)

    if batch:
        for item in sorted(batch, key=lambda scan_result: scan_result.port):
            if should_display_result(item, total_ports=len(ports), verbose=args.verbose):
                print(render_result_line(item, use_color))
        if args.progress:
            print(render_progress(completed, len(ports), start_time, use_color, live=live_progress), file=sys.stderr, end=progress_end, flush=True)

    elapsed = time.monotonic() - start_time

    if args.progress:
        print(file=sys.stderr)

    render_final_report(args.host, resolved, elapsed, len(ports), status_counts, open_results, use_color)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
