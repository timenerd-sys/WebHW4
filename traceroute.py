#!/usr/bin/env python3
import argparse
import ipaddress
import sys

from tracer import Tracer
from whois import Whois


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog='traceroute', description='traceroute over ICMP, TCP or UDP')
    parser.add_argument('-t', dest='timeout', type=float, default=2, help='response timeout, seconds')
    parser.add_argument('-p', dest='port', type=int, help='port for tcp or udp')
    parser.add_argument('-n', dest='max_hops', type=int, default=30, help='max number of requests')
    parser.add_argument('-v', dest='show_as', action='store_true', help='show autonomous system number')
    parser.add_argument('ip', metavar='IP_ADDRESS')
    parser.add_argument('protocol', choices=['tcp', 'udp', 'icmp'])
    args = parser.parse_args()

    try:
        args.ip = str(ipaddress.ip_address(args.ip))
    except ValueError:
        parser.error(f'bad IP address: {args.ip}')
    if args.timeout <= 0:
        parser.error('timeout must be positive')
    if args.max_hops < 1:
        parser.error('number of requests must be positive')

    if args.port is None:
        args.port = 80 if args.protocol == 'tcp' else 33434
    elif args.port < 1 or args.port > 65535:
        parser.error(f'port out of range: {args.port}')
    return args


def trace(args: argparse.Namespace) -> None:
    tracer = Tracer(args.ip, args.protocol, args.port, args.timeout)
    whois = Whois(args.timeout)

    for ttl in range(1, args.max_hops + 1):
        hop = tracer.send(ttl)
        if hop is None:
            print(f'{ttl} *', flush=True)
            continue

        ip, ms = hop
        line = f'{ttl} {ip} {ms:.2f}'
        if args.show_as:
            line += ' ' + whois.find_as(ip)
        print(line, flush=True)
        if ip == args.ip:
            break


args = parse_args()
try:
    trace(args)
except PermissionError:
    print('traceroute: raw sockets need root, run with sudo', file=sys.stderr)
except Exception as e:
    print(f'traceroute: {e}', file=sys.stderr)
