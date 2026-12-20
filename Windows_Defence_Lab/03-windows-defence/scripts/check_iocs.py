"""Offline syntax and training-namespace checks, never threat verdicts."""
import argparse
import csv
import ipaddress
import json
import re
from urllib.parse import urlparse

DOCUMENTATION_NETS = tuple(ipaddress.ip_network(n) for n in ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24'))

def check(kind, value):
    valid, training = False, False
    try:
        if kind == 'ip-dst':
            addr = ipaddress.ip_address(value)
            valid = addr.version == 4
            training = valid and any(addr in n for n in DOCUMENTATION_NETS)
        elif kind == 'domain':
            domain = value.rstrip('.').lower()
            labels = domain.split('.')
            valid = len(domain) <= 253 and len(labels) >= 2 and all(
                re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) for s in labels)
            valid = bool(valid)
            training = valid and domain.endswith('.invalid')
        elif kind == 'url':
            parsed = urlparse(value)
            valid = parsed.scheme in ('http','https') and bool(parsed.hostname) and not any(c.isspace() for c in value)
            if valid:
                hostcheck = check('domain', parsed.hostname)
                valid = hostcheck['syntax_valid'] and parsed.username is None and parsed.password is None
                training = valid and hostcheck['training_namespace']
    except ValueError:
        pass
    return {'type':kind, 'value':value, 'syntax_valid':bool(valid), 'training_namespace':bool(training),
            'threat_verdict':'not assessed; syntax does not establish maliciousness'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input')
    args = parser.parse_args()
    try:
        with open(args.input, encoding='utf-8', newline='') as f:
            results = [check(row['type'],row['value']) for row in csv.DictReader(f)]
        print(json.dumps(results, indent=2))
    except (OSError, KeyError, csv.Error) as error:
        parser.exit(2, f'Input error: {error}\n')

if __name__ == '__main__':
    main()
