"""Read a bounded regular file; extract printable ASCII, size and SHA-256. Never execute it."""
import argparse
import hashlib
import json
import re
from pathlib import Path

MAX_BYTES = 10 * 1024 * 1024

def triage(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError('Use a regular, non-symlink training file')
    if path.stat().st_size > MAX_BYTES:
        raise ValueError('Training size limit is 10 MiB')
    with path.open('rb') as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError('Training size limit is 10 MiB')
    strings = [m.decode('ascii') for m in re.findall(rb'[\x20-\x7e]{4,}', data)]
    return {'file':path.name, 'size_bytes':len(data), 'sha256':hashlib.sha256(data).hexdigest(),
            'ascii_strings':strings, 'executed':False,
            'limitation':'Strings are not observed behaviour; no threat verdict or file-type detection is provided'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input')
    args = parser.parse_args()
    try:
        print(json.dumps(triage(args.input), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(2, f'Input error: {error}\n')

if __name__ == '__main__':
    main()
