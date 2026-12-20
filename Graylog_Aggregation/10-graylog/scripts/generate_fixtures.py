"""Write deterministic, fictional training records. Run from any directory."""
import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def auth_events():
    start = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
    records = []
    for i in range(8):
        records.append({'@timestamp': (start + timedelta(seconds=i*30)).isoformat(),
                        'event': {'id': f'auth-{i+1:03}', 'action': 'authentication_failure'},
                        'source': {'ip': '192.0.2.10'}, 'user': {'name': 'lab-admin'}, 'synthetic': True})
    records.append({'@timestamp': (start + timedelta(minutes=4)).isoformat(),
                    'event': {'id': 'auth-009', 'action': 'authentication_success'},
                    'source': {'ip': '192.0.2.10'}, 'user': {'name': 'lab-admin'}, 'synthetic': True})
    for i in range(6):
        records.append({'@timestamp': (start + timedelta(minutes=i)).isoformat(),
                        'event': {'id': f'auth-{i+10:03}', 'action': 'authentication_failure' if i < 2 else 'authentication_success'},
                        'source': {'ip': '192.0.2.20'}, 'user': {'name': 'lab-student'}, 'synthetic': True})
    return sorted(records, key=lambda x: (x['@timestamp'], x['event']['id']))

def main():
    data = ROOT / 'data'
    data.mkdir(exist_ok=True)
    events = auth_events()
    (data / 'synthetic-auth.ndjson').write_text(''.join(json.dumps(e) + '\n' for e in events), encoding='utf-8')
    endpoint = {'@timestamp': '2026-01-01T09:05:00+00:00', 'event': {'id': 'endpoint-001', 'action': 'process_start'},
                'host': {'name': 'lab-win'}, 'user': {'name': 'lab-admin'},
                'process': {'name': 'whoami.exe', 'parent': {'name': 'powershell.exe'}}, 'synthetic': True}
    (data / 'synthetic-endpoint.ndjson').write_text(json.dumps(endpoint) + '\n', encoding='utf-8')
    with (data / 'training-iocs.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['type','value','source','verdict','to_ids'])
        writer.writeheader()
        for kind, value in [('domain','training.invalid'), ('ip-dst','192.0.2.44'), ('url','https://training.invalid/lab-marker')]:
            writer.writerow({'type':kind, 'value':value, 'source':'synthetic-local-fixture', 'verdict':'training-only', 'to_ids':'false'})
    print(json.dumps({'synthetic_auth_records':len(events), 'synthetic_endpoint_records':1, 'training_observables':3}))

if __name__ == '__main__':
    main()
