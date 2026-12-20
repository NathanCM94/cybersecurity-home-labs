"""Offline training detector: repeated failures, not proof of compromise."""
import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

def parse_time(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None:
        raise ValueError('Timestamps must include a timezone')
    return result

def detect(events, threshold=5, window_seconds=300, followup_seconds=600):
    if threshold < 1 or window_seconds < 0 or followup_seconds < 0:
        raise ValueError('Invalid threshold or interval')
    rows = sorted([(parse_time(e['@timestamp']), e) for e in events], key=lambda x: x[0])
    failures = defaultdict(deque)
    alerts = {}
    for moment, row in rows:
        key = (row['source']['ip'], row['user']['name'])
        action = row['event']['action']
        queue = failures[key]
        while queue and moment - queue[0][0] > timedelta(seconds=window_seconds):
            queue.popleft()
        if action == 'authentication_failure':
            queue.append((moment, row['event']['id']))
            if len(queue) >= threshold and key not in alerts:
                alerts[key] = {'source_ip':key[0], 'user':key[1], 'threshold':threshold,
                               'window_seconds':window_seconds, 'first_failure':queue[0][0].isoformat(),
                               'threshold_crossed_at':moment.isoformat(),
                               'evidence_ids_at_threshold':[x[1] for x in queue],
                               'success_after_threshold':None,
                               'interpretation':'Training threshold met; compromise not established'}
        elif action == 'authentication_success' and key in alerts:
            alert = alerts[key]
            delta = moment - parse_time(alert['threshold_crossed_at'])
            if timedelta(0) < delta <= timedelta(seconds=followup_seconds) and alert['success_after_threshold'] is None:
                alert['success_after_threshold'] = {'time':moment.isoformat(), 'event_id':row['event']['id']}
    return list(alerts.values())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    args = parser.parse_args()
    try:
        events = [json.loads(line) for line in args.input.read_text(encoding='utf-8').splitlines() if line.strip()]
        print(json.dumps({'training_analysis':True, 'input_records':len(events), 'alerts':detect(events)}, indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f'Input error: {error}\n')

if __name__ == '__main__':
    main()
