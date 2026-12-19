import json
from pathlib import Path
from datetime import datetime

manifest_path = Path('results/external_run/verification-test-20261217-085605/manifest.json')
manifest = json.loads(manifest_path.read_text())

# Filter for Friday PortScan events
portscan_events = [e for e in manifest['events'] if e['file'] == 'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv' and e['original_label'] == 'PortScan']

print(f'Total PortScan events: {len(portscan_events)}')

# Get the original data file to extract timestamps
import pandas as pd
data_path = Path('data/TrafficLabelling/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv')
df = pd.read_csv(data_path, encoding='cp1252', low_memory=False)

# Map manifest events to actual rows with timestamps
events_with_time = []
for e in portscan_events:
    row = df.iloc[e['source_row']]
    events_with_time.append({
        'event_id': e['event_id'],
        'source_row': e['source_row'],
        'timestamp': pd.to_datetime(row[' Timestamp'], dayfirst=True, utc=True)
    })

# Sort by timestamp
events_with_time.sort(key=lambda x: x['timestamp'])

# Find a contiguous 5-minute block (300 seconds)
if len(events_with_time) < 2:
    print('Not enough events')
    exit(1)

start_idx = 0
max_count = 0
best_start = 0

for i in range(len(events_with_time)):
    start_time = pd.to_datetime(events_with_time[i]['timestamp'])
    count = 1
    for j in range(i+1, len(events_with_time)):
        time_diff = (events_with_time[j]['timestamp'] - start_time).total_seconds()
        if time_diff <= 300:
            count += 1
        else:
            break
    if count > max_count:
        max_count = count
        best_start = i

print(f'Best 5-minute block: {max_count} events starting at index {best_start}')
print(f'Start timestamp: {events_with_time[best_start]["timestamp"]}')

# Write the 5-minute block events
block_events = events_with_time[best_start:best_start+max_count]
event_ids = [e['event_id'] for e in block_events]

# Create filtered manifest
filtered_manifest = {
    'schema_version': 1,
    'run_id': 'verification-test-5min-portscan',
    'dataset': 'CICIDS2017 TrafficLabelling',
    'demo_label': 'demo: not evidence of performance',
    'mode': '5-minute-friday-portscan-block',
    'mode_note': '5-minute contiguous Friday PortScan block replay - demo: not evidence of performance',
    'totals': {
        'events': len(block_events),
        'benign': 0,
        'attack': len(block_events),
        'smoke_events': 0
    },
    'label_counts': {'PortScan': len(block_events)},
    'family_counts': {'PortScan': len(block_events)},
    'events': [e for e in manifest['events'] if e['event_id'] in event_ids]
}

run_dir = Path('results/external_run/verification-test-5min-portscan')
run_dir.mkdir(parents=True, exist_ok=True)
(run_dir / 'manifest.json').write_text(json.dumps(filtered_manifest, indent=2))
print(f'Written filtered manifest to {run_dir / "manifest.json"}')
print(f'Events in 5-minute block: {len(block_events)}')
