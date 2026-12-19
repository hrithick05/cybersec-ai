import json
from pathlib import Path

# Read the filtered manifest to get event IDs
manifest_path = Path('results/external_run/verification-test-5min-portscan/manifest.json')
manifest = json.loads(manifest_path.read_text())
event_ids = {e['event_id'] for e in manifest['events']}

# Read the original staging events.jsonl
staging_path = Path('.replay_staging/events.jsonl')
staging_events = []
with open(staging_path) as f:
    for line in f:
        if line.strip():
            event = json.loads(line)
            if event['event_id'] in event_ids:
                staging_events.append(event)

print(f'Filtered {len(staging_events)} events from staging')

# Write the filtered events.jsonl
run_dir = Path('results/external_run/verification-test-5min-portscan')
staging_file = Path('.replay_staging/events-portscan-5min.jsonl')
staging_file.write_text('\n'.join(json.dumps(e) for e in staging_events) + '\n')
print(f'Written {len(staging_events)} events to {staging_file}')
