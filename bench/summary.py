"""Report medians per binary and load, weighting each trial equally."""
import csv
import statistics
import sys
from collections import defaultdict

groups = defaultdict(list)
with open(sys.argv[1], newline='') as handle:
    for row in csv.DictReader(handle):
        key = tuple(row[k] for k in ('binary', 'workers', 'clients', 'requests'))
        groups[key].append(row)

for key, runs in groups.items():
    print(*key, 'trials', len(runs), 'RPS range', *sorted(int(r['rps']) for r in runs)[::max(1,len(runs)-1)])
    for field in ('rps', 'p50_us', 'p95_us', 'p99_us', 'cpu_us_per_req', 'rss_kib'):
        print(field, round(statistics.median(float(r[field]) for r in runs), 2))
