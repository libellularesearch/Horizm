"""Deterministic toy calculation; emit result bytes to stdout, no file writes."""
import csv
import datetime
import decimal
import json
import sys
from pathlib import Path

D = decimal.Decimal
base = Path(__file__).resolve().parent
with (base / 'data.csv').open(encoding='utf-8', newline='') as f:
    reader = csv.DictReader(f)
    if reader.fieldnames != ['day', 'irradiance_kwh_m2', 'expected_output_kwh']:
        raise ValueError('Unexpected columns')
    rows = list(reader)
if len(rows) != 3 or len({r['day'] for r in rows}) != 3:
    raise ValueError('Expected three distinct dates')
result = []
total = D('0.0')
for row in rows:
    if None in row or any(v is None for v in row.values()):
        raise ValueError('Missing/extra cells')
    day = datetime.date.fromisoformat(row['day'])
    if day.isoformat() != row['day']:
        raise ValueError('Noncanonical date')
    x = D(row['irradiance_kwh_m2'])
    if not x.is_finite() or x < 0 or x.as_tuple().exponent != -1:
        raise ValueError('Invalid irradiance')
    out = x * D('4')
    result.append({'day': row['day'], 'output_kwh': format(out, '.1f')})
    total += out
raw = (json.dumps({'rows': result, 'total_kwh': format(total, '.1f')}, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
sys.stdout.buffer.write(raw)
