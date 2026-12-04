"""Reproduce the frozen synthetic result and check independent expected values."""
import csv
import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

base = Path(__file__).resolve().parent
frozen = (base / 'result.json').read_bytes()
actual = subprocess.check_output([sys.executable, '-B', '-I', str(base / 'calculate.py')], cwd=base, timeout=10)
if actual != frozen:
    raise SystemExit('Recalculated bytes differ from frozen output')
with (base / 'data.csv').open(encoding='utf-8', newline='') as f:
    rows = list(csv.DictReader(f))
expected = [{'day': r['day'], 'output_kwh': r['expected_output_kwh']} for r in rows]
result = json.loads(frozen)
if len(expected) != 3 or result['rows'] != expected or result['total_kwh'] != '65.2':
    raise SystemExit('Expected-output oracle mismatch')
if sum(Decimal(r['output_kwh']) for r in expected) != Decimal('65.2'):
    raise SystemExit('Oracle total mismatch')
print('Verified three synthetic records, exact output bytes, and total 65.2 kWh.')
