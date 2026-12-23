import json
import re
from datetime import datetime, timezone

CUSTOM_PATTERN = re.compile(r'^(?P<timestamp>\S+)\s+ip=(?P<ip>\S+)\s+user=(?P<user>\S+)\s+event=(?P<event>\S+)\s+status=(?P<status>\S+)\s+details="(?P<details>.*)"$')
SSH_PATTERN = re.compile(r'^(?P<timestamp>\w{3}\s+\d+\s+\d\d:\d\d:\d\d).*sshd.*(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)')
APACHE_PATTERN = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3})')


def _event(timestamp, ip, user, event_type, status, details, raw, source):
    return {
        'timestamp': timestamp,
        'source_ip': ip or '-',
        'username': user or '-',
        'event_type': event_type,
        'status': str(status),
        'details': details,
        'raw_log': raw.strip(),
        'log_source': source,
    }


def parse_line(line):
    raw = line.strip()
    if not raw or raw.startswith('#'):
        return None

    m = CUSTOM_PATTERN.match(raw)
    if m:
        d = m.groupdict()
        return _event(d['timestamp'], d['ip'], d['user'], d['event'], d['status'], d['details'], raw, 'custom')

    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            ts = obj.get('timestamp') or obj.get('@timestamp') or datetime.now(timezone.utc).isoformat(timespec='seconds')
            ip = obj.get('source_ip') or obj.get('src_ip') or obj.get('ip') or '-'
            user = obj.get('username') or obj.get('user') or '-'
            event = obj.get('event_type') or obj.get('event') or 'JSON_EVENT'
            status = obj.get('status') or obj.get('outcome') or 'INFO'
            details = obj.get('details') or obj.get('message') or json.dumps(obj, separators=(',', ':'))[:500]
            return _event(ts, ip, user, str(event).upper(), status, str(details), raw, 'json')
    except json.JSONDecodeError:
        pass

    m = SSH_PATTERN.match(raw)
    if m:
        d = m.groupdict()
        status = 'FAIL' if d['result'] == 'Failed' else 'SUCCESS'
        return _event(d['timestamp'], d['ip'], d['user'], 'LOGIN', status, f"SSH {d['result'].lower()} password", raw, 'auth')

    m = APACHE_PATTERN.match(raw)
    if m:
        d = m.groupdict()
        return _event(d['timestamp'], d['ip'], '-', 'HTTP', d['status'], f"{d['method']} {d['path']}", raw, 'web')

    return None
