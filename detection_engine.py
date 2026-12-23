from collections import Counter, defaultdict
from datetime import datetime, timezone

RULES = {
    'brute_force': ('Critical', 90, 'T1110', 'Brute Force'),
    'port_scan': ('High', 80, 'T1046', 'Network Service Discovery'),
    'web_probe': ('High', 75, 'T1595.002', 'Vulnerability Scanning'),
    'privileged_login': ('Medium', 55, 'T1078.003', 'Valid Accounts: Local Accounts'),
    'password_spray': ('High', 85, 'T1110.003', 'Password Spraying'),
    'sensitive_path': ('High', 78, 'T1083', 'File and Directory Discovery'),
}

SENSITIVE_PATHS = ('/.env', '/.git', '/wp-admin', '/phpmyadmin', '/etc/passwd', '/server-status')


def _alert(rule_key, rule_name, ip, description, evidence_count=1):
    severity, risk, mitre_id, technique = RULES[rule_key]
    return {
        'timestamp': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'severity': severity,
        'rule_name': rule_name,
        'source_ip': ip,
        'description': description,
        'risk_score': risk,
        'mitre_id': mitre_id,
        'mitre_technique': technique,
        'evidence_count': evidence_count,
    }


def detect(events):
    alerts = []
    failed = Counter()
    failed_users = defaultdict(set)
    scan_ports = defaultdict(set)
    web_probe = Counter()
    sensitive_hits = defaultdict(list)

    for e in events:
        ip = e.get('source_ip') or '-'
        event_type = str(e.get('event_type', '')).upper()
        status = str(e.get('status', '')).upper()
        user = str(e.get('username') or '-')
        details = str(e.get('details') or '')

        if event_type == 'LOGIN' and status in ('FAIL', 'FAILED', 'FAILURE'):
            failed[ip] += 1
            if user != '-':
                failed_users[ip].add(user)

        if event_type == 'PORT_SCAN':
            scan_ports[ip].add(details)

        if event_type == 'HTTP' and status in ('401', '403', '404'):
            web_probe[ip] += 1
            lower = details.lower()
            for path in SENSITIVE_PATHS:
                if path in lower:
                    sensitive_hits[ip].append(path)
                    break

        if event_type == 'LOGIN' and status == 'SUCCESS' and user.lower() in ('admin', 'root', 'administrator'):
            alerts.append(_alert('privileged_login', 'Privileged Account Login', ip,
                                 f'Successful privileged login by {user}'))

    for ip, count in failed.items():
        if count >= 5:
            alerts.append(_alert('brute_force', 'Brute Force Attempt', ip,
                                 f'{count} failed authentication attempts from the same source', count))
        if len(failed_users[ip]) >= 4:
            alerts.append(_alert('password_spray', 'Password Spraying', ip,
                                 f'Failed authentication attempts targeted {len(failed_users[ip])} distinct accounts', len(failed_users[ip])))

    for ip, ports in scan_ports.items():
        if len(ports) >= 5:
            alerts.append(_alert('port_scan', 'Port Scan Detected', ip,
                                 f'{len(ports)} distinct ports probed by the same source', len(ports)))

    for ip, count in web_probe.items():
        if count >= 4:
            alerts.append(_alert('web_probe', 'Web Probing Detected', ip,
                                 f'{count} unauthorized/not-found web requests detected', count))

    for ip, paths in sensitive_hits.items():
        unique = sorted(set(paths))
        if len(paths) >= 2:
            alerts.append(_alert('sensitive_path', 'Sensitive Path Discovery', ip,
                                 f"Sensitive paths requested: {', '.join(unique[:5])}", len(paths)))

    return alerts
