from pathlib import Path
from flask import Flask, flash, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from database import connect, init_db
from detection_engine import detect
from log_parser import parse_line

app = Flask(__name__)
app.secret_key = 'sentinellite-dev-key'
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024
ALLOWED_EXTENSIONS = {'.log', '.txt', '.json', '.jsonl'}
init_db()


def ingest_lines(lines, replace=False):
    events = []
    ignored = 0
    for line in lines:
        event = parse_line(line)
        if event:
            events.append(event)
        elif line.strip() and not line.lstrip().startswith('#'):
            ignored += 1
    alerts = detect(events)
    with connect() as conn:
        if replace:
            conn.execute('DELETE FROM events')
            conn.execute('DELETE FROM alerts')
        if events:
            conn.executemany('''INSERT INTO events(timestamp,source_ip,username,event_type,status,details,raw_log,log_source)
                                VALUES(:timestamp,:source_ip,:username,:event_type,:status,:details,:raw_log,:log_source)''', events)
        if alerts:
            conn.executemany('''INSERT INTO alerts(timestamp,severity,rule_name,source_ip,description,risk_score,mitre_id,mitre_technique,evidence_count)
                                VALUES(:timestamp,:severity,:rule_name,:source_ip,:description,:risk_score,:mitre_id,:mitre_technique,:evidence_count)''', alerts)
    return len(events), len(alerts), ignored


def ingest(path, replace=False):
    return ingest_lines(Path(path).read_text(encoding='utf-8', errors='replace').splitlines(), replace=replace)


@app.route('/')
def dashboard():
    with connect() as conn:
        stats = {
            'events': conn.execute('SELECT COUNT(*) FROM events').fetchone()[0],
            'alerts': conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0],
            'critical': conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='Critical'").fetchone()[0],
            'ips': conn.execute("SELECT COUNT(DISTINCT source_ip) FROM alerts WHERE source_ip IS NOT NULL AND source_ip != '-'").fetchone()[0],
        }
        alerts = conn.execute('SELECT * FROM alerts ORDER BY risk_score DESC, id DESC LIMIT 8').fetchall()
        severities = conn.execute('SELECT severity, COUNT(*) c FROM alerts GROUP BY severity ORDER BY c DESC').fetchall()
        types = conn.execute('SELECT event_type, COUNT(*) c FROM events GROUP BY event_type ORDER BY c DESC').fetchall()
        top_ips = conn.execute('''SELECT source_ip, COUNT(*) c, MAX(risk_score) max_risk FROM alerts
                                  WHERE source_ip IS NOT NULL AND source_ip != '-'
                                  GROUP BY source_ip ORDER BY max_risk DESC, c DESC LIMIT 5''').fetchall()
        timeline = conn.execute('''SELECT substr(timestamp,1,13) bucket, COUNT(*) c FROM events
                                   GROUP BY bucket ORDER BY bucket DESC LIMIT 12''').fetchall()[::-1]
    return render_template('dashboard.html', stats=stats, alerts=alerts, severities=severities,
                           types=types, top_ips=top_ips, timeline=timeline)


@app.route('/logs')
def logs():
    q = request.args.get('q', '').strip()
    event_type = request.args.get('event_type', '').strip()
    status = request.args.get('status', '').strip()
    clauses, params = [], []
    if q:
        clauses.append('(raw_log LIKE ? OR source_ip LIKE ? OR username LIKE ? OR details LIKE ?)')
        params.extend([f'%{q}%'] * 4)
    if event_type:
        clauses.append('event_type = ?')
        params.append(event_type)
    if status:
        clauses.append('status = ?')
        params.append(status)
    where = (' WHERE ' + ' AND '.join(clauses)) if clauses else ''
    with connect() as conn:
        rows = conn.execute(f'SELECT * FROM events{where} ORDER BY id DESC LIMIT 500', params).fetchall()
        event_types = conn.execute('SELECT DISTINCT event_type FROM events ORDER BY event_type').fetchall()
        statuses = conn.execute('SELECT DISTINCT status FROM events ORDER BY status').fetchall()
    return render_template('logs.html', events=rows, q=q, selected_type=event_type,
                           selected_status=status, event_types=event_types, statuses=statuses)


@app.route('/alerts')
def alerts():
    severity = request.args.get('severity', '').strip()
    with connect() as conn:
        if severity:
            rows = conn.execute('SELECT * FROM alerts WHERE severity=? ORDER BY risk_score DESC, id DESC', (severity,)).fetchall()
        else:
            rows = conn.execute('SELECT * FROM alerts ORDER BY risk_score DESC, id DESC').fetchall()
    return render_template('alerts.html', alerts=rows, severity=severity)


@app.post('/alerts/<int:alert_id>/status')
def update_alert_status(alert_id):
    status = request.form.get('status', 'Open')
    if status not in {'Open', 'Investigating', 'Resolved'}:
        status = 'Open'
    with connect() as conn:
        conn.execute('UPDATE alerts SET status=? WHERE id=?', (status, alert_id))
    return redirect(request.referrer or url_for('alerts'))


@app.post('/upload')
def upload_logs():
    uploaded = request.files.get('logfile')
    if not uploaded or not uploaded.filename:
        flash('Choose a log file first.', 'error')
        return redirect(url_for('dashboard'))
    filename = secure_filename(uploaded.filename)
    if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        flash('Supported formats: .log, .txt, .json, .jsonl', 'error')
        return redirect(url_for('dashboard'))
    text = uploaded.read().decode('utf-8', errors='replace')
    events, alerts_count, ignored = ingest_lines(text.splitlines(), replace=False)
    flash(f'Ingested {events} events, generated {alerts_count} alerts, ignored {ignored} unrecognized lines.', 'success')
    return redirect(url_for('dashboard'))


@app.post('/load-demo')
def load_demo():
    events, alerts_count, ignored = ingest(Path(__file__).parent / 'sample_logs' / 'attack_demo.log', replace=True)
    flash(f'Demo loaded: {events} events and {alerts_count} alerts.', 'success')
    return redirect(url_for('dashboard'))


@app.post('/reset')
def reset_data():
    with connect() as conn:
        conn.execute('DELETE FROM events')
        conn.execute('DELETE FROM alerts')
    flash('SIEM data cleared.', 'success')
    return redirect(url_for('dashboard'))


if __name__ == '__main__':
    app.run(debug=True)
