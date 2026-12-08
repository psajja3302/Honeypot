#!/usr/bin/env python3
import argparse
import csv
import re
import sys
from collections import Counter
from pathlib import Path

RUN_NAME = re.compile(r'^\d{8}_\d{6}_(control|credential|business-data|logevidence)$')
HEADER = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)'
    r' - \[(?P<level>[^]]+)\]'
    r'(?: \[(?P<category>[^]]+)\])? ?(?P<message>.*)$'
)
IP = r'(?:\d{1,3}\.){3}\d{1,3}'
CONNECTED = re.compile(r'Attacker connected:\s*(' + IP + r')')
LOCKED = re.compile(r'Container locked to\s+(' + IP + r')')
AUTH = re.compile(r'Attacker\s+(' + IP + r')\s+trying to authenticate')
CLIENT = re.compile(r'Client Identification:\s*(\S+)')

FIELDS = [
    'run_id', 'treatment', 'folder_label',  'leave_reason', 'leave_reason_raw',
    'source_file', 'source_line', 'record_type', 'timestamp',
    'attacker_ip', 'connection_number', 'session_id', 'ssh_client',
    'auth_method', 'username', 'password', 'level', 'category',
    'message', 'command', 'continuation_lines',
    'session_filename', 'compressed_bytes'
]


def normalized_leave(raw):
    s = raw.lower()
    if 'timeout' in s or 'timed out' in s or 'max session time' in s:
        return 'timeout'
    if 'closed' in s or 'disconnect' in s:
        return 'attacker_disconnected'
    if 'interrupted' in s:
        return 'interrupted'
    return 'unknown' if raw else 'missing'


def classify(category, message):
    if category == 'Connection':
        if message.startswith('Attacker connected:'):
            return 'connection_open'
        if 'closed' in message.lower():
            return 'connection_close'
    if category == 'Auth':
        if 'trying to authenticate' in message:
            return 'authentication_attempt'
        if 'Valid credentials' in message:
            return 'authentication_success'
        if 'authentication error' in message:
            return 'authentication_error'
    if category == 'Auto Access':
        if 'Container locked to' in message:
            return 'attacker_lock'
        if 'Honeypot compromised' in message:
            return 'auto_access_granted'
    if category == 'LXC-Auth' and 'inside container' in message:
        return 'container_access'
    if category == 'EXEC' and message.startswith('Noninteractive mode attacker command:'):
        return 'exec_command'
    if category == 'SHELL':
        if message.startswith('line from reader:'):
            return 'shell_command'
        if message.startswith('Attacker Keystroke:'):
            return 'keystroke_batch'
        if message.startswith('Keystroke buffer:'):
            return 'keystroke_buffer'
        if 'Opened shell' in message:
            return 'shell_open'
    return 'other'


def log_events(file):
    """Yield complete MITM events; continuation lines belong to preceding header."""
    current = None
    with file.open('r', encoding='utf-8', errors='replace') as handle:
        for line_no, raw in enumerate(handle, 1):
            line = raw.rstrip('\r\n')
            match = HEADER.match(line)
            if match:
                if current is not None:
                    yield current
                current = match.groupdict()
                current['category'] = current['category'] or 'General'
                current['line_number'] = line_no
                current['continuations'] = 0
            elif current is not None:
                current['message'] += '\n' + line
                current['continuations'] += 1
            elif line.strip():
                yield dict(timestamp='', level='', category='Unparsed',
                           message=line, line_number=line_no, continuations=0)
    if current is not None:
        yield current


def file_entries(path):
    """The login/attempt paths are usually directories holding files."""
    if path.is_file():
        return [path]
    if path.is_dir():
        return sorted(p for p in path.iterdir() if p.is_file() and not p.is_symlink())
    return []


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--logs', type=Path, default=Path('/root/data/logs'),
                     help='Root containing timestamped honeypot directories')
    cli.add_argument('--out', type=Path, default=Path('/root/data/parsed/all_honeypot_data.csv'),
                     help='Aggregated CSV path; overwritten on each run')
    cli.add_argument('--errors', type=Path, default=None,
                     help='Optional CSV for missing files / malformed rows')
    args = cli.parse_args()
    root = args.logs.expanduser()
    out = args.out.expanduser()
    errors = args.errors.expanduser() if args.errors else out.with_name('parse_warnings.csv')
    if not root.is_dir():
        cli.error(f'Logs directory does not exist: {root}')
    if out.resolve() == errors.resolve():
        cli.error('--out and --errors must be different paths')
    out.parent.mkdir(parents=True, exist_ok=True)
    errors.parent.mkdir(parents=True, exist_ok=True)

    counts = Counter()
    runs = sorted(p for p in root.iterdir()
                  if p.is_dir() and not p.is_symlink() and RUN_NAME.fullmatch(p.name))
    if not runs:
        print('No matching run directories found.', file=sys.stderr)
        return 1

    with out.open('w', encoding='utf-8', newline='') as out_f, \
         errors.open('w', encoding='utf-8', newline='') as err_f:
        writer = csv.DictWriter(out_f, fieldnames=FIELDS)
        bad = csv.writer(err_f)
        writer.writeheader()
        bad.writerow(['run_id', 'source_file', 'source_line', 'issue'])

        for folder in runs:
            run = folder.name
            treatment_f = folder / 'config'
            leave_f = folder / 'leave_reason'
            if treatment_f.is_file():
                treatment = treatment_f.read_text(encoding='utf-8', errors='replace').strip()
                if treatment == 'business':         
                    treatment = 'business-data'
                if treatment not in ('control', 'credential', 'business-data', 'logevidence'):
                    bad.writerow([run, 'config', '', 'Unrecognized config value: ' + treatment[:200]])
            else    :
                treatment = ''
                bad.writerow([run, 'config', '', 'Missing config'])
            if leave_f.is_file():
                leave_raw = leave_f.read_text(encoding='utf-8', errors='replace').strip()
            else:
                leave_raw = ''
                bad.writerow([run, 'leave_reason', '', 'Missing leave_reason'])
            base = dict(run_id=run, treatment=treatment, leave_reason=normalized_leave(leave_raw),
                        leave_reason_raw=leave_raw)
            def emit(**more):
                writer.writerow({**base, **more})
                counts[more.get('record_type', 'unknown')] += 1

            # One run row ensures even completely empty runs appear in the output.
            emit(source_file='config', record_type='run_metadata', message=treatment)

            for dirname, kind, field_count in (('attempts.log', 'login_attempt', 5),
                                                ('logins.log', 'successful_login', 3)):
                path = folder / dirname
                entries = file_entries(path)
                if not entries:
                    bad.writerow([run, dirname, '', 'No log file present (or empty directory)'])
                for file in entries:
                    rel = file.relative_to(folder).as_posix()
                    try:
                        with file.open('r', encoding='utf-8', errors='replace') as f:
                            for n, raw in enumerate(f, 1):
                                if not raw.strip():
                                    continue
                                parts = raw.rstrip('\r\n').split(';', field_count - 1)
                                if len(parts) != field_count:
                                    bad.writerow([run, rel, n, 'Expected ' + str(field_count) + ' semicolon-separated fields'])
                                    emit(source_file=rel, source_line=n,
                                         record_type='unparsed_' + kind, message=raw.rstrip('\r\n'))
                                    continue
                                if kind == 'login_attempt':
                                    timestamp, ip, method, username, password = parts
                                    emit(source_file=rel, source_line=n, record_type=kind,
                                         timestamp=timestamp, attacker_ip=ip,
                                         auth_method=method, username=username, password=password)
                                else:
                                    timestamp, ip, session_id = parts
                                    emit(source_file=rel, source_line=n, record_type=kind,
                                         timestamp=timestamp, attacker_ip=ip, session_id=session_id)
                    except OSError as exc:
                        bad.writerow([run, rel, '', 'Read error: ' + str(exc)])

            # MITM: preserve full multiline events, including enormous buffer fields.
            log = folder / 'container.log'
            if not log.is_file():
                bad.writerow([run, 'container.log', '', 'Missing container.log'])
            else:
                connection_no = 0
                current_ip = ''
                current_client = ''
                try:
                    for event in log_events(log):
                        msg = event['message']
                        kind = classify(event['category'], msg)
                        found_ip = ''
                        for pattern in (CONNECTED, LOCKED, AUTH):
                            m = pattern.search(msg)
                            if m:
                                found_ip = m.group(1)
                                break
                        if kind == 'connection_open':
                            connection_no += 1
                            current_ip = found_ip
                            m = CLIENT.search(msg)
                            current_client = m.group(1) if m else ''
                        elif kind == 'attacker_lock' and found_ip:
                            current_ip = found_ip
                        command = ''
                        if kind == 'exec_command':
                            command = msg[len('Noninteractive mode attacker command:'):].lstrip(' ')
                        elif kind == 'shell_command':
                            command = msg[len('line from reader:'):].lstrip(' ')
                        emit(source_file='container.log', source_line=event['line_number'],
                             record_type=kind, timestamp=event['timestamp'],
                             attacker_ip=found_ip or current_ip,
                             connection_number=connection_no or '', ssh_client=current_client,
                             level=event['level'], category=event['category'],
                             message=msg, command=command,
                             continuation_lines=event['continuations'])
                        if kind == 'connection_close':
                            current_ip = ''
                            current_client = ''
                except OSError as exc:
                    bad.writerow([run, 'container.log', '', 'Read error: ' + str(exc)])

            # Session metadata only: never decompress/execute raw attacker material.
            sessions = folder / 'sessions' / 'sessions'
            if sessions.is_dir():
                for file in sorted(sessions.glob('*.gz')):
                    if not file.is_file() or file.is_symlink():
                        continue
                    try:
                        emit(source_file=file.relative_to(folder).as_posix(),
                             record_type='session_recording',
                             session_id=file.stem, session_filename=file.name,
                             compressed_bytes=file.stat().st_size)
                    except OSError as exc:
                        bad.writerow([run, file.name, '', 'Stat error: ' + str(exc)])
            else:
                bad.writerow([run, 'sessions/sessions', '', 'Missing session recordings directory'])

    print(f'Runs processed: {len(runs)}')
    print(f'Rows written: {sum(counts.values())}')
    for kind, count in sorted(counts.items()):
        print(f'  {kind}: {count}')
    print(f'Combined CSV: {out}')
    print(f'Warnings CSV: {errors}')
    print('Original logs were not changed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
