"""Run a single incident poll and optional webhook/dead-man delivery."""
import argparse
import json
import os
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import bridge
from wave1 import now, redact


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, payload=None):
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('Invalid HTTP endpoint')
    body = json.dumps(payload).encode('utf-8') if payload is not None else None
    headers = {'Content-Type': 'application/json'} if body is not None else {}
    with build_opener(NoRedirect()).open(Request(url, body, headers), timeout=10) as response:
        if not 200 <= response.status < 300:
            raise ValueError('HTTP request failed')


def clean_text(value, endpoints, limit):
    text = value if isinstance(value, str) else ''
    for endpoint in endpoints:
        if endpoint:
            text = text.replace(endpoint, '[REDACTED URL]')
    text = re.sub(r'(?i)https?://[^\s<>"\']+', '[REDACTED URL]', text)
    return ' '.join(redact(text).split())[:limit]


def deliver_event(url, event, endpoints):
    clean = {field: clean_text(event.get(field), endpoints, size) for field, size in
             (('bot', 64), ('kind', 80), ('event_type', 8), ('last_good_at', 64), ('error', 300))}
    host = urlsplit(url).hostname or ''
    if host in ('discord.com', 'discordapp.com') or host.endswith(('.discord.com', '.discordapp.com')):
        message = f"{clean['event_type']}: {clean['bot'] or 'gateway'} / {clean['kind']}"
        if clean['last_good_at']:
            message += f"\nLast healthy: {clean['last_good_at']}"
        if clean['error']:
            message += f"\nError: {clean['error']}"
        request(url, {'content': message, 'allowed_mentions': {'parse': []}})
    else:
        request(url, clean)


def run_once(stale_after_seconds=120, *, dry_run=False):
    """Return a URL-free summary for one poll; webhook_sent counts successful POSTs."""
    summary = dict(checked_at=now(), new_events_count=0, webhook_sent=0,
                   deadman_pinged=False, error=None)
    errors = []
    try:
        options = {'dry_run': True} if dry_run else {}
        evaluated = bridge.evaluate_alerts(stale_after_seconds=stale_after_seconds, **options)
        events = [event for event in evaluated['new_events']
                  if event.get('event_type') in ('opened', 'recovery')]
        summary.update(checked_at=evaluated['checked_at'], new_events_count=len(events))
    except Exception:
        return dict(summary, error='alert_evaluation_failed')
    if dry_run:
        return summary

    webhook = os.environ.get('HERMES_ALERT_WEBHOOK_URL')
    deadman = os.environ.get('HERMES_DEADMAN_URL')
    if webhook:
        for event in events:
            try:
                deliver_event(webhook, event, (webhook, deadman))
                summary['webhook_sent'] += 1
            except Exception:
                if 'webhook_delivery_failed' not in errors:
                    errors.append('webhook_delivery_failed')
    if deadman:
        try:
            request(deadman)
            summary['deadman_pinged'] = True
        except Exception:
            errors.append('deadman_ping_failed')
    summary['error'] = ', '.join(errors) or None
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once', action='store_true', help='Run one poll (the default)')
    parser.add_argument('--dry-run', action='store_true', help='Evaluate without sending or advancing incidents')
    parser.add_argument('--stale-after-seconds', type=int, default=120)
    args = parser.parse_args(argv)
    if args.stale_after_seconds < 1:
        parser.error('--stale-after-seconds must be positive')
    summary = run_once(args.stale_after_seconds, dry_run=args.dry_run)
    print(json.dumps(summary))
    return int(summary['error'] is not None)


if __name__ == '__main__':
    raise SystemExit(main())
