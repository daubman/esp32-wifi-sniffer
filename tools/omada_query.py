#!/usr/bin/env python3
"""Query the Omada controller: AP inventory, BSSID map, client associations.

IMPORTANT - reachability: the controller lives on a macvlan IP (192.168.7.11)
that only the Inspiron can reach through its macvlan-shim. Run this ON the
inspiron (scp + ssh) or anywhere with a route to 192.168.7.11.

Credentials: OMADA_URL / OMADA_USER / OMADA_PASS environment variables, or a
.env file containing them (default search: /opt/stacks/netmgr/.env on the
inspiron, or ./.env locally, or pass --env PATH).

Subcommands:
  aps                AP inventory: name, model, base mac, per-ssid BSSIDs
  clients            currently associated clients (sniffer-relevant fields)
  find MAC [MAC...]  association state for specific macs (any format)
  sniffers           one-shot: all sniffer-* macs, ap + rssi if associated

Sniffers are only associated ~10s per 90s publish cycle, so a single
'clients' or 'sniffers' snapshot usually shows them NOT ASSOCIATED. That is
expected, not an error. For position verification use the beacon-survey
metrics in VictoriaMetrics instead - see AGENTS.md.

API mechanics (hard-won, do not simplify):
  - login POST /{omadacId}/api/v2/login returns a token used BOTH as the
    Csrf-Token header and as session cookies; both are required
  - Omada-Request-Source: web-local header is required on v2 endpoints
  - list endpoints sometimes return result as a bare list, sometimes as
    result.data - handle both
  - omadacId comes from the unauthenticated /api/info endpoint
"""

import argparse
import json
import os
import sys
import urllib3

urllib3.disable_warnings()

import requests


def load_env(path):
    env = {}
    if path and os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if '=' in line and not line.startswith('#'):
                k, v = line.split('=', 1)
                env[k] = v
    for k in ('OMADA_URL', 'OMADA_USER', 'OMADA_PASS'):
        if os.environ.get(k):
            env[k] = os.environ[k]
    missing = [k for k in ('OMADA_URL', 'OMADA_USER', 'OMADA_PASS') if k not in env]
    if missing:
        sys.exit(f'missing credentials: {missing} - set env vars or provide --env')
    return env


class Omada:
    def __init__(self, env):
        self.base = env['OMADA_URL']
        info = requests.get(f'{self.base}/api/info', verify=False, timeout=10).json()
        self.cid = info['result']['omadacId']
        r = requests.post(
            f'{self.base}/{self.cid}/api/v2/login',
            json={'username': env['OMADA_USER'], 'password': env['OMADA_PASS']},
            verify=False, timeout=10)
        data = r.json()
        if data.get('errorCode', -1) != 0:
            sys.exit(f'login failed: {data}')
        tok = data['result']['token']
        self.cookies = dict(r.cookies)
        self.headers = {'Csrf-Token': tok, 'Omada-Request-Source': 'web-local'}
        sr = self.get('/api/v2/sites?currentPageSize=100&currentPage=1')
        self.site = self.rows(sr)[0]['id']

    def get(self, path):
        r = requests.get(f'{self.base}/{self.cid}{path}',
                         headers=self.headers, cookies=self.cookies,
                         verify=False, timeout=15)
        return r.json()

    @staticmethod
    def rows(payload):
        res = payload.get('result', {})
        data = res.get('data', []) if isinstance(res, dict) else res
        if isinstance(data, dict):
            data = data.get('data', [])
        return data or []

    def all_clients(self):
        out = []
        for page in range(1, 20):
            rows = self.rows(self.get(
                f'/api/v2/sites/{self.site}/clients?currentPageSize=100&currentPage={page}'))
            if not rows:
                break
            out.extend(rows)
        return out

    def devices(self):
        return self.rows(self.get(
            f'/api/v2/sites/{self.site}/devices?currentPageSize=100&currentPage=1'))


def norm(mac):
    return mac.lower().replace('-', ':')


def cmd_aps(om, args):
    for d in om.devices():
        if d.get('type') != 'ap':
            continue
        print(f"{d.get('name','?')}  model={d.get('model','?')}  mac={norm(d.get('mac','?'))}")
        for b in d.get('bssids', []) or []:
            if isinstance(b, dict):
                print(f"    bssid={norm(b.get('bssid','?'))} ssid={b.get('ssid','?')} band={b.get('band','?')}")
            else:
                print(f"    bssid={norm(str(b))}")


def fmt_client(c):
    return (f"mac={norm(c.get('mac','?'))} ap={c.get('apName','?')} ssid={c.get('ssid','?')} "
            f"rssi={c.get('rssi','?')} ch={c.get('channel','?')} assoc_uptime={c.get('uptime','?')}")


def cmd_clients(om, args):
    rows = om.all_clients()
    print(f'{len(rows)} clients associated')
    for c in rows:
        print(fmt_client(c))


def cmd_find(om, args):
    want = {norm(m) for m in args.macs}
    found = {}
    for c in om.all_clients():
        if norm(c.get('mac', '')) in want:
            found[norm(c['mac'])] = c
    for m in sorted(want):
        print(fmt_client(found[m]) if m in found else f'mac={m} NOT ASSOCIATED')


def cmd_sniffers(om, args):
    rows = [c for c in om.all_clients() if 'sniffer' in (c.get('name') or '').lower()
            or norm(c.get('mac', '')).startswith(('68:b6:b3', '30:ed:a0'))]
    if not rows:
        print('no sniffers currently associated (expected - they connect ~10s per 90s cycle)')
    for c in rows:
        print(fmt_client(c))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--env', help='path to .env with OMADA_URL/USER/PASS')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('aps')
    sub.add_parser('clients')
    f = sub.add_parser('find')
    f.add_argument('macs', nargs='+')
    sub.add_parser('sniffers')
    args = p.parse_args()

    envpath = args.env
    if not envpath:
        for cand in ('/opt/stacks/netmgr/.env', './.env'):
            if os.path.exists(cand):
                envpath = cand
                break
    om = Omada(load_env(envpath))
    {'aps': cmd_aps, 'clients': cmd_clients, 'find': cmd_find, 'sniffers': cmd_sniffers}[args.cmd](om, args)


if __name__ == '__main__':
    main()
