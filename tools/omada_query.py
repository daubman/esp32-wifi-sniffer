#!/usr/bin/env python3
"""Query the Omada controller: AP inventory, BSSID map, client associations.

VERIFIED API MECHANICS (2026-12-11, controller fw current) - do not rediscover:

1. Reachability: the controller lives on macvlan IP 192.168.7.11, reachable
   only from the Inspiron (macvlan-shim). Run this ON the inspiron:
       scp tools/omada_query.py 192.168.7.31:/tmp/ && ssh 192.168.7.31 python3 /tmp/omada_query.py aps

2. Auth, two modes, bearer strongly preferred:
   a. OAUTH BEARER (works, use this): POST {base}/openapi/authorize/token
      with params grant_type=client_credentials and json body
      {"client_id","client_secret","omadacId"} -> result.accessToken.
      Every subsequent request carries header
      "Authorization: AccessToken=<token>"  (yes, that odd literal format,
      NOT "Bearer <token>"). No login-freeze risk, no cookies, no csrf.
   b. SESSION FALLBACK: POST {base}/{cid}/api/v2/login with json
      {"username","password"} -> result.token used BOTH as the Csrf-Token
      header AND session cookies; "Omada-Request-Source: web-local" header
      required. Repeated logins can trip the controller's -30119 account
      freeze - this is why bearer is preferred.

3. DATA ENDPOINTS - the crucial fact: the legacy /api/v2/sites/{site}/clients
   endpoint is DEAD in current firmware (returns errorCode -1 or empty).
   ALL list endpoints must go through the /openapi/v1/ root, which accepts
   BOTH auth modes:
       GET {base}/openapi/v1/{cid}/sites/{siteId}/clients
       GET {base}/openapi/v1/{cid}/sites/{siteId}/devices
   Param names on openapi paths are page/pageSize (NOT currentPage/
   currentPageSize - those belong to the dead v2 shape). Results page as
   result.data[] with result.totalRows. clients accepts filters.active=true.
   Site discovery: GET {base}/openapi/v1/{cid}/sites (non-site-scoped),
   rows carry siteId (bearer) or id (session) - accept either key.
   omadacId comes from the unauthenticated GET {base}/api/info.

4. Response-shape quirks: result is sometimes a bare list, sometimes a dict
   with .data - both are handled below. devices rows include per-radio
   bssids only in some shapes; `aps` falls back gracefully.

Credentials: OMADA_URL / OMADA_USER / OMADA_PASS and optionally
OMADA_CLIENT_ID / OMADA_CLIENT_SECRET, from env vars or a .env file
(default search: /opt/stacks/netmgr/.env on the inspiron, ./.env locally,
or --env PATH). The netmgr .env on the inspiron has all five.

Subcommands:
  aps                AP inventory: name, model, base mac, per-ssid BSSIDs
  clients            currently associated clients (sniffer-relevant fields)
  find MAC [MAC...]  association state for specific macs (any format)
  sniffers           one-shot: all sniffer-* macs, ap + rssi if associated

Sniffers are only associated ~10s per 90s publish cycle, so a single
'clients' or 'sniffers' snapshot usually shows them NOT ASSOCIATED. That is
expected, not an error. For position verification use the beacon-survey
metrics in VictoriaMetrics instead - see AGENTS.md.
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
    for k in ('OMADA_URL', 'OMADA_USER', 'OMADA_PASS', 'OMADA_CLIENT_ID', 'OMADA_CLIENT_SECRET'):
        if os.environ.get(k):
            env[k] = os.environ[k]
    missing = [k for k in ('OMADA_URL', 'OMADA_USER', 'OMADA_PASS') if k not in env]
    if missing:
        sys.exit(f'missing credentials: {missing} - set env vars or provide --env')
    return env


class Omada:
    def __init__(self, env):
        self.base = env['OMADA_URL'].rstrip('/')
        self.env = env
        info = requests.get(f'{self.base}/api/info', verify=False, timeout=10).json()
        self.cid = info['result']['omadacId']
        self.session = requests.Session()
        self.session.verify = False
        self.mode = None
        if env.get('OMADA_CLIENT_ID') and env.get('OMADA_CLIENT_SECRET'):
            try:
                self._oauth_login()
                self.mode = 'oauth'
            except Exception as e:
                print(f'oauth failed ({e}), falling back to session', file=sys.stderr)
        if not self.mode:
            self._session_login()
            self.mode = 'session'
        self.site = self._discover_site()

    def _oauth_login(self):
        r = self.session.post(
            f'{self.base}/openapi/authorize/token',
            params={'grant_type': 'client_credentials'},
            json={'client_id': self.env['OMADA_CLIENT_ID'],
                  'client_secret': self.env['OMADA_CLIENT_SECRET'],
                  'omadacId': self.cid},
            timeout=15)
        data = r.json()
        if data.get('errorCode', -1) != 0:
            raise Exception(data)
        self.token = data['result']['accessToken']

    def _session_login(self):
        r = self.session.post(
            f'{self.base}/{self.cid}/api/v2/login',
            json={'username': self.env['OMADA_USER'], 'password': self.env['OMADA_PASS']},
            timeout=15)
        data = r.json()
        if data.get('errorCode', -1) != 0:
            sys.exit(f'login failed: {data}')
        self.token = data['result']['token']

    def _headers(self):
        if self.mode == 'oauth':
            return {'Authorization': f'AccessToken={self.token}',
                    'Content-Type': 'application/json'}
        return {'Csrf-Token': self.token,
                'Omada-Request-Source': 'web-local',
                'Content-Type': 'application/json'}

    def get(self, path, site_scoped=True, params=None):
        """GET an /openapi/v1 path. site_scoped inserts /sites/{site}."""
        site_part = f'/sites/{self.site}' if site_scoped else ''
        r = self.session.get(
            f'{self.base}/openapi/v1/{self.cid}{site_part}/{path}',
            headers=self._headers(), params=params or {}, timeout=20)
        try:
            return r.json()
        except ValueError:
            raise Exception(f'non-json response ({r.status_code}) for {path}: {r.text[:120]}')

    @staticmethod
    def rows(payload):
        if payload.get('errorCode', 0) != 0:
            raise Exception(f"omada error {payload.get('errorCode')}: {str(payload.get('msg'))[:120]}")
        res = payload.get('result', {})
        data = res.get('data', []) if isinstance(res, dict) else res
        if isinstance(data, dict):
            data = data.get('data', [])
        return data or []

    def paged(self, path, params=None):
        out = []
        for page in range(1, 20):
            p = dict(params or {})
            p.update({'page': page, 'pageSize': 200})
            payload = self.get(path, params=p)
            rows = self.rows(payload)
            out.extend(rows)
            res = payload.get('result', {})
            total = res.get('totalRows', len(out)) if isinstance(res, dict) else len(out)
            if len(out) >= total or not rows:
                break
        return out

    def _discover_site(self):
        rows = self.rows(self.get('sites', site_scoped=False,
                                  params={'page': 1, 'pageSize': 10}))
        if not rows:
            sys.exit('no sites visible')
        return rows[0].get('siteId') or rows[0].get('id')

    def all_clients(self, active_only=True):
        params = {'filters.active': 'true'} if active_only else {}
        return self.paged('clients', params)

    def devices(self):
        return self.paged('devices')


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
    return (f"mac={norm(c.get('mac','?'))} name={c.get('name','?')} ap={c.get('apName','?')} ssid={c.get('ssid','?')} "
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
