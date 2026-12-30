"""IPWatch：只允许管理带有专用注释的单个公网 IPv4 DROP 规则。"""
import contextlib
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

import origins

ROOT = Path('/var/lib/ipwatch')
IPT = '/usr/sbin/iptables'


class Rejected(ValueError):
    pass


def address(value):
    try:
        v = ipaddress.IPv4Address(str(value))
    except ValueError:
        raise Rejected('请输入完整的 IPv4 地址，不支持网段') from None
    if str(v) != value or not v.is_global or v.is_multicast or v.is_reserved or int(v) >> 24 == 0:
        raise Rejected('只支持公网单个 IPv4 地址')
    return value


def run(args, check=True):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=9, check=check)


def protected():
    # 保留登录来源及当前 SSH 对端；即使页面快照已过期，也在操作前重新检查。
    import json
    keep = set((ROOT/'protect').read_text().split())
    if not keep:
        raise Rejected('管理保护名单未初始化')
    keep.add(origins.PUBLIC_IP)
    # 保护最近一天成功通过网页管理身份验证的地址和连接对端。
    auth=ROOT/'web.db'
    if auth.exists():
        with contextlib.closing(sqlite3.connect(auth.as_uri()+'?mode=ro',uri=True,timeout=2)) as log:
            for source,peer in log.execute("SELECT DISTINCT source,peer FROM access WHERE ok=1 AND ts>=?",(int(time.time())-86400,)):
                keep.update((source,peer))
    for dev in json.loads(run(['/usr/sbin/ip', '-j', '-4', 'addr', 'show']).stdout):
        keep.update(a.get('local') for a in dev.get('addr_info', []))
    for route in json.loads(run(['/usr/sbin/ip', '-j', '-4', 'route', 'show', 'default']).stdout):
        if route.get('gateway'):
            keep.add(route['gateway'])
    peers = run(['/usr/bin/ss', '-Hnt', 'state', 'established', '( sport = :22 )']).stdout
    for line in peers.splitlines():
        if line.strip():
            keep.add(line.split()[-1].rsplit(':', 1)[0].strip('[]').removeprefix('::ffff:'))
    return keep


def command(ip, op):
    address(ip)
    return [IPT, '-w', '5', '-t', 'raw', op, 'PREROUTING'] + (['1'] if op == '-I' else []) + [
        '-s', ip + '/32', '-m', 'comment', '--comment', 'block-' + ip, '-j', 'DROP']


def present(ip):
    r = run(command(ip, '-C'), False)
    if r.returncode not in (0, 1):
        raise RuntimeError('无法校验防火墙')
    return r.returncode == 0


def marker(ip):
    return ROOT.parent/'ipwatch-edge'/address(ip)


def enforce(ip, deny):
    if present(ip) != deny:
        run(command(ip, '-I' if deny else '-D'))
        if present(ip) != deny:
            raise RuntimeError('内核复核失败')
    # 站点读取独立的空标记文件，不允许 Nginx 访问策略库。
    path = marker(ip)
    if deny and not path.is_file():
        path.touch(mode=0o600, exist_ok=False)
    if not deny:
        path.unlink(missing_ok=True)
    if path.is_file() != deny:
        raise RuntimeError('站点标记复核失败')


def counters():
    table = run([IPT, '-w', '5', '-t', 'raw', '-nvxL', 'PREROUTING', '--line-numbers']).stdout
    result = {}
    for line in table.splitlines():
        fields = line.split()
        tag = re.search(r'/\* block-([\d.]+) \*/', line)
        if tag and len(fields) >= 10 and fields[3] == 'DROP' and fields[8] == tag[1]:
            result[tag[1]] = int(fields[1])
    return result


@contextlib.contextmanager
def policy():
    with open(ROOT/'policy.lock', 'a') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        with contextlib.closing(sqlite3.connect(ROOT/'policy.db')) as db:
            db.row_factory = sqlite3.Row
            yield db


def init(ips):
    # 仅由部署时的 SSH 会话导入已在内核验证过的规则。
    if (ROOT/'policy.db').exists():
        raise Rejected('策略已经初始化')
    peer, _, host, _ = os.environ['SSH_CONNECTION'].split()
    peer = peer.removeprefix('::ffff:')
    ipaddress.ip_address(peer)
    (ROOT/'protect').write_text(peer+'\n'+host+'\n')
    keep = protected()
    for ip in ips:
        if ip in keep or not present(ip):
            raise Rejected('原规则未通过导入校验')
    with policy() as db, db:
        db.executescript('''CREATE TABLE blocks(ip TEXT PRIMARY KEY, since INTEGER NOT NULL, note TEXT NOT NULL);
            CREATE TABLE history(id INTEGER PRIMARY KEY, ts INTEGER, op TEXT, ip TEXT, note TEXT, result TEXT);''')
        for ip in ips:
            t = int(time.time())
            db.execute('INSERT INTO blocks VALUES (?,?,?)', (ip,t,'已有封禁 · 导入'))
            db.execute('INSERT INTO history(ts,op,ip,note,result) VALUES (?,?,?,?,?)',
                       (t,'import',ip,'部署时核对已存在的规则','ok'))


def restore():
    with policy() as db:
        live=counters()
        for row in db.execute('SELECT ip FROM blocks'):
            if row['ip'] not in live or not marker(row['ip']).is_file():
                enforce(row['ip'], True)


# 开关与每一笔操作在同一锁中落盘，服务重启不会恢复到默认开启。
AUTO_LIMIT=20


def auto_state(db, now):
    setting=db.execute("SELECT id,op,ts FROM history WHERE op IN ('auto_on','auto_off') AND result='ok' ORDER BY id DESC LIMIT 1").fetchone()
    count,burst=db.execute("SELECT count(*),coalesce(sum(ts>?),0) FROM history WHERE op='autoban' AND result='ok' AND ts>?",(now-600,now-86400)).fetchone()
    return {'enabled':bool(setting and setting['op']=='auto_on'),
            'since':setting['ts'] if setting else 0,'rev':setting['id'] if setting else 0,
            'count':count,'limited':burst>=AUTO_LIMIT}


def auto_snapshot():
    now=int(time.time())
    with policy() as db:
        holds={r[0]:r[1]+86400 for r in db.execute("SELECT ip,max(ts) FROM history WHERE op='unban' AND result='ok' AND ts>? GROUP BY ip",(now-86400,))}
        return auto_state(db,now),holds


def set_auto(enabled, revision=None):
    if type(enabled) is not bool:
        raise Rejected('请选择开启或暂停')
    with policy() as db, db:
        now=int(time.time())
        cfg=auto_state(db,now)
        if revision is not None and cfg['rev']!=revision:
            raise Rejected('设置已变化，请刷新后再操作')
        if cfg['enabled']!=enabled:
            db.execute('INSERT INTO history(ts,op,ip,note,result) VALUES (?,?,?,?,?)',
                       (now,'auto_on' if enabled else 'auto_off','','高风险自动封禁','ok'))
        return auto_state(db,now)


def change(op, ip, note, *, auto_revision=None):
    ip = address(ip)
    if op not in ('ban', 'unban'):
        raise Rejected('不支持该操作')
    if not isinstance(note,str) or len(note) > 80 or any(ord(c)<32 for c in note):
        raise Rejected('备注最多 80 字，不可包含换行')
    deny = op == 'ban'
    automatic=auto_revision is not None
    action='autoban' if automatic else op
    with policy() as db:
        now = int(time.time())
        if automatic:
            cfg=auto_state(db,now)
            if not deny or not cfg['enabled'] or cfg['rev']!=auto_revision or cfg['limited']:
                return {'ok':False}
            if db.execute("SELECT 1 FROM blocks WHERE ip=? UNION ALL SELECT 1 FROM history WHERE ip=? AND op='unban' AND result='ok' AND ts>? LIMIT 1",(ip,ip,now-86400)).fetchone():
                return {'ok':False}
        try:
            if deny and (ip in protected() or origins.is_proxy(ip)):
                raise Rejected('管理、网关或本机地址已受保护')
            known = db.execute('SELECT 1 FROM blocks WHERE ip=?',(ip,)).fetchone() is not None
            if known == deny:
                raise Rejected('状态已变化，请刷新。仅可解封本系统托管的规则')
            old = present(ip)
            if deny and old:
                raise Rejected('已有同名外部规则，请先人工核对')
            try:
                with db:
                    if deny:
                        db.execute('INSERT INTO blocks VALUES (?,?,?)',(ip,now,note))
                    else:
                        db.execute('DELETE FROM blocks WHERE ip=?',(ip,))
                    db.execute('INSERT INTO history(ts,op,ip,note,result) VALUES (?,?,?,?,?)',
                               (now,action,ip,note,'ok'))
                    enforce(ip, deny)
            except Exception:
                enforce(ip, old)
                raise
        except Exception:
            with db:
                db.execute('INSERT INTO history(ts,op,ip,note,result) VALUES (?,?,?,?,?)',
                           (now,action,ip,note,'failed'))
            raise
    return {'ok':True,'blocked':deny,'ip':ip}


def status():
    with policy() as db:
        hits = counters()
        rows = [dict(r, hits=hits.get(r['ip']), edge=marker(r['ip']).is_file(), automatic=r['note'].startswith('自动封禁 · '))
                for r in db.execute('SELECT * FROM blocks ORDER BY since DESC')]
        history = [dict(r) for r in db.execute('SELECT * FROM history ORDER BY id DESC LIMIT 250')]
    return rows,history


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['restore']:
        restore()
    elif sys.argv[1:2] == ['init'] and len(sys.argv)>2:
        init(sys.argv[2:])
    else:
        raise SystemExit('usage: firewall.py init IP [IP...] | restore')
