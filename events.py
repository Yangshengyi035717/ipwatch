"""只保留最近七天的脱敏事件。源文件只读，游标与事件在同一事务提交。"""
from datetime import datetime
from functools import lru_cache
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from firewall import ROOT, Rejected
import origins

WEB = Path('/www/wwwlogs')
APP = Path('/var/log/sub2api')
WINDOWS = {'1h':3600, '24h':86400, '7d':604800}
IP = re.compile(rb'^(\d{1,3}(?:\.\d{1,3}){3}) ')
WEB_TS = re.compile(rb'\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]')
WEB_REQ = re.compile(rb'"([A-Z]{2,12}) ([^ ]{1,8192}) [^"\n]{1,24}" (\d{3}) ')
SSH = re.compile(
    rb'^[A-Z][a-z]{2} +[0-9]+ [0-9:]+ \S+ sshd(?:-session)?\[(\d+)\]: '
    rb'(Failed password for|Accepted [\w./-]+ for|Invalid user) (.*) from (\S+) port (\d+)'
    rb'( ssh2(?:: [^\r\n]*)?)?(?: \[preauth\])?\r?\n?\Z')
BLOCK = re.compile(rb'\[UFW BLOCK\].*? SRC=([\d.]+) ')
RISK_PATH = re.compile(rb'^/(?:\.env(?:\.|/|$)|\.git/|\.aws/|\.ssh/|wp-login\.php|phpmyadmin/|actuator/)', re.I)


def dbopen():
    db=sqlite3.connect(ROOT/'events.db', timeout=15)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA cache_size=-8192')
    return db


def setup(db):
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript('''
      CREATE TABLE IF NOT EXISTS e(ts INTEGER, ip TEXT, src TEXT, site TEXT, kind TEXT,
          code INTEGER, op TEXT, uid BLOB);
      CREATE INDEX IF NOT EXISTS by_ip ON e(ip,ts);
      CREATE INDEX IF NOT EXISTS by_time ON e(ts);
      CREATE UNIQUE INDEX IF NOT EXISTS by_uid ON e(uid) WHERE uid IS NOT NULL;
      CREATE TABLE IF NOT EXISTS cursor(path TEXT PRIMARY KEY, device TEXT, pos INTEGER, size INTEGER);
    ''')


def webtime(raw):
    m=WEB_TS.search(raw[:180])
    if not m:
        return 0
    return int(datetime.strptime(m[1].decode(),'%d/%b/%Y:%H:%M:%S %z').timestamp())


@lru_cache(maxsize=1)
def ssh_tag_key(root):
    # 单独的随机密钥只用于无效用户名去重，重启后仍可在同一窗口计数。
    path=root/'ssh-tags.key'
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    except FileExistsError:
        key=path.read_bytes()
    else:
        with os.fdopen(fd,'wb') as f:
            key=os.urandom(32)
            f.write(key)
    if len(key)!=32:
        raise OSError('SSH 去重密钥异常')
    return key


def ssh_event(line):
    m=SSH.match(line)
    if not m:
        return
    pid,action,user,peer,port,protocol=m.groups()
    hint=action==b'Invalid user'
    if hint==bool(protocol):
        return
    ip=str(ipaddress.IPv4Address(peer.decode('ascii')))
    kind='sshuser' if hint else 'sshok' if action.startswith(b'Accepted ') else 'sshfail'
    op=''
    if kind!='sshok':
        # Invalid user 只提供去重证据，不算密码失败；不能保存明文用户名。
        invalid=hint or user.startswith(b'invalid user ')
        name=user if hint else user.removeprefix(b'invalid user ')
        if hint and not name.strip():
            return
        if invalid and name.strip():
            op='invalid:'+hashlib.blake2s(peer+b'\0'+name,key=ssh_tag_key(ROOT),digest_size=12).hexdigest()
        else:
            op='root' if name==b'root' else 'password'
    # 同一秒、同一连接的重复日志只计一次，不把原始用户名或公钥指纹写入索引。
    fields=(line[:15],pid,peer,port,kind.encode(),op.encode())
    uid=b'ssh:'+hashlib.blake2s(b'\0'.join(fields),digest_size=12).digest()
    return ip,kind,op,uid


def parse(line,src,site):
    uid=None
    if src=='web':
        peer=IP.match(line)
        if not peer:
            return
        ip=peer[1].decode(); ts=webtime(line)
        req=WEB_REQ.search(line[:8600]); op=''; code=0; kind='web'
        if req:
            op=req[1].decode(); code=int(req[3]); path=req[2].split(b'?',1)[0]
            if RISK_PATH.match(path):
                kind='probe'
        elif b'" 400 ' in line:
            code=400
    elif src=='proof':
        # 仅保留可信来源的分类和状态，用于自动复核，不计入界面请求总量。
        fields=line.decode('utf-8').split()
        if len(fields)!=8:
            return
        moment,ip,peer,reported,site,status,kind,blocked=fields
        if blocked!='0' or not origins.verified(ip,peer,reported):
            return
        if kind not in ('probe','web','login','reg','key','admin'):
            return
        if site!='api.example.com' and kind not in ('probe','web'):
            kind='web'
        ts=int(float(moment));code=int(status);op=''
    elif src=='edge':
        fields=line.split()
        if len(fields)!=3:
            return
        ts=int(float(fields[0]));ip=fields[1].decode();kind='edge';code=403;op=''
    elif src=='app':
        if b'http.access' not in line or b'client_ip' not in line:
            return
        data=json.loads(line[line.index(b'{'):])
        if data.get('component')!='http.access' or not data.get('completed_at'):
            return
        dt=data['completed_at']
        if re.search(r'[+-]\d{4}$',dt):
            dt=dt[:-2]+':'+dt[-2:]
        ts=int(datetime.fromisoformat(dt.replace('Z','+00:00')).timestamp())
        ip=data['client_ip']; op=str(data.get('method',''))[:12]; code=int(data['status_code'])
        path=data['path'].split('?')[0]
        kind='api'
        if path.startswith('/api/v1/admin/') or path=='/api/v1/admin':
            kind='admin'
        elif op=='POST':
            kind={'/api/v1/auth/login':'login','/api/v1/auth/register':'reg',
                  '/api/v1/keys':'key','/api/v1/payment/orders':'order'}.get(path,'api')
        if data.get('request_id'):
            uid=hashlib.blake2s(str(data['request_id']).encode(),digest_size=12).digest()
    else:
        if src=='ssh':
            event=ssh_event(line)
            if not event:
                return
            ip,kind,op,uid=event
        else:
            match=BLOCK.search(line)
            if not match:
                return
            ip=match[1].decode();kind='drop';op=''
        code=0
        now=datetime.utcnow()
        dt=datetime.strptime(str(now.year)+' '+line[:15].decode(),'%Y %b %d %H:%M:%S')
        if dt>now and (dt-now).total_seconds()>86400:
            dt=dt.replace(year=now.year-1)
        ts=int(dt.timestamp())
    addr=ipaddress.IPv4Address(ip)
    if not addr.is_global or addr.is_multicast:
        return
    return ts,str(addr),src,site,kind,code,op,uid


def files():
    for p in sorted(APP.glob('sub2api*.log*'),reverse=True):
        if p.name=='sub2api.log' or p.name.endswith('.log.gz'):
            yield p,'app','Sub2API'
    for p in sorted(WEB.glob('*.log'),key=lambda p:p.name!='api.example.com.log'):
        if not p.name.endswith('.error.log') and p.name not in ('nginx_error.log','tcp-error.log','tcp-access.log'):
            yield p,'web',p.stem[:80]
    yield Path('/var/log/ipwatch-edge.log'),'edge','Nginx'
    yield Path('/var/log/ipwatch-trust.log'),'proof','Nginx'
    for s in ('auth','ufw'):
        # 先把旧 inode 的游标迁至 .1，再登记同路径下的新文件。
        for suffix in ('.1', ''):
            yield Path('/var/log/'+s+'.log'+suffix),'ssh' if s=='auth' else 'fw',s.upper()


def start_at(f,size,cut):
    # 首次同步只定位到最近七天附近，再逐行过滤，不重扫几个月的历史。
    lo,hi=0,size
    while hi-lo>1024*1024:
        mid=(lo+hi)//2
        f.seek(mid); f.readline(65536)
        try:
            ts=webtime(f.readline(65536))
        except ValueError:
            break
        if not ts:
            break
        if ts < cut-3600:
            lo=mid
        else:
            hi=mid
    f.seek(lo)
    if lo:
        f.readline(65536)


def ingest(db,path,src,site,now):
    cut=now-WINDOWS['7d']
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_size or info.st_mtime<cut:
        return 0
    identity=f'{src}:{info.st_dev}:{info.st_ino}'
    row=db.execute('SELECT * FROM cursor WHERE device=?',(identity,)).fetchone()
    if row and row['path']==str(path) and row['size']==info.st_size and row['pos']>=info.st_size:
        return 0
    zipped=path.suffix=='.gz'
    if row and zipped and row['size']==info.st_size:
        return 0
    pos=row['pos'] if row and row['size']<=info.st_size else 0
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as raw:
        current=os.fstat(raw.fileno())
        if current.st_ino!=info.st_ino or not stat.S_ISREG(current.st_mode):
            return 0
        if current.st_size>1073741824*10:
            raise ValueError('log exceeds size limit')
        f=gzip.GzipFile(fileobj=raw,mode='rb') if zipped else raw
        if pos:
            f.seek(pos)
        elif src=='web':
            start_at(f,info.st_size,cut)
        batch=[]; count=0; stop=f.tell()
        def commit(final=False):
            with db:
                db.executemany('INSERT OR IGNORE INTO e VALUES(?,?,?,?,?,?,?,?)',batch)
                db.execute('DELETE FROM cursor WHERE device=? AND path!=?',(identity,str(path)))
                db.execute('INSERT OR REPLACE INTO cursor VALUES(?,?,?,?)',
                           (str(path),identity,stop,info.st_size if final else 0))
            batch.clear()
        while zipped or f.tell()<info.st_size:
            line=f.readline(65536)
            if not line:
                break
            if len(line)==65536:
                while line and not line.endswith(b'\n'):
                    line=f.readline(65536)
                stop=f.tell(); continue
            if not line.endswith(b'\n'):
                break
            stop=f.tell()
            try:
                item=parse(line,src,site)
            except (ValueError,KeyError,TypeError,AttributeError,OverflowError,RecursionError):
                continue
            if item and cut<=item[0]<=now+300:
                batch.append(item);count+=1
            if len(batch)>=3000:
                commit()
            if zipped and stop>512*1024*1024:
                raise ValueError('archive exceeds limit')
        commit(True)
        return count


def scan(db):
    now=int(time.time()); errors=0; read=0; sources=set()
    for p,src,site in files():
        try:
            read+=ingest(db,p,src,site,now)
            sources.add(src)
        except FileNotFoundError:
            continue
        except (OSError,EOFError,ValueError,sqlite3.Error) as exc:
            print('采集失败',src,type(exc).__name__,flush=True);errors+=1
    with db:
        db.execute('DELETE FROM e WHERE ts<?',(now-WINDOWS['7d'],))
        # 保留上限确保异常流量不会无限占用磁盘。
        last=db.execute('SELECT max(rowid) FROM e').fetchone()[0] or 0
        if last>1500000:
            db.execute('DELETE FROM e WHERE rowid<=?',(last-1500000,))
    return dict(updated=int(time.time()), errors=errors, sources=sorted(sources), added=read)


TOTALS='''SELECT ip, min(ts) AS first,max(ts) AS last,
 sum(src IN ('web','proof')) AS web, sum(src='app') AS app,
 count(DISTINCT CASE WHEN src IN ('web','proof') THEN site END) AS sites,
 sum(src IN ('web','proof') AND code=404) AS missing,sum(kind='probe') AS probes,
 sum(kind='login' AND code IN (401,403,429)) AS failed,
 sum(kind='login' AND code BETWEEN 200 AND 299) AS logins,
 sum(kind='admin' AND code IN (401,403,404)) AS admin,
 sum(kind='reg' AND code BETWEEN 200 AND 299) AS regs,
 sum(kind='key' AND code BETWEEN 200 AND 299) AS keys,
 sum(kind='sshfail') AS ssh, sum(kind='sshok') AS sshok,
 sum(kind='sshfail' AND op='root') AS sshRoot,
 count(DISTINCT op) FILTER (WHERE src='ssh' AND op LIKE 'invalid:%') AS sshInvalid,
 sum(kind='drop') AS fw, sum(src='edge') AS edgeHits
 FROM e WHERE ts>=? '''
STATS=TOTALS+"AND src!='proof' GROUP BY ip"


def evaluate(r):
    # 展示和后台自动复核共用同一套阈值；不同之处仅为证据来源。
    reasons=[]; rank=0
    # SSH 的三个阈值属于同一类证据，不能因一条日志同时命中两项而叠加分数。
    if r['sshRoot']>=3:
        reasons.append(f"SSH root 失败 {r['sshRoot']}")
    if r['sshInvalid']>=3:
        reasons.append(f"SSH 无效用户名 {r['sshInvalid']} 个")
    if reasons:
        rank=2
    elif r['ssh']>=3:
        reasons.append(f"SSH 失败 {r['ssh']}")
        rank=2 if r['ssh']>=5 else 1
    for key,low,high,label in [('failed',10,50,'登录异常'),('admin',15,100,'管理探测'),
        ('regs',3,6,'集中注册'),('keys',5,15,'批量建钥'),('probes',5,30,'敏感路径'),
        ('missing',80,500,'大量 404'),('fw',15,80,'防火墙拦截')]:
        n=r[key]
        if n>=low:
            reasons.append(f'{label} {n}');rank+=2 if n>=high else 1
    if r['sites']>=5 and r['missing']>=25:
        reasons.append(f"跨站访问 {r['sites']}");rank+=1
    return dict(r,risk=min(2,rank),reasons=reasons,rank=rank)


def summary(db,window):
    cutoff=int(time.time())-WINDOWS[window]
    return [evaluate(dict(r)) for r in db.execute(STATS,(cutoff,))]


def detail(db,window,ip):
    try:
        ip=str(ipaddress.IPv4Address(ip))
    except ValueError:
        raise Rejected('无效的 IPv4 地址') from None
    ts=int(time.time())-WINDOWS[window]
    def rows(sql):
        return [dict(r) for r in db.execute(sql,(ip,ts))]
    stats=rows(STATS.replace('ts>=?', 'ip=? AND ts>=?'))
    return dict(info=evaluate(stats[0]) if stats else None,
        top=rows("SELECT site, count(*) AS n FROM e WHERE ip=? AND ts>=? AND src='web' GROUP BY site ORDER BY n DESC LIMIT 8"),
        recent=rows("""SELECT ts,src,site,kind,code,
            CASE WHEN src='ssh' AND op LIKE 'invalid:%' THEN 'invalid' ELSE op END AS op
            FROM e WHERE ip=? AND ts>=? AND src!='proof' ORDER BY ts DESC,rowid DESC LIMIT 45"""))


if __name__=='__main__':
    os.umask(0o077)
    db=dbopen();setup(db);print(scan(db));db.close()
