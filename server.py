"""根进程不监听 HTTP。降权子进程只提供固定页面并代转短 JSON 请求。"""
import base64
import binascii
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
import events
import automatic
import origins
from geo import GeoLocator
from webauth import WebAuth, DOMAIN, TTL, Throttled
import firewall as fw

BASE=Path(__file__).resolve().parent
HOST='127.0.0.1'
PORT=18763
AUTHORITY=HOST+':'+str(PORT)
COOKIE='__Host-ipwatch'
PUBLIC_ORIGIN='https://'+DOMAIN
SYNC={'updated':0,'errors':0,'sources':[]}


def source_status(ip, index, protects, holds):
    # 列表和详情使用同样的状态判定；不要用历史操作推断当前是否封禁。
    return dict(block=index.get(ip), protected=ip in protects or bool(ip and origins.is_proxy(ip)),
                cooldown=holds.get(ip), local=ip==origins.PUBLIC_IP)


def policy_snapshot(client):
    blocked,history=fw.status()
    config,holds=fw.auto_snapshot()
    return {r['ip']:r for r in blocked},fw.protected().union(client),holds,config,history


class Broker:
    def __init__(self):
        modulus=base64.b64decode((BASE/'device.pub').read_text().strip(),validate=True)
        self.device=rsa.RSAPublicNumbers(65537,int.from_bytes(modulus,'big')).public_key()
        self.pending={};self.tickets={};self.sessions={};self.cache={}
        self.auth=WebAuth(fw.ROOT)
        self.geo=GeoLocator(BASE/'dbip-city-lite.mmdb')
        self.db=events.dbopen()
        events.setup(self.db)

    def request(self,route,body,token,public=False,client=('desktop','local')):
        now=time.monotonic()
        for store in (self.pending,self.tickets,self.sessions):
            for k,v in list(store.items()):
                if v<now:
                    store.pop(k,None)
        self.auth.expire()
        if public:
            if route in ('challenge','ticket','login'):
                raise PermissionError
            if route=='webinfo':
                return {'ready':self.auth.ready(),'logged':token in self.auth.sessions}
            if route=='signin':
                self.auth.signin(body,client)
                self.auth.sessions.pop(token,None)
                return self.auth.new_session()
        if route in ('enroll','confirm'):
            if not public and token not in self.sessions:
                raise PermissionError
            if route=='enroll':
                return self.auth.begin(body,client,desktop=not public)
            self.auth.confirm(body,client,desktop=not public)
            return self.auth.new_session() if public else {'ok':True}
        if route=='challenge':
            if len(self.pending)>32:
                raise fw.Rejected('请稍后再试')
            nonce=secrets.token_hex(32)
            self.pending[nonce]=now+45
            return {'nonce':nonce}
        if route=='ticket':
            nonce=body.get('nonce')
            if not self.pending.pop(nonce,None):
                raise PermissionError
            try:
                self.device.verify(base64.b64decode(body['signature'],validate=True),
                    ('IPWatch:us:v1:'+nonce).encode(),padding.PKCS1v15(),hashes.SHA256())
            except (ValueError,KeyError,InvalidSignature,binascii.Error):
                raise PermissionError from None
            ticket=secrets.token_urlsafe(32)
            self.tickets[ticket]=now+60
            return {'ticket':ticket}
        if route=='login':
            if not self.tickets.pop(body.get('ticket'),None):
                raise PermissionError
            self.auth.log('desktop',client,True)
            key=secrets.token_urlsafe(32);self.sessions[key]=now+TTL
            return {'session':key}
        sessions=self.auth.sessions if public else self.sessions
        if token not in sessions:
            raise PermissionError
        if route=='logout':
            sessions.pop(token,None)
            self.auth.log('logout',client,True)
            return {'ok':True}
        window=body.get('window','24h')
        if window not in events.WINDOWS:
            raise fw.Rejected('时间范围无效')
        if route=='state':
            return dict(self.state(window,body,client),ready=self.auth.ready())
        if not public:
            self.sessions[token]=now+TTL
        if route=='automatic':
            if type(body.get('revision')) is not int:
                raise fw.Rejected('请先刷新自动封禁设置')
            return fw.set_auto(body.get('enabled'),body['revision'])
        if route=='logins':
            audit=self.auth.audit()
            for row in audit['rows']:
                row['geo']=self.geo.lookup(row['source'])
                row['peerGeo']=self.geo.lookup(row['peer'])
            return audit
        if route=='detail':
            ip=body.get('ip','')
            if not isinstance(ip,str):
                raise fw.Rejected('无效的 IPv4 地址')
            detail=events.detail(self.db,window,ip)
            index,protects,holds,_,_=policy_snapshot(client)
            return dict(detail,geo=self.geo.lookup(ip),policy=source_status(ip,index,protects,holds))
        if route in ('ban','unban'):
            ip=body.get('ip','')
            if not ip or ip!=body.get('confirm'):
                raise fw.Rejected('请再次核对 IP')
            if route=='ban' and ip in client:
                raise fw.Rejected('当前管理连接地址受到保护')
            return fw.change(route,ip,body.get('note','').strip())
        raise fw.Rejected('无此操作')

    def state(self,window,p,client):
        view=p.get('view','risk'); q=p.get('q','').strip()
        if view not in ('risk','all','blocks','audit'):
            raise fw.Rejected('列表无效')
        if not isinstance(p.get('unblocked',False),bool) or not isinstance(p.get('high',False),bool):
            raise fw.Rejected('筛选条件无效')
        if q:
            parts=q.removesuffix('.').split('.')
            if q.count('.')>3 or any(not re.fullmatch(r'0|[1-9][0-9]{0,2}',v) or int(v)>255 for v in parts):
                raise fw.Rejected('请输入有效的 IPv4 或地址前缀')
        page=max(1,int(p.get('page',1)))
        # 只在同一轮采集内复用汇总，避免同步时间前进而列表还是上一轮。
        snapshot=SYNC
        stamp=time.monotonic(); cached=self.cache.get(window)
        if not cached or cached[0] is not snapshot or stamp-cached[1]>=24:
            rows=events.summary(self.db,window)
            totals=dict(web=sum(r['web'] for r in rows),ips=len(rows),risk=sum(r['risk']>0 for r in rows),
                        high=sum(r['risk']==2 for r in rows))
            self.cache[window]=(snapshot,stamp,rows,totals)
        else:
            rows,totals=cached[2:]
        index,protects,holds,config,history=policy_snapshot(client)
        blocked=index.values()
        metrics=dict(totals,blocks=len(index),hits=sum(r['hits'] or 0 for r in blocked),
                     drift=sum(r['hits'] is None or not r['edge'] for r in blocked))
        def matches(r):
            return not q or (r['ip']==q if q.count('.')==3 and not q.endswith('.') else r['ip'].startswith(q))
        if view=='blocks':
            byip={r['ip']:r for r in rows}
            found=[byip.get(b['ip'],{'ip':b['ip'],'risk':0,'reasons':[]}) for b in blocked if matches(b)]
        elif view=='audit':
            found=[r for r in history if matches(r)]
        else:
            found=[r for r in rows if matches(r) and (view=='all' or r['risk'])
                   and (not p.get('high') or r['risk']==2)
                   and (not p.get('unblocked') or r['ip'] not in index)]
            sort=p.get('sort','rank')
            if sort not in ('rank','web','last','failed','admin','keys','ssh'):
                raise fw.Rejected('排序无效')
            found.sort(key=lambda r:(r[sort],r['failed']+r['admin'],r['web'],r['last'],r['ip']),reverse=True)
        count=len(found);pages=max(1,(count+14)//15);page=min(page,pages)
        # 仅查询筛选后本页的 IP，不修改共享汇总或将地名写进策略。
        data=[dict(r,geo=self.geo.lookup(r['ip']) if r['ip'] else None,
                   **source_status(r['ip'],index,protects,holds)) for r in found[(page-1)*15:page*15]]
        return dict(rows=data,total=count,pages=pages,page=page,metrics=metrics,sync=snapshot,automatic=config)


def sync_loop():
    global SYNC
    db=events.dbopen();tick=0
    while True:
        try:
            if tick%4==0:
                fw.restore()
            status=events.scan(db)
            if not status['errors']:
                try:
                    status['banned']=automatic.sweep(db)
                except Exception as exc:
                    status['autoError']=True
                    print('自动封禁复核失败',type(exc).__name__,flush=True)
            SYNC=status
        except Exception as exc:
            SYNC=dict(SYNC,errors=1)
            print('同步异常',type(exc).__name__,flush=True)
        tick+=1;time.sleep(15)


def dispatch(channel):
    broker=Broker()
    threading.Thread(target=sync_loop,daemon=True).start()
    io=channel.makefile('rwb')
    while True:
        line=io.readline(16385)
        if not line or len(line)>16384:
            raise RuntimeError('Web 子进程已断开')
        try:
            route,body,token,public,client=json.loads(line)
            if not isinstance(route,str) or not isinstance(body,dict) or not isinstance(token,str):
                raise fw.Rejected('请求不正确')
            if not isinstance(public,bool) or not isinstance(client,list) or len(client)!=2:
                raise fw.Rejected('缺少连接信息')
            if public:
                client=tuple(str(ipaddress.ip_address(x)) for x in client)
            else:
                client=('desktop','local')
            response=(200,broker.request(route,body,token,public,client))
        except PermissionError:
            response=(401,{'error':'请重新登录'})
        except Throttled as exc:
            response=(429,{'error':str(exc)})
        except fw.Rejected as exc:
            response=(400,{'error':str(exc)})
        except (TypeError,ValueError,KeyError,AttributeError):
            response=(400,{'error':'参数格式错误'})
        except Exception as exc:
            print('请求处理失败',type(exc).__name__,flush=True)
            response=(503,{'error':'暂时无法完成请求，请刷新核对服务器状态'})
        io.write((json.dumps(response,ensure_ascii=False)+'\n').encode());io.flush()


def web(channel):
    user=pwd.getpwnam('nobody')
    os.setgroups([]);os.setgid(user.pw_gid);os.setuid(user.pw_uid)
    if os.geteuid()==0:
        raise RuntimeError('Web 降权失败')
    io=channel.makefile('rwb');lock=threading.Lock()
    files={p:(mime,(BASE/f).read_bytes()) for p,mime,f in [
        ('/','text/html','index.html'),('/style.css','text/css','style.css'),
        ('/theme.js','text/javascript','theme.js'),('/app.js','text/javascript','app.js')]}
    icon=b''.join((BASE/'favicon.ico.b64').read_bytes().split())
    files['/favicon.ico']=('image/x-icon',base64.b64decode(icon,validate=True))
    class Handler(BaseHTTPRequestHandler):
        server_version='IPWatch'
        sys_version=''
        def log_message(self,*args):
            pass
        def setup(self):
            self.request.settimeout(12);super().setup()
        def reply(self,status=404,content=b'',mime='application/json',cookie=None):
            self.send_response(status)
            if cookie is not None:
                age=TTL if cookie else 0
                self.send_header('Set-Cookie',f'{COOKIE}={cookie}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Strict')
            if status==429:
                self.send_header('Retry-After','300')
            if mime.startswith('text/') or mime=='application/json':
                mime+='; charset=utf-8'
            self.send_header('Content-Type',mime)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(content)))
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Referrer-Policy','same-origin')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            self.end_headers();self.wfile.write(content)
        def do_GET(self):
            path=self.path.partition('?')[0]
            if self.headers.get('Host') not in (AUTHORITY,DOMAIN) or path not in files:
                return self.reply()
            mime,content=files[path];self.reply(200,content,mime)
        def do_POST(self):
            host=self.headers.get('Host')
            public=host==DOMAIN
            if public:
                if self.headers.get('X-Forwarded-Proto')!='https' or self.headers.get('Origin')!=PUBLIC_ORIGIN:
                    return self.reply(403)
            elif host!=AUTHORITY or self.headers.get('Origin','http://'+AUTHORITY)!='http://'+AUTHORITY:
                return self.reply(403)
            if (len(self.headers.get_all('Host',[]))!=1 or len(self.headers.get_all('Origin',[]))>1
                or self.headers.get('X-IPWatch')!='1' or self.headers.get_content_type()!='application/json'
                or self.headers.get('Transfer-Encoding') or not re.fullmatch('/api/[a-z]{3,12}',self.path)):
                return self.reply(403)
            try:
                n=int(self.headers.get('Content-Length','0'))
                if not 0<n<=3000:
                    return self.reply(413)
                b=json.loads(self.rfile.read(n))
                route=self.path[5:]
                if public:
                    peer=self.headers.get('X-IPWatch-Peer','')
                    client=[self.headers.get('X-Real-IP',peer),peer]
                    values=[c.strip().partition('=')[2] for c in self.headers.get('Cookie','').split(';')
                            if c.strip().startswith(COOKIE+'=')]
                    key=values[0] if len(values)==1 and re.fullmatch(r'[\w-]{43}',values[0]) else ''
                else:
                    key=self.headers.get('Authorization','').removeprefix('Bearer ')
                    client=['desktop','local']
                msg=json.dumps((route,b,key,public,client),ensure_ascii=True).encode()+b'\n'
                if len(msg)>14000:
                    return self.reply(413)
            except (ValueError,RecursionError):
                return self.reply(400)
            with lock:
                io.write(msg);io.flush();line=io.readline(512000)
            status,data=json.loads(line)
            cookie=None
            if public and status==200 and route in ('signin','confirm'):
                cookie=data.pop('session')
                data['ok']=True
            elif public and (status==401 or route=='logout'):
                cookie=''
            self.reply(status,json.dumps(data,ensure_ascii=False).encode(),cookie=cookie)
    ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()


if __name__=='__main__':
    os.umask(0o077)
    parent,child=socket.socketpair()
    if os.fork()==0:
        parent.close();web(child)
    else:
        child.close();dispatch(parent)
