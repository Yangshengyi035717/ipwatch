"""隔离网络下验证网页开通、两因素登录、退出和速率限制，不使用生产账户。"""
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import tempfile
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.totp import TOTP
import events
import firewall as fw
import server
import webauth


def exercise(path):
    fw.ROOT=events.ROOT=path/'data'
    fw.ROOT.mkdir();(path/'ipwatch-edge').mkdir()
    os.environ['SSH_CONNECTION']='192.0.2.20 12345 10.0.0.2 22'
    fw.init([])
    auth=webauth.WebAuth(fw.ROOT)
    grant=auth.issue();auth.db.close()
    parent,child=socket.socketpair()
    processes=[]
    pid=os.fork()
    if not pid:
        parent.close();server.web(child);os._exit(0)
    processes.append(pid)
    pid=os.fork()
    if not pid:
        child.close();server.sync_loop=lambda: None
        server.dispatch(parent);os._exit(0)
    processes.append(pid);parent.close();child.close()
    cookie=''
    def call(route,body=None,expect=200,origin=server.PUBLIC_ORIGIN,save_cookie=False):
        nonlocal cookie
        con=http.client.HTTPConnection(server.HOST,server.PORT,timeout=12)
        headers={'Host':webauth.DOMAIN,'Origin':origin,'X-IPWatch':'1','Content-Type':'application/json',
                 'X-Forwarded-Proto':'https','X-IPWatch-Peer':'192.0.2.50','X-Real-IP':'192.0.2.51'}
        if cookie:
            headers['Cookie']=cookie
        con.request('POST','/api/'+route,json.dumps(body or {}),headers)
        res=con.getresponse();raw=res.read();con.close()
        assert res.status==expect,(route,res.status,expect)
        out=json.loads(raw) if raw else {}
        if save_cookie:
            header=res.getheader('Set-Cookie','')
            assert all(x in header for x in ['__Host-ipwatch=', 'Secure','HttpOnly','SameSite=Strict','Path=/'])
            assert 'session' not in out
            cookie=header.split(';')[0]
        return out
    try:
        for _ in range(80):
            try:
                if call('webinfo')=={'ready':False,'logged':False}:
                    break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError('隔离服务启动失败')
        for resource in ('/favicon.ico','/favicon.ico?v=2.7','/theme.js?v=2.7','/style.css?v=2.7','/app.js?v=2.7','/'):
            con=http.client.HTTPConnection(server.HOST,server.PORT,timeout=12)
            con.request('GET',resource,headers={'Host':webauth.DOMAIN})
            res=con.getresponse();raw=res.read();con.close()
            assert res.status==200,resource
            if resource.startswith('/favicon.ico'):
                assert res.getheader('Content-Type')=='image/x-icon'
                assert raw[:6]==b'\0\0\1\0\5\0' and [raw[6+i*16] for i in range(5)]==[16,24,32,48,64]
            else:
                name=resource.split('?')[0].lstrip('/') or 'index.html'
                mime={'app.js':'text/javascript','theme.js':'text/javascript','style.css':'text/css','index.html':'text/html'}[name]
                assert res.getheader('Content-Type')==mime+'; charset=utf-8'
                assert raw==(server.BASE/name).read_bytes()
                if name=='index.html':
                    assert b'id="unblocked"' in raw and b'id="copyIp"' in raw and b'/app.js?v=2.7' in raw
                    assert b'IP Geolocation by DB-IP' in raw
                    assert raw.count(b'data-palette-open')==2 and b'id="paletteDialog"' in raw
        con=http.client.HTTPConnection(server.HOST,server.PORT,timeout=12)
        con.request('GET','/dbip-city-lite.mmdb',headers={'Host':webauth.DOMAIN})
        assert con.getresponse().status==404
        con.close()
        print('PASS: 登录前可加载配色入口、主题脚本、样式和五档尺寸 ICO，离线库不可下载')
        call('webinfo',expect=403,origin='https://example.invalid')
        call('state',expect=401);call('challenge',expect=401);call('ban',expect=401)
        call('detail',dict(ip='192.0.2.51'),401);call('logins',expect=401)
        print('PASS: 跨域、桌面票据入口和未登录管理操作均拒绝')
        account=dict(account='tester',password=secrets.token_urlsafe(22))
        call('enroll',account,400)
        data=call('enroll',dict(account,grant=grant))
        assert data['qr'].startswith('data:image/png;base64,')
        call('enroll',dict(account,grant=grant),400)
        otp=TOTP(base64.b32decode(data['manual']),6,hashes.SHA1(),30)
        # 在前一有效时间步开通，再使用当前时间步验证重放保护。
        prev=otp.generate(int(time.time())-30).decode()
        try:
            call('confirm',dict(handle=data['handle'],code=prev),save_cookie=True)
        except AssertionError:
            prev=otp.generate(int(time.time())-30).decode()
            call('confirm',dict(handle=data['handle'],code=prev),save_cookie=True)
        assert call('webinfo')['logged']
        assert call('state',dict(unblocked=True,sort='ssh'))['metrics']['blocks']==0
        detail=call('detail',dict(ip='192.0.2.51'))
        assert detail['policy']['protected'] and detail['geo']['status']=='private'
        call('state',dict(q='999.'),400)
        call('enroll',account,400);call('logout');call('state',expect=401)
        print('PASS: 终端开通码单次使用、二维码、绑定、Cookie、禁止覆盖和退出')
        call('signin',dict(account,code=prev),400)
        nowcode=otp.generate(int(time.time())).decode()
        call('signin',dict(account,code=nowcode),save_cookie=True)
        logs=call('logins')['rows']
        assert logs[0]['kind']=='login' and logs[0]['ok']==1
        assert logs[0]['geo']['status']==logs[0]['peerGeo']['status']=='private'
        assert account['password'] not in json.dumps(logs)
        call('logout');call('signin',dict(account,code=nowcode),400)
        call('signin',dict(account,code='bad'),400)
        call('signin',dict(account,code=nowcode),429)
        print('PASS: 密码与 TOTP 登录、验证码防重放、脱敏登录记录和 429 限流')
    finally:
        for pid in reversed(processes):
            os.kill(pid,signal.SIGTERM);os.waitpid(pid,0)
    broker=server.Broker()
    assert broker.auth.ready()
    assert not broker.auth.sessions
    broker.auth.sessions['expired']=time.monotonic()-1
    broker.auth.expire();assert not broker.auth.sessions
    print('PASS: 管理员持久化且旧会话不随服务重启恢复')
    broker.auth.db.close();broker.db.close()


if __name__=='__main__':
    if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or socket.if_nameindex()!=[(1,'lo')]:
        raise SystemExit('只能在隔离网络里执行测试')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='ipwatch-check-') as folder:
        exercise(Path(folder))
