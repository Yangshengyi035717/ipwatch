"""必须通过 unshare --net 启动。使用私有策略、日志和临时设备，绝不改动线上规则。"""
import base64
import json
import os
from pathlib import Path
import tempfile
import time
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
import server
import firewall as fw
import events


def test(folder):
    fw.ROOT=events.ROOT=Path(folder)/'data'
    fw.ROOT.mkdir()
    (Path(folder)/'ipwatch-edge').mkdir()
    os.environ['SSH_CONNECTION']='203.0.113.10 33000 10.0.0.1 22'
    fw.init([])
    b=server.Broker()
    local=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    b.device=local.public_key()
    target='23.45.67.21'
    def call(name,session='',**kwargs):
        return b.request(name,kwargs,session)
    def rejected(f):
        try:
            f()
        except (fw.Rejected,PermissionError):
            return
        raise RuntimeError('拒绝校验未生效')
    rejected(lambda: call('ban',ip=target,confirm=target))
    nonce=call('challenge')['nonce']
    signature=base64.b64encode(local.sign(('IPWatch:us:v1:'+nonce).encode(),padding.PKCS1v15(),hashes.SHA256())).decode()
    t=call('ticket',nonce=nonce,signature=signature)['ticket']
    rejected(lambda: call('ticket',nonce=nonce,signature=signature))
    key=call('login',ticket=t)['session']
    rejected(lambda: call('login',ticket=t))
    print('PASS: 未认证操作、签名重放及重复登录票据均拒绝')
    for item in ['127.0.0.1','10.1.2.3','23.45.67.21/24','203.0.113.10','not-an-ip','::1']:
        rejected(lambda: call('ban',key,ip=item,confirm=item))
    rejected(lambda: call('unban',key,ip=target,confirm=target))
    rejected(lambda: call('ban',key,ip=target,confirm=''))
    print('PASS: 管理来源、网段、无关规则及错误确认均拒绝')
    assert call('ban',key,ip=target,confirm=target,note='隔离测试')['blocked']
    assert fw.present(target) and fw.counters().get(target)==0 and fw.marker(target).is_file()
    rejected(lambda: call('ban',key,ip=target,confirm=target))
    fw.enforce(target,False);fw.restore();fw.restore()
    assert fw.present(target)
    assert call('state',key,view='blocks')['metrics']['blocks']==1
    assert not call('unban',key,ip=target,confirm=target)['blocked']
    fw.restore();assert not fw.present(target) and not fw.marker(target).exists()
    history=[a['op'] for a in call('state',key,view='audit')['rows'] if a['result']=='ok']
    assert history==['unban','ban']
    print('PASS: 封禁、内核计数、持久恢复、解封、审计')
    now=int(time.time())
    web=Path(folder)/'synthetic.log'
    line=(target+' - - ['+datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z')+'] "GET /public?omit=sample HTTP/1.1" 404 0 "-" "-"\n').encode()
    web.write_bytes(line*81)
    for _ in range(2): events.ingest(b.db,web,'web','synthetic',now)
    assert b.db.execute('SELECT count(*) FROM e').fetchone()[0]==81
    with web.open('ab') as f: f.write(line)
    events.ingest(b.db,web,'web','synthetic',now)
    sample=json.dumps(dict(component='http.access',client_ip=target,status_code=401,method='POST',path='/api/v1/auth/login',completed_at='2026-12-30T09:08:58.635+0800',request_id='synthetic')).encode()
    item=events.parse(sample,'app','Sub2API');assert item[4]=='login' and item[5]==401
    detail=call('detail',key,ip=target)
    assert detail['info']['web']==82 and detail['info']['risk']==1 and 'omit' not in json.dumps(detail)
    call('logout',key);rejected(lambda:call('state',key));b.db.close()
    print('PASS: 增量、去重、登录解析、查询脱敏与退出失效')


if __name__=='__main__':
    import socket
    if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or socket.if_nameindex()!=[(1,'lo')]:
        raise SystemExit('只允许在独立且只有回环网卡的网络命名空间中测试')
    with tempfile.TemporaryDirectory(prefix='ipwatch-qa-') as d:
        test(d)
