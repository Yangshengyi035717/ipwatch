"""必须通过 unshare --net 启动。使用私有策略、日志和临时设备，绝不改动线上规则。"""
import base64
import json
import os
from pathlib import Path
import tempfile
import time
from datetime import datetime, timezone
from unittest.mock import patch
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
    blocked=call('state',key,view='blocks')
    assert blocked['metrics']['blocks']==1
    detail=call('detail',key,ip=target)
    assert detail['geo']==blocked['rows'][0]['geo']==b.geo.lookup(target)
    policy=detail['policy']
    assert policy['block']['ip']==target and policy['block']['edge']
    assert call('detail',key,ip=server.origins.PUBLIC_IP)['policy']['protected']
    assert not call('unban',key,ip=target,confirm=target)['blocked']
    policy=call('detail',key,ip=target)['policy']
    assert policy['block'] is None and policy['cooldown']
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
    # 同一窗口的新采集不能继续返回此前缓存的空列表。
    server.SYNC=dict(server.SYNC,updated=now)
    assert call('state',key,view='all',q=target)['metrics']['web']==82
    # 仅在一小时窗口测试分页，先把上一段的合成流量移到窗口以外。
    with b.db:
        b.db.execute('UPDATE e SET ts=? WHERE ip=?',(now-7200,target))
        for i in range(1,20):
            b.db.executemany('INSERT INTO e VALUES(?,?,?,?,?,?,?,?)',
                [(now,'23.45.67.'+str(i),'ssh','AUTH','sshfail',0,'password',None)]*i)
    server.SYNC=dict(server.SYNC,updated=now+1)
    filters=dict(view='all',window='1h',q='23.45.67.',sort='ssh',unblocked=True)
    initial=call('state',key,**filters)['total']
    assert initial==19
    addr='23.45.67.19'
    call('ban',key,ip=addr,confirm=addr)
    with patch.object(b.geo,'lookup',wraps=b.geo.lookup) as lookup:
        first=call('state',key,**filters)
        assert lookup.call_count==15
        last=call('state',key,page=99,**filters)
        assert [c.args[0] for c in lookup.call_args_list]==[r['ip'] for r in first['rows']+last['rows']]
    assert first['rows'][0]['geo']==call('detail',key,ip=first['rows'][0]['ip'])['geo']
    print('PASS: 归属地仅查询本页、列表与来源详情一致')
    assert first['total']==initial-1 and first['rows'][0]['ssh']==18 and first['metrics']['blocks']==1
    assert last['page']==2 and len(last['rows'])==initial-16 and last['rows'][-1]['ssh']==1
    remaining=[r['ip'] for r in first['rows']+last['rows']]
    assert len(set(remaining))==initial-1 and addr not in remaining
    assert remaining[:18]==['23.45.67.'+str(i) for i in range(18,0,-1)]
    assert call('state',key,high=True,**filters)['total']==14
    assert call('state',key,view='all',q='23.45.67.1')['total']==1
    assert call('state',key,view='blocks',unblocked=True)['total']==1
    for invalid in ['256.1','1..2','01.2','1.2.3.4.','a.b']:
        rejected(lambda:call('state',key,q=invalid))
    rejected(lambda:call('state',key,unblocked='false'))
    call('unban',key,ip=addr,confirm=addr)
    assert call('state',key,**filters)['rows'][0]['ip']==addr
    print('PASS: 更新后缓存失效、封禁状态复核、前缀与精确查询、SSH 排序及未封禁跨页筛选')
    call('logout',key);rejected(lambda:call('state',key));b.db.close()
    print('PASS: 增量、去重、登录解析、查询脱敏与退出失效')


if __name__=='__main__':
    import socket
    if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or socket.if_nameindex()!=[(1,'lo')]:
        raise SystemExit('只允许在独立且只有回环网卡的网络命名空间中测试')
    with tempfile.TemporaryDirectory(prefix='ipwatch-qa-') as d:
        test(d)
