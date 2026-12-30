"""只在没有外网接口的网络命名空间中测试，所有数据库和站点标记进入临时目录。"""
import json
from pathlib import Path
import os
import socket
import tempfile
import time
from unittest.mock import patch

import automatic
import events
import firewall as fw
import origins
import server


def ssh_cases(path,db,start,tick):
    # 所有样本只写临时日志，绝不连接 SSH 服务。
    root,users,probes,ok,old,legacy=['23.45.67.'+str(i) for i in range(11,17)]
    log=path/'auth.log'
    def record(ip,pid,msg,offset=20):
        stamp=time.strftime('%b %d %H:%M:%S',time.gmtime(start+offset))
        tail='' if msg.startswith('Invalid user ') else ' ssh2'
        if msg.startswith('Accepted publickey'):
            tail+=': ED25519 SHA256:fixture'
        return f'{stamp} host sshd[{pid}]: {msg} from {ip} port {32000+pid}{tail}\n'.encode()
    def feed(*lines):
        with log.open('ab') as f:
            f.writelines(lines)
        events.ingest(db,log,'ssh','AUTH',start+30)
        assert events.ingest(db,log,'ssh','AUTH',start+30)==0
    def detail(ip):
        return events.detail(db,'24h',ip)
    pwd='Failed password for '
    fail=pwd+'invalid user '
    hint='Invalid user '
    root1=record(root,1,pwd+'root')
    feed(root1,root1,record(root,2,pwd+'root'),
         record(users,3,hint+'fixture-one'),record(users,3,fail+'fixture-one'),
         record(users,4,hint+'fixture-two'),record(users,4,fail+'fixture-two'),
         record(probes,5,hint+'fixture-one'),record(probes,6,hint+'fixture-two'),
         record(ok,7,'Accepted publickey for fixture-admin'),
         *(record(ok,i,pwd+'root') for i in range(8,12)),
         *(record(old,i,pwd+'root',-86500) for i in range(12,15)),
         record(old,15,pwd+'root'))
    with db:
        db.executemany('INSERT INTO e VALUES(?,?,?,?,?,?,?,?)',[(start+20,legacy,'ssh','AUTH','sshfail',0,'',None)]*6)
    assert detail(root)['info']['ssh']==detail(root)['info']['sshRoot']==2
    assert detail(users)['info']['ssh']==detail(users)['info']['sshInvalid']==2
    assert detail(probes)['info']['ssh']==0 and detail(probes)['info']['sshInvalid']==2
    assert detail(ok)['info']['sshok']==1 and detail(old)['info']['sshRoot']==1
    assert tick(21)==0 and not fw.present(legacy)
    # 轮转时即使旧文件大小未变，也要迁移游标，不能重导历史事件。
    rotated=path/'auth.log.1'
    log.rename(rotated)
    assert events.ingest(db,rotated,'ssh','AUTH',start+21)==0
    events.ssh_tag_key.cache_clear()
    feed(record(root,16,pwd+'root',22),record(users,17,fail+'fixture-one',22),
         record(probes,18,hint+'fixture-one',22))
    assert events.ingest(db,rotated,'ssh','AUTH',start+23)==0
    assert detail(users)['info']['risk']==1 and detail(users)['info']['sshInvalid']==2
    assert tick(23)==1 and fw.present(root) and fw.marker(root).is_file()
    assert not fw.present(users) and not fw.present(probes) and not fw.present(ok)
    feed(record(users,19,fail+'fixture-three',24),record(probes,20,hint+'fixture-three',24))
    assert tick(25)==2 and tick(26)==0 and fw.present(users) and fw.present(probes)
    assert detail(probes)['info']['ssh']==0 and detail(probes)['info']['sshInvalid']==3
    info=detail(users)['info']
    assert info['ssh']==4 and info['sshInvalid']==3 and info['rank']==2
    notes={r['ip']:r['note'] for r in fw.status()[0]}
    assert 'root' in notes[root] and '无效用户名' in notes[users]
    response=json.dumps([detail(users),detail(probes),detail(ok)])
    assert 'fixture-' not in response and 'invalid:' not in response
    assert not db.execute("SELECT 1 FROM e WHERE op LIKE '%fixture-%'").fetchone()
    assert (fw.ROOT/'ssh-tags.key').stat().st_mode & 0o777==0o600
    assert not events.parse(record(root,21,pwd+'root').replace(b'sshd[',b'other['),'ssh','AUTH')
    assert events.parse(record(users,22,fail+'name from 23.45.67.20 port 22 ssh2'),'ssh','AUTH')[1]==users
    print('PASS: root 第 3 次、不同无效用户名第 3 个（含纯探测）、重叠信号不叠加、重复及轮转去重')
    print('PASS: 公钥登录保护、过期及旧版事件不触发、匿名标签重启稳定且不返回前端')


def exercise(path):
    fw.ROOT=events.ROOT=path/'state'
    fw.ROOT.mkdir();(path/'ipwatch-edge').mkdir()
    os.environ['SSH_CONNECTION']='23.45.67.24 33000 10.0.0.1 22'
    fw.init([])
    b=server.Broker()
    b.sessions['fixture']=time.monotonic()+60
    db=b.db
    start=int(time.time())
    target='23.45.67.21'
    behind='23.45.67.22'
    def add(ip,n,src='ssh',kind='sshfail',code=0,at=None):
        op='password' if kind=='sshfail' else ''
        with db:
            db.executemany('INSERT INTO e VALUES(?,?,?,?,?,?,?,?)',
              [(at or start+2,ip,src,'api.example.com',kind,code,op,None)]*n)
    def denied(fn):
        try:
            fn()
        except (fw.Rejected,PermissionError):
            return
        raise AssertionError('unexpected success')
    def switch(on,rev):
        return b.request('automatic',dict(enabled=on,revision=rev),'fixture')
    def tick(t=3):
        with patch('time.time',return_value=start+t):
            return automatic.sweep(db)
    denied(lambda:b.request('automatic',dict(enabled=True,revision=0),''))
    assert not fw.auto_snapshot()[0]['enabled']
    add(target,2)
    assert events.detail(db,'24h',target)['info']['risk']==0
    add(target,1)
    assert events.detail(db,'24h',target)['info']['risk']==1
    add(target,1)
    assert tick()==0
    with patch('time.time',return_value=start):
        rev=switch(True,0)['rev']
    denied(lambda:switch(False,0))
    add('23.45.67.23',45,at=start-10)
    add('23.45.67.24',55)
    add(origins.PUBLIC_IP,53)
    add('104.16.1.2',65)
    add('23.45.67.25',30);add('23.45.67.25',1,'ssh','sshok')
    add('23.45.67.26',150,'fw','drop')
    assert tick()==0 and not fw.counters()
    print('PASS: 未授权开关、历史名单、未达阈值、管理/本机/代理、成功 SSH、单纯 UFW 均不误封')
    add(target,1)
    assert tick()==1 and fw.present(target) and fw.marker(target).is_file()
    assert tick()==0
    assert fw.auto_snapshot()[0]['count']==1
    fw.restore();assert fw.present(target)
    assert fw.status()[0][0]['automatic']
    with patch('time.time',return_value=start+4):
        fw.change('unban',target,'test')
    add(target,21,at=start+5)
    assert tick(6)==0 and not fw.present(target) and not fw.marker(target).exists()
    print('PASS: SSH 失败 3 次关注、5 次内核和站点双层封禁、幂等、重启恢复、手动解封保护')
    # 应用层高风险而缺少可信入口时仅提示。Cloudflare 来源须同时核验对端和真实客户端。
    add(behind,20,'app','login',401);add(behind,47,'app','admin',403)
    assert tick(7)==0
    def proof(peer,header,kind='login',code=401,blocked=0):
        line=f'{start+8}.000 {behind} {peer} {header} api.example.com {code} {kind} {blocked}'
        return events.parse(line.encode(),'proof','Nginx')
    assert not proof('23.45.67.26',behind)
    assert not proof('104.16.1.2','-')
    assert not proof('104.16.1.2',behind,blocked=1)
    assert proof(behind,'-')
    with db:
        db.executemany('INSERT INTO e VALUES(?,?,?,?,?,?,?,?)', [proof('104.16.1.2',behind)]*20 +
                       [proof('104.16.1.2',behind,'admin',403)]*47)
    info=events.detail(db,'24h',behind)['info']
    assert info['app']==67 and info['failed']==20 and info['admin']==47
    assert tick(9)==1 and fw.present(behind)
    print('PASS: 代理头不可单独触发，可信双信号封禁且前台数量不重复')
    with patch('time.time',return_value=start+10):
        off=switch(False,rev)
    assert not off['enabled'] and fw.present(behind)
    assert not fw.change('ban','23.45.67.23','test',auto_revision=rev)['ok']
    add('23.45.67.23',1,at=start+11)
    assert tick(12)==0
    with patch('time.time',return_value=start+13):
        switch(True,off['rev'])
    assert tick(14)==0
    add('23.45.67.23',1,at=start+15)
    with patch('firewall.AUTO_LIMIT',2):
        assert tick(16)==0
    assert tick(17)==1
    assert sum(i['op']=='autoban' for i in fw.status()[1])==3
    print('PASS: 暂停不解封、并发旧任务失效、限速及操作记录')
    ssh_cases(path,db,start,tick)
    db.close();b.auth.db.close()


if __name__=='__main__':
    if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or socket.if_nameindex()!=[(1,'lo')]:
        raise SystemExit('请使用 unshare --net 在独立回环网络运行')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='ipwatch-autotest-') as d:
        exercise(Path(d))
