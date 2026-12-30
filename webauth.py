"""网页管理员认证。初次设置必须由配对桌面会话或服务器终端授权。"""
import base64
import hashlib
import hmac
import io
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.totp import TOTP
import qrcode

from firewall import Rejected

DOMAIN = 'ip.example.com'
TTL = 1800


class Throttled(Rejected):
    pass


def derive(password, salt):
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=32768, r=8, p=3,
                          maxmem=64*1024*1024, dklen=32)


def otp_step(seed, code, now, previous=-1):
    if not re.fullmatch('[0-9]{6}', code):
        return None
    generator = TOTP(seed, 6, hashes.SHA1(), 30)
    for step in (now//30, now//30-1, now//30+1):
        if step > previous and hmac.compare_digest(generator.generate(step*30), code.encode()):
            return step
    return None


def enrollment_image(account, seed):
    manual = base64.b32encode(seed).decode().rstrip('=')
    uri = 'otpauth://totp/IPWatch:'+account+'?'+urlencode({
        'secret': manual, 'issuer': 'IPWatch', 'algorithm': 'SHA1', 'digits': 6, 'period': 30})
    image = io.BytesIO()
    qrcode.make(uri, box_size=5, border=4).save(image, format='PNG')
    return manual, 'data:image/png;base64,'+base64.b64encode(image.getvalue()).decode()


def field(body, name, limit):
    val = body.get(name, '')
    if not isinstance(val, str) or len(val)>limit:
        raise Rejected('输入格式不正确')
    val.encode('utf-8')
    return val


class WebAuth:
    def __init__(self, root):
        self.db = sqlite3.connect(Path(root)/'web.db', timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS admin(single INTEGER PRIMARY KEY CHECK(single=1),
                account TEXT NOT NULL, salt BLOB NOT NULL, verifier BLOB NOT NULL,
                seed BLOB NOT NULL, last_step INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS grants(single INTEGER PRIMARY KEY CHECK(single=1),
                digest BLOB NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS access(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
                kind TEXT, source TEXT, peer TEXT, ok INTEGER);
        ''')
        self.draft = None
        self.sessions = {}

    def ready(self):
        return self.db.execute('SELECT 1 FROM admin').fetchone() is not None

    def log(self, kind, client, ok):
        with self.db:
            self.db.execute('INSERT INTO access(ts,kind,source,peer,ok) VALUES (?,?,?,?,?)',
                            (int(time.time()), kind, *client, int(ok)))
            self.db.execute('DELETE FROM access WHERE id <= (SELECT max(id)-1000 FROM access)')

    def audit(self):
        return {'rows': [dict(row) for row in self.db.execute(
            'SELECT ts,kind,source,peer,ok FROM access ORDER BY id DESC LIMIT 100')]}

    def check_rate(self, client):
        # 转发地址仅作为日志线索，另对实际对端和全站设上限。
        row = self.db.execute('''SELECT count(*),sum(source=?),sum(peer=?) FROM access
            WHERE ts>? AND ok=0 AND kind IN ('login','setup','verify')''',
            (*client, int(time.time())-300)).fetchone()
        if row[0]>=30 or (row[1] or 0)>=5 or (row[2] or 0)>=15:
            raise Throttled('失败次数过多，请 5 分钟后再试')

    def expire(self):
        now = time.monotonic()
        if self.draft and now>=self.draft['expires']:
            self.draft = None
        self.sessions = {k:v for k,v in self.sessions.items() if v>now}

    def issue(self):
        # 只能在服务器本地终端调用，不提供公网发码接口。
        if self.ready():
            raise Rejected('已有管理员，不能重新初始化')
        grant = secrets.token_urlsafe(24)
        with self.db:
            self.db.execute('INSERT OR REPLACE INTO grants VALUES(1,?,?)',
                (hashlib.sha256(grant.encode()).digest(), int(time.time())+600))
        return grant

    def begin(self, body, client, desktop=False):
        if self.ready():
            raise Rejected('已完成初始设置，请直接登录')
        if not desktop:
            self.check_rate(client)
        account = field(body,'account',32).strip()
        password = field(body,'password',128)
        if not re.fullmatch(r'[a-zA-Z0-9_.-]{3,32}',account):
            raise Rejected('管理员名称需为 3–32 位字母、数字、点、下划线或短横线')
        if len(password)<12 or not password.strip() or password.casefold()==account.casefold():
            raise Rejected('请使用 12–128 位独立密码')
        if not desktop:
            grant = field(body,'grant',100).strip()
            digest = hashlib.sha256(grant.encode()).digest()
            with self.db:
                used = self.db.execute('DELETE FROM grants WHERE single=1 AND digest=? AND expires>?',
                                       (digest, int(time.time()))).rowcount
            if not used:
                self.log('setup',client,False)
                raise Rejected('一次性开通码无效或已过期，请重新获取')
        salt,seed = secrets.token_bytes(16),secrets.token_bytes(20)
        handle = secrets.token_urlsafe(32)
        manual,qr = enrollment_image(account,seed)
        self.draft = dict(handle=handle, account=account, salt=salt, verifier=derive(password,salt),
                          seed=seed, expires=time.monotonic()+300, desktop=desktop, tries=0)
        return {'handle':handle,'qr':qr,'manual':manual}

    def confirm(self, body, client, desktop=False):
        self.expire()
        if not desktop:
            self.check_rate(client)
        d=self.draft
        handle=field(body,'handle',64)
        if (not d or self.ready() or d['desktop']!=desktop or
                not hmac.compare_digest(d['handle'].encode(),handle.encode())):
            if not desktop:
                self.log('verify',client,False)
            raise Rejected('本次设置已失效，请重新开始')
        step = otp_step(d['seed'],field(body,'code',6),int(time.time()))
        if step is None:
            d['tries']+=1
            if d['tries']>=5:
                self.draft=None
            self.log('verify',client,False)
            raise Rejected('动态验证码不正确，请检查手机时间并使用最新的验证码')
        with self.db:
            self.db.execute('INSERT INTO admin VALUES(1,?,?,?,?,?)',
                            (d['account'],d['salt'],d['verifier'],d['seed'],step))
            self.db.execute('DELETE FROM grants')
        self.draft=None
        self.log('setup',client,True)

    def signin(self, body, client):
        self.check_rate(client)
        row = self.db.execute('SELECT * FROM admin WHERE single=1').fetchone()
        account=field(body,'account',32).strip()
        password=field(body,'password',128)
        code=field(body,'code',6)
        if not row:
            raise Rejected('请先开通网页登录')
        valid=hmac.compare_digest(derive(password,row['salt']),row['verifier'])
        step=otp_step(row['seed'],code,int(time.time()),row['last_step'])
        if not valid or account!=row['account'] or step is None:
            self.log('login',client,False)
            raise Rejected('账号、密码或动态验证码不正确，请使用未用过的验证码')
        with self.db:
            changed=self.db.execute('UPDATE admin SET last_step=? WHERE single=1 AND last_step<?',
                                    (step,step)).rowcount
        if not changed:
            raise Rejected('请等待下一个动态验证码')
        self.log('login',client,True)

    def new_session(self):
        key=secrets.token_urlsafe(32)
        self.sessions[key]=time.monotonic()+TTL
        return {'session':key}


if __name__=='__main__':
    if sys.argv[1:]!=['setup'] or os.geteuid()!=0 or not sys.stdout.isatty():
        raise SystemExit('请在服务器的管理员交互终端运行本程序，参数为 setup。')
    os.umask(0o077)
    try:
        code=WebAuth('/var/lib/ipwatch').issue()
    except Rejected as exc:
        raise SystemExit(str(exc))
    print('仅输入到 https://'+DOMAIN+'/ ，10 分钟内有效，切勿分享或截图。')
    print(code)
