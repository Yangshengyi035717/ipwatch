"""高风险自动封禁：来自采集线程，与网页刷新和用户选择的浏览窗口无关。"""
import time

import events
import firewall as fw
import origins


def review(db, now, ips):
    # 展示数据与可信证据要分别达到同一高风险阈值，不能把 HTTP 记录重复计数。
    result={}
    for i in range(0,len(ips),150):
        chunk=ips[i:i+150]
        query=events.TOTALS+' AND ts<=? AND ip IN ('+','.join('?' for _ in chunk)+') AND '
        args=(now-86400,now,*chunk)
        def scores(where):
            for row in db.execute(query+where+' GROUP BY ip',args):
                yield events.evaluate(dict(row))
        confirmed={r['ip']:r for r in scores("src IN ('proof','ssh')") if r['risk']==2 and not r['sshok']}
        if confirmed:
            for r in scores("src!='proof'"):
                if r['risk']==2 and r['ip'] in confirmed:
                    result[r['ip']]=confirmed[r['ip']]
    return sorted(result.values(),key=lambda r:(r['rank'],r['last']),reverse=True)


def sweep(db):
    now=int(time.time())
    cfg,holds=fw.auto_snapshot()
    if not cfg['enabled'] or cfg['limited']:
        return 0
    # 只复核开关开启后的新增可信异常。旧版 SSH 记录没有 op，只参加汇总，不单独触发。
    # 保留短暂重叠以容纳站点日志落盘时间差和 SSH 连接结束前的管理保护。
    start=max(now-180,cfg['since']+1)
    rows=db.execute('''SELECT DISTINCT ip FROM e WHERE ts BETWEEN ? AND ? AND
        ((src='ssh' AND kind IN ('sshfail','sshuser') AND op!='') OR (src='proof' AND
          (kind='probe' OR code=404 OR (kind='admin' AND code IN (401,403)) OR
           (kind='login' AND code IN (401,403,429)) OR
           (kind IN ('reg','key') AND code BETWEEN 200 AND 299))))''',(start,now))
    candidates={r[0] for r in rows}
    if not candidates:
        return 0
    with fw.policy() as control:
        candidates.difference_update(r[0] for r in control.execute('SELECT ip FROM blocks'))
    candidates.difference_update(holds)
    if not candidates:
        return 0
    candidates.difference_update(fw.protected())
    checked=review(db,now,sorted(candidates))
    done=0
    for r in checked:
        if done>=4:
            break
        if origins.is_proxy(r['ip']):
            continue
        note='自动封禁 · '+'、'.join(r['reasons'][:4])
        result=fw.change('ban',r['ip'],note[:80],auto_revision=cfg['rev'])
        done+=int(result['ok'])
    return done
