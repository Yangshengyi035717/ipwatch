'use strict';
const $=id=>document.getElementById(id);
const glyphs={shield:'M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6z M8 12l3 3 5-6',pulse:'M2 12h5l3-9 4 18 3-9h5',globe:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20',ban:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M5 5l14 14',log:'M5 3h14v18H5z M9 8h6M9 12h6M9 16h4',info:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 11v6M12 7v.2',logout:'M10 3H4v18h6M9 12h13M17 7l5 5-5 5',reload:'M21 4v6h-6M21 10a9 9 0 1 0-1 8',plus:'M12 5v14M5 12h14',alert:'M12 3 2 21h20zM12 9v5m0 3v.1',search:'M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0M16 16l6 6',x:'M6 6l12 12M6 18 18 6'};
document.querySelectorAll('[data-i]').forEach(el=>el.innerHTML='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'+glyphs[el.dataset.i]+'"/></svg>');
const html=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num=x=>x==null?'—':Number(x).toLocaleString('zh-CN');
const stamp=t=>t?new Date((t+28800)*1000).toISOString().slice(5,19).replace('T',' '):'—';
const labels={risk:['异常 IP','按访问行为排查可疑来源，点击 IP 查看证据。'],all:['全部来源','查看所有已记录的公网 IPv4 地址。'],blocks:['封禁管理','内核丢包为规则累计值，站点拦截按所选时间统计，两者分别计数。'],audit:['操作记录','查看最近 250 条操作，包含导入、封禁、解封和失败记录。']};
const kinds={sshfail:'SSH 密码失败',sshuser:'SSH 无效用户名探测',sshok:'SSH 成功',drop:'UFW 拦截',edge:'站点拦截',web:'站点请求',probe:'敏感路径',admin:'管理接口',reg:'注册',login:'密码登录',key:'创建密钥',api:'应用请求',order:'提交订单'};
function eventName(v){
  if(v.kind==='sshfail'&&v.op==='root')return 'SSH root 密码失败';
  if(v.kind==='sshfail'&&v.op==='invalid')return 'SSH 无效用户密码失败';
  return kinds[v.kind]||'请求';
}
const state={view:'risk',window:'24h',page:1,sort:'rank',q:'',high:false};
let session=sessionStorage.getItem('ipwatch-session')||'',rows=[],serial=0,timer,toastId,loading=false,action,opened;
const online=location.origin==='https://ip.example.com';
let phase='',handle='',bindTimeout;
function cleanBinding(){
  clearTimeout(bindTimeout);handle='';$('otpImage').removeAttribute('src');$('manualSeed').textContent='';
  $('bindForm').reset();$('bindForm').querySelector('details').open=false;
}
function gate(mode,error=''){
  phase=mode;clearInterval(timer);cleanBinding();clearTimeout(wait);serial++;
  document.querySelectorAll('dialog[open]').forEach(el=>el.close());
  $('shell').hidden=true;$('gate').hidden=false;$('webForm').reset();$('authError').textContent=error;
  const setup=mode==='setup',login=mode==='signin';
  $('webForm').hidden=!setup&&!login;$('bindForm').hidden=true;
  $('grantBox').hidden=!(setup&&online);$('grant').required=setup&&online;
  $('repeatBox').hidden=!setup;$('repeat').required=setup;
  $('otpBox').hidden=!login;$('otp').required=login;
  $('password').autocomplete=setup?'new-password':'current-password';
  $('password').placeholder=setup?'设置至少 12 位独立密码':'请输入密码';
  $('account').placeholder=setup?'3–32 位字母、数字、点、下划线或短横线':'请输入管理员账号';
  $('signButton').textContent=setup?'下一步 · 绑定验证器':'登录控制台';
  $('escapeGate').hidden=!(setup&&!online&&session);$('escapeGate').textContent='返回控制台';
  $('goOnline').hidden=mode!=='desktop';$('retry').hidden=mode!=='error';
  const titles={setup:['首次设置 · 1 / 2','开通网页登录',online?'首次开通需要服务器授权。设置完成后，手机和电脑都可以独立登录。':'已通过配对设备验证。设置密码后即可绑定手机验证器。'],
    signin:['双重验证','管理员登录','使用管理员账号、密码和手机动态验证码登录。'],
    desktop:['桌面入口','桌面会话已结束','可使用已配对的启动器重新进入，或改用网页登录。'],
    error:['连接状态','暂时无法连接','请检查站点或网络后重试。']};
  [$('gateBadge').textContent,$('gateH').textContent,$('gateP').textContent]=titles[mode];
}
function lock(msg=''){
  session='';sessionStorage.removeItem('ipwatch-session');rows=[];opened=null;
  for(const id of ['rows','detail','loginRows'])$(id).replaceChildren();
  gate(online?'signin':'desktop',msg);
}
async function api(name,params={}){
  const headers={'X-IPWatch':'1','Content-Type':'application/json'};
  if(!online&&session)headers.Authorization='Bearer '+session;
  const res=await fetch('/api/'+name,{method:'POST',credentials:'same-origin',headers,cache:'no-store',redirect:'error',body:JSON.stringify(params),signal:AbortSignal.timeout(24000)});
  if(res.status===401){lock('会话已失效，请重新登录。');throw Error('会话已失效')}
  if(!res.headers.get('Content-Type')?.includes('application/json'))throw Error('服务未响应，请检查连接');
  const data=await res.json().catch(()=>({error:'当前入口校验未通过，请检查域名和反向代理'}));
  if(!res.ok)throw Error(data.error||'请求失败');return data;
}
function arm(){
  clearInterval(timer);
  timer=setInterval(()=>{if(session&&!loading&&!document.hidden&&$('gate').hidden&&!document.querySelector('dialog[open]'))refresh()},30000);
}
async function enter(){
  if(online)session='web';
  cleanBinding();$('webForm').reset();$('bindForm').hidden=true;
  await refresh();if(session)arm();
}
function toast(s){clearTimeout(toastId);$('toast').textContent=s;$('toast').hidden=false;toastId=setTimeout(()=>$('toast').hidden=true,4000)}
function pill(txt,cls){return '<span class="pill '+cls+'">'+html(txt)+'</span>'}
function cells(a,tag='td'){return '<tr>'+a.map(v=>'<'+tag+'>'+v+'</'+tag+'>').join('')+'</tr>'}
function table(head,body){return '<table><thead>'+cells(head,'th')+'</thead><tbody>'+body.map(a=>cells(a)).join('')+'</tbody></table>'}
function tag(r){return pill(['正常','关注','高风险'][r.risk], 'r'+r.risk)}
function reason(r){return '<div class="why">'+(r.reasons.length?html(r.reasons.slice(0,2).join(' · '))+(r.reasons.length>2?' +'+(r.reasons.length-2):''):'—')+'</div>'}
function actionButton(r,i){
  if(r.protected&&!r.block)return '<span class="muted">受保护</span>';
  return '<button class="link '+(r.block?'':'red')+'" data-change="'+i+'">'+(r.block?'解封':'封禁')+'</button>';
}
let config=null,nextSetting;
function showAutomatic(a){
  if(!a)return;
  config=a;
  $('autoBar').classList.toggle('enabled',a.enabled);
  $('autoToggle').disabled=false;$('autoToggle').setAttribute('aria-checked',String(a.enabled));
  $('autoState').textContent=a.enabled?(a.limited?'已限速':'已开启'):'已暂停';
  $('autoInfo').textContent=(a.enabled?'24 小时滚动复核 · 仅处置可信来源':'不会新增自动封禁 · 现有规则保留')+' · 近 24 小时自动封禁 '+num(a.count)+' 个';
}
$('autoToggle').onclick=()=>{
  if(!config)return;
  nextSetting={enabled:!config.enabled,revision:config.rev};
  $('autoTitle').textContent=config.enabled?'暂停自动封禁？':'开启高风险自动封禁？';
  $('autoDesc').textContent=config.enabled?'暂停仅停止新增封禁，不会解除已有规则，日志采集继续运行。':'后台独立运行，关闭浏览器后仍然生效，不批量追溯历史名单。';
  $('autoConfirm').textContent=config.enabled?'确认暂停':'确认开启';$('autoError').textContent='';$('autoDialog').showModal();
};
$('autoConfirm').onclick=async()=>{
  $('autoConfirm').disabled=true;
  try{const cfg=await api('automatic',nextSetting);showAutomatic(cfg);$('autoDialog').close();toast(cfg.enabled?'自动封禁已开启':'自动封禁已暂停');await refresh()}
  catch(e){$('autoError').textContent=e.message}finally{$('autoConfirm').disabled=false}
};
function row(r,i){
  const ip=!r.ip?'<span class="muted">系统设置</span>':'<button class="ip" data-open="'+i+'">'+html(r.ip)+'</button>';
  const ops='<div class="ops"><button class="link" data-open="'+i+'">详情</button>'+actionButton(r,i)+'</div>';
  if(state.view==='audit')return cells([stamp(r.ts),ip,({ban:'手动封禁',unban:'解封',import:'规则导入',autoban:'自动封禁',auto_on:'开启策略',auto_off:'暂停策略'})[r.op]||'操作',r.result==='ok'?pill('已完成','good'):pill('失败','r2'),'<div class="why">'+html(r.note||'—')+'</div>']);
  if(state.view==='blocks')return cells([ip+(r.local?'<span class="mini localWarn">本机公网地址 · 请核对</span>':''),r.block.hits==null||!r.block.edge?pill('待恢复','r1'):pill('已生效','good'),num(r.block.hits),num(r.edgeHits||0),stamp(r.block.since),'<div class="why">'+html(r.block.note||'—')+'</div>',ops]);
  const flag=r.local?'本机公网地址':r.block?(r.block.hits==null||!r.block.edge?'待恢复':r.block.automatic?'自动封禁':'已封禁'):r.cooldown?'解封保护至 '+stamp(r.cooldown):r.protected?'管理保护':state.window==='24h'&&r.sshok?'SSH 登录成功 · 不自动封禁':r.risk===2&&config?.enabled?'待可信事件复核':'';
  return cells([ip+(flag?'<span class="mini">'+html(flag)+'</span>':''),tag(r),reason(r),num(r.web),num(r.failed),'<span class="muted">'+stamp(r.last)+'</span>',ops]);
}
function show(d){
  showAutomatic(d.automatic);
  $('enableWeb').hidden=online||d.ready;
  const m=d.metrics,s=d.sync;rows=d.rows;state.page=d.page;
  for(const [id,n] of Object.entries({riskN:m.risk,blockN:m.blocks,webN:m.web,ipN:m.ips,riskCount:m.risk,blockCount:m.blocks}))$(id).textContent=num(n);
  $('highN').textContent='其中 '+num(m.high)+' 个高风险';$('hits').textContent='内核丢弃 '+num(m.hits)+' 个包';
  $('sync').textContent=s.updated?'同步于 '+stamp(s.updated).slice(6)+' · 每 30 秒刷新':'正在加载日志';
  const warn=[];if(s.autoError)warn.push('自动封禁复核异常，请检查服务日志');if(d.automatic?.enabled&&d.automatic?.limited)warn.push('已达到自动封禁安全上限，稍后复核新增事件');if(d.automatic?.enabled&&!s.sources?.includes('proof')&&s.updated)warn.push('站点来源验证日志暂不可用');if(s.updated&&!s.sources?.includes('ssh'))warn.push('SSH 认证日志暂不可用');if(m.drift)warn.push(m.drift+' 条规则缺少内核或站点标记');if(s.errors)warn.push('部分数据源未同步');if(s.updated&&Date.now()/1000-s.updated>180)warn.push('请核对采集服务和服务器时钟');
  $('warning').textContent=warn.join(' · ');$('warning').hidden=!warn.length;
  const heads={blocks:['IP 地址','策略状态','内核丢包','站点拦截','纳管时间','备注','操作'],audit:['操作时间','IP 地址','操作类型','结果','备注']};
  $('thead').innerHTML=cells(heads[state.view]||['IP 地址','风险','异常依据','站点请求','登录异常','最近活动','操作'],'th');
  $('rows').innerHTML=rows.map(row).join('');$('empty').hidden=rows.length>0;
  $('empty').innerHTML=state.q?'当前范围内没有匹配的地址。'+(state.view==='risk'?'<button id="goAll" class="link">搜索全部来源</button>':''):'暂无符合条件的记录';
  $('count').textContent='共 '+num(d.total)+(state.view==='audit'?' 条记录':' 个 IP');$('page').textContent=d.page+' / '+d.pages;
  $('prev').disabled=d.page<=1;$('next').disabled=d.page>=d.pages;
}
async function refresh(){
  const id=++serial;loading=true;$('refresh').disabled=true;
  try{const d=await api('state',state);if(id===serial&&session){show(d);$('gate').hidden=true;$('shell').hidden=false}}
  catch(e){if(id!==serial)return; $('warning').hidden=false;$('warning').textContent='数据未更新：'+e.message+'。请检查连接。';if($('shell').hidden&&session)gate('error','服务暂时不可用，请稍后重试。')}
  finally{if(id===serial){loading=false;$('refresh').disabled=false}}
}
function view(v,keep=false){
  state.view=v;state.page=1;state.high=false;$('high').checked=false;
  if(!keep){state.q='';$('query').value=''}
  document.querySelectorAll('[data-view]').forEach(b=>b.classList.toggle('active',b.dataset.view===v));
  $('title').textContent=labels[v][0];$('subtitle').textContent=labels[v][1];
  const stats=v==='risk'||v==='all';$('highLabel').hidden=$('sort').hidden=$('cards').hidden=!stats;$('time').hidden=v==='audit';
  $('rows').replaceChildren();$('thead').replaceChildren();$('empty').hidden=true;refresh();
}
async function details(r){
  opened=r;$('ipTitle').textContent=r.ip;$('detail').textContent='正在读取…';$('detailFoot').replaceChildren();$('drawer').showModal();
  try{const d=await api('detail',{window:state.window,ip:r.ip});if(opened!==r)return;
    const x=d.info;
    const values={web:'站点请求',app:'应用请求',sites:'站点日志',missing:'页面 404',failed:'登录异常',logins:'登录 2xx',admin:'管理探测',regs:'注册 2xx',keys:'建钥 2xx',probes:'敏感路径',ssh:'SSH 密码失败',sshRoot:'root 失败',sshInvalid:'无效用户名数',fw:'UFW 拦截',edgeHits:'站点拦截',sshok:'SSH 成功'};
    const stats=x?'<div class="ipline">'+tag(x)+html(x.reasons.join(' · '))+'</div><p>'+stamp(x.first)+' 至 '+stamp(x.last)+' · 北京时间</p><div class="counts">'+Object.entries(values).map(([k,v])=>'<div>'+v+'<b>'+num(x[k])+'</b></div>').join('')+'</div>':'所选时间内没有活动。';
    const sites=d.top.length?'<h3>访问站点</h3>'+table(['日志名称','请求'],d.top.map(v=>[html(v.site),num(v.n)])):'';
    const rec=d.recent.length?'<h3>最近事件</h3>'+table(['时间','来源','事件','状态'],d.recent.map(v=>[stamp(v.ts),html(v.site),html(eventName(v)),v.code?num(v.code):'—'])):'';
    $('detail').innerHTML=stats+(x&&(x.ssh||x.sshInvalid||x.sshok)?'<p>SSH：root 失败已计入密码失败。无效用户名按不同名称去重，探测记录不重复算作密码失败。近 24 小时有 SSH 成功登录的来源不自动封禁。</p>':'')+'<p>最近 '+({'1h':'1 小时','24h':'24 小时','7d':'7 天'})[state.window]+' · 同一请求可能同时出现在站点与应用日志中。代理来源未经独立验证，请勿仅凭单条日志封禁。2xx 表示接口响应，并非业务落库凭据。</p>'+sites+rec;
    $('detailFoot').innerHTML=(r.block?pill('已托管','good'):'')+actionButton(r,'current');
  }catch(e){$('detail').textContent=e.message}
}
function promptAction(r){
  if($('action').open)return;
  action=r?.block?'unban':'ban';const ban=action==='ban';$('operate').reset();$('ip').readOnly=!!r;$('ip').value=r?.ip||'';
  $('actionName').textContent=ban?'封禁 IP':'解除封禁';$('submit').textContent=ban?'确认封禁':'确认解封';$('submit').className='btn '+(ban?'danger':'solid');
  $('explain').textContent=ban?'封禁网络来源和 已接入站点解析出的客户端 IP，覆盖 Docker 入站。不会自动过期。请先排除代理和共享出口。':'仅移除哨点托管的内核规则和站点标记，其他防火墙策略不受影响。解封后 24 小时内不会自动重封。';
  $('agreeText').textContent=ban?'已核对 IP 并确认不会误封正常访问':'已核对 IP，允许恢复访问';$('error').textContent='';$('action').showModal();
}
$('operate').onsubmit=async e=>{
  e.preventDefault();const ip=$('ip').value.trim();$('submit').disabled=true;
  try{await api(action,{ip,confirm:ip,note:$('note').value.trim()});$('action').close();$('drawer').close();toast(ip+(action==='ban'?' 已封禁':' 已解除托管封禁'));await refresh()}
  catch(err){$('error').textContent=err.message}finally{$('submit').disabled=false}
};
document.addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;const d=b.dataset;
  if(d.close)$(d.close).close();
  else if(d.view)view(d.view);
  else if(d.time){state.window=d.time;state.page=1;document.querySelectorAll('[data-time]').forEach(el=>el.classList.toggle('selected',el===b));refresh()}
  else if(d.open!==undefined)details(rows[Number(d.open)]);
  else if(d.change!==undefined)promptAction(d.change==='current'?opened:rows[Number(d.change)]);
  else if(b.id==='goAll')view('all',true);
});
$('manual').onclick=()=>promptAction();$('refresh').onclick=refresh;
$('sort').onchange=e=>{state.sort=e.target.value;state.page=1;refresh()};$('high').onchange=e=>{state.high=e.target.checked;state.page=1;refresh()};
$('prev').onclick=()=>{state.page--;refresh()};$('next').onclick=()=>{state.page++;refresh()};
let wait;$('query').oninput=e=>{clearTimeout(wait);state.q=e.target.value.trim();state.page=1;wait=setTimeout(refresh,250)};
$('rules').onclick=()=>{$('ruleTable').innerHTML=table(['触发项','关注','高风险'],[['登录 401、403 或 429',10,50],['管理 401、403 或 404',15,100],['注册 2xx',3,6],['建钥 2xx',5,15],['敏感路径',5,30],['站点 404',80,500],['SSH 密码失败',3,5],['SSH root 密码失败','—',3],['SSH 不同无效用户名','—','3 个'],['UFW 拦截',15,80],['至少 5 站点且 25 个 404','✓','—']]);$('help').showModal()};
$('logout').onclick=async()=>{
  try{await api('logout');lock()}catch(e){if(session)toast('退出未确认，请检查网络后重试')}
};
$('webForm').onsubmit=async e=>{
  e.preventDefault();const setup=phase==='setup';const btn=$('signButton');
  const account=$('account').value.trim(),password=$('password').value;
  if(setup&&password!==$('repeat').value){$('authError').textContent='两次密码不一致';return}
  btn.disabled=true;$('authError').textContent='';
  try{
    if(!setup){await api('signin',{account,password,code:$('otp').value});await enter();return}
    const data=await api('enroll',{account,password,grant:$('grant').value.trim()});
    $('webForm').reset();$('webForm').hidden=true;$('bindForm').hidden=false;
    phase='bind';handle=data.handle;$('gateBadge').textContent='首次设置 · 2 / 2';
    $('gateH').textContent='绑定手机验证器';$('gateP').textContent='使用 Google 或 Microsoft Authenticator 扫码，5 分钟内完成验证。请勿分享二维码。';
    $('otpImage').src=data.qr;$('manualSeed').textContent=data.manual;
    $('escapeGate').hidden=false;$('escapeGate').textContent='取消并返回';
    bindTimeout=setTimeout(()=>gate('setup','绑定已过期，请重新开始。'),300000);
  }catch(err){$('authError').textContent=err.message;$('otp').value=''}finally{btn.disabled=false}
};
$('bindForm').onsubmit=async e=>{
  e.preventDefault();const btn=$('bindForm').querySelector('button');btn.disabled=true;$('authError').textContent='';
  try{await api('confirm',{handle,code:$('bindCode').value});await enter();if(session)toast('已开通网页登录')}
  catch(err){$('authError').textContent=err.message;$('bindCode').value=''}finally{btn.disabled=false}
};
$('escapeGate').onclick=()=>online?start():enter();
$('enableWeb').onclick=()=>gate('setup');
$('retry').onclick=()=>location.reload();
$('copyCmd').onclick=async()=>{try{await navigator.clipboard.writeText($('setupCmd').textContent);$('copyCmd').textContent='命令已复制'}catch{$('copyCmd').textContent='请手动复制上面的命令'}};
$('authLog').onclick=async()=>{
  try{const r=await api('logins');
    const kinds={setup:'开通网页',verify:'绑定认证',login:'网页登录',desktop:'桌面登录',logout:'退出'};
    $('loginRows').innerHTML=table(['时间','操作','来源','连接对端','结果'],r.rows.map(v=>[stamp(v.ts),kinds[v.kind]||'认证',html(v.source),html(v.peer),v.ok?pill('成功','good'):pill('失败','r2')]));
    $('loginHistory').showModal();
  }catch(err){if(session)toast(err.message)}
};
async function start(){
  const ticket=new URLSearchParams(location.hash.slice(1)).get('ticket');history.replaceState({},'',location.pathname);
  try{
    if(online){const d=await api('webinfo');if(!d.logged){gate(d.ready?'signin':'setup');return}}
    else {
      if(ticket){session=(await api('login',{ticket})).session;sessionStorage.setItem('ipwatch-session',session)}
      if(!session){lock();return}
    }
    await enter();
  }catch(err){if(online)gate('error',err.message);else lock('登录票据已过期或隧道不可用，请重开桌面入口。')}
}
start();
