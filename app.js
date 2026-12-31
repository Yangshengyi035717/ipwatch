'use strict';
const $=id=>document.getElementById(id);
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
const state={view:'risk',window:'24h',page:1,sort:'rank',q:'',high:false,unblocked:false};
let session='',rows=[],serial=0,timer,toastId,loading=false,action,opened;
let paused=false,lastFetch=0,wait;
const online=location.origin==='https://ip.example.com';
let phase='',handle='',bindTimeout,detailSeq=0,logSeq=0,hasData=false;
// 网页登录用 HttpOnly Cookie。桌面入口禁用会话存储时仅在当前页面保留登录状态。
function saveDesktopSession(){
  if(online)return;
  try{
    if(session)sessionStorage.setItem('ipwatch-session',session);
    else sessionStorage.removeItem('ipwatch-session');
  }catch{} // 浏览器可能禁用会话存储。
}
const motionOff=matchMedia('(prefers-reduced-motion: reduce)');
const repeat=(n,markup)=>markup.repeat(n);
const bones=repeat(7,'<div class="boneRow">'+repeat(7,'<i></i>')+'</div>');
$('skeleton').innerHTML=bones;
const placeholder='<div class="shelf" role="status" aria-label="正在加载">'+bones+'</div>';
function busy(el,on){
  el.disabled=on;el.setAttribute('aria-busy',String(on));
}
function resetSummary(){
  hasData=false;config=null;lastFetch=0;
  $('shell').classList.remove('ready');$('shell').dataset.health='pending';
  for(const id of ['riskN','blockN','webN','ipN','riskCount','blockCount','highN','ipSub','hits'])$(id).textContent='—';
  cancelAnimationFrame(chartFrame);delete $('riskChart').dataset.key;
  $('sync').textContent='正在加载日志';$('warning').hidden=true;
  $('manual').disabled=$('autoToggle').disabled=true;
  $('autoToggle').setAttribute('aria-checked','false');$('autoBar').classList.remove('enabled','limited');
}
function pending(on,mode='filter'){
  loading=on;
  $('progress').hidden=!on;
  busy($('refresh'),on);
  $('results').setAttribute('aria-busy',String(on));
  $('cards').setAttribute('aria-busy',String(on&&mode==='full'));
  $('loadStatus').textContent=on&&mode!=='quiet'?'正在加载数据':'';
  const skeleton=on&&mode!=='quiet';
  $('skeleton').hidden=!skeleton;
  $('shell').classList.toggle('loadingStats',on&&mode==='full');
  if(skeleton){
    rows=[];$('rows').replaceChildren();$('empty').hidden=true;
    $('prev').disabled=$('next').disabled=true;
    $('count').textContent='正在加载…';$('page').textContent='—';
  }
}
function hidePassword(){
  $('password').type='password';$('reveal').setAttribute('aria-label','显示密码');
  $('reveal').setAttribute('aria-pressed','false');$('reveal').firstElementChild.dataset.i='eye';
}
$('reveal').onclick=()=>{
  if($('password').type==='text'){hidePassword();return}
  $('password').type='text';$('reveal').setAttribute('aria-label','隐藏密码');
  $('reveal').setAttribute('aria-pressed','true');$('reveal').firstElementChild.dataset.i='eye-off';
};
function cleanBinding(){
  clearTimeout(bindTimeout);handle='';$('otpImage').removeAttribute('src');$('manualSeed').textContent='';
  $('bindForm').reset();$('bindForm').querySelector('details').open=false;
}
function gate(mode,error=''){
  phase=mode;clearInterval(timer);cleanBinding();clearTimeout(wait);serial++;
  hidePassword();pending(false);$('boot').hidden=true;$('toast').hidden=true;
  detailSeq++;logSeq++;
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
  session='';saveDesktopSession();rows=[];opened=null;resetSummary();
  $('query').value=state.q='';$('operate').reset();
  for(const id of ['rows','detail','detailFoot','ipTitle','loginRows'])$(id).replaceChildren();
  gate(online?'signin':'desktop',msg);
}
async function api(name,params={}){
  const headers={'X-IPWatch':'1','Content-Type':'application/json'};
  if(!online&&session)headers.Authorization='Bearer '+session;
  const res=await fetch('/api/'+name,{method:'POST',credentials:'same-origin',headers,cache:'no-store',redirect:'error',body:JSON.stringify(params),signal:AbortSignal.timeout(24000)});
  if(res.status===401){lock('会话已失效，请重新登录。');throw Error('会话已失效')}
  if(!res.headers.get('Content-Type')?.includes('application/json'))throw Error('服务未响应，请检查连接');
  const data=await res.json().catch(()=>({error:'当前入口校验未通过，请检查域名和反向代理'}));
  if(!res.ok||data.error)throw Error(data.error||'请求失败');return data;
}
// 自动刷新只更新当前可见、空闲的列表。暂停不影响采集与防护。
function refreshIfIdle(){
  if(session&&!paused&&!loading&&!document.hidden&&$('gate').hidden&&!document.querySelector('dialog[open]')&&$('queryError').hidden)refresh('quiet');
}
function pause(value){
  paused=value;
  $('pauseRefresh').setAttribute('aria-pressed',String(paused));
  $('pauseRefresh').textContent=paused?'刷新已暂停 · 恢复':'每 30 秒刷新 · 暂停';
  $('pauseRefresh').title=paused?'立即刷新并恢复定时更新':'仅暂停列表刷新，不影响后台防护';
}
$('pauseRefresh').onclick=()=>{
  pause(!paused);
  if(!paused)refreshIfIdle();
};
function resumeIfDue(){if(Date.now()-lastFetch>=30000)refreshIfIdle()}
document.addEventListener('visibilitychange',resumeIfDue);
document.addEventListener('close',resumeIfDue,true);
function arm(){
  clearInterval(timer);pause(false);timer=setInterval(refreshIfIdle,30000);
}
async function enter(){
  if(online)session='web';
  cleanBinding();$('webForm').reset();$('bindForm').hidden=true;
  hidePassword();$('boot').hidden=true;$('gate').hidden=true;$('shell').hidden=false;
  resetSummary();view(state.view,true);arm();
}
function toast(s){clearTimeout(toastId);$('toast').textContent=s;$('toast').hidden=false;toastId=setTimeout(()=>$('toast').hidden=true,4000)}
function pill(txt,cls){return '<span class="pill '+cls+'">'+html(txt)+'</span>'}
function cells(a,tag='td'){return '<tr>'+a.map(v=>'<'+tag+'>'+v+'</'+tag+'>').join('')+'</tr>'}
function table(head,body){return '<table><thead>'+cells(head,'th')+'</thead><tbody>'+body.map(a=>cells(a)).join('')+'</tbody></table>'}
function tag(r){return pill(['正常','关注','高风险'][r.risk], 'r'+r.risk)}
function reason(r){return '<div class="why">'+(r.reasons.length?html(r.reasons.slice(0,2).join(' · '))+(r.reasons.length>2?' +'+(r.reasons.length-2):''):'—')+'</div>'}
function actionButton(r,i){
  if(typeof r.protected!=='boolean'||(r.block!==null&&r.block?.ip!==r.ip))return '<span class="muted">状态待核对</span>';
  if((r.protected||r.local)&&!r.block)return '<span class="muted">受保护</span>';
  return '<button class="link '+(r.block?'':'red')+'" data-change="'+i+'">'+(r.block?'解封':'封禁')+'</button>';
}
let config=null,nextSetting;
function showAutomatic(a){
  if(!a)return;
  config=a;
  $('autoBar').classList.toggle('enabled',a.enabled);
  $('autoBar').classList.toggle('limited',a.enabled&&a.limited);
  $('autoToggle').disabled=false;$('autoToggle').setAttribute('aria-checked',String(a.enabled));
  $('autoState').textContent=a.enabled?(a.limited?'已限速':'已开启'):'已暂停';
  $('autoInfo').textContent=(a.enabled?'仅处置可信来源':'不会新增自动封禁 · 现有规则保留')+' · 近 24 小时自动封禁 '+num(a.count)+' 个';
}
$('autoToggle').onclick=()=>{
  if(!config||$('autoConfirm').disabled)return;
  nextSetting={enabled:!config.enabled,revision:config.rev};
  $('autoTitle').textContent=config.enabled?'暂停自动封禁？':'开启高风险自动封禁？';
  $('autoDesc').textContent=config.enabled?'暂停仅停止新增封禁，不会解除已有规则，日志采集继续运行。':'后台独立运行，关闭浏览器后仍然生效，不批量追溯历史名单。';
  $('autoConfirm').textContent=config.enabled?'确认暂停':'确认开启';$('autoError').textContent='';$('autoDialog').showModal();
};
$('autoConfirm').onclick=async()=>{
  if($('autoConfirm').disabled)return;
  busy($('autoConfirm'),true);
  try{const cfg=await api('automatic',nextSetting);showAutomatic(cfg);$('autoDialog').close();toast(cfg.enabled?'自动封禁已开启':'自动封禁已暂停');await refresh('quiet')}
  catch(e){$('autoError').textContent=e.message}finally{busy($('autoConfirm'),false)}
};
function pendingRule(block){return block.hits==null||!block.edge}
function geoText(geo,full=false){
  if(geo?.status==='private')return '本地或非公网地址';
  if(geo?.status==='unavailable')return '归属地库不可用';
  if(geo?.status!=='ok')return '归属地未知';
  const {country,region,city}=geo;
  const names=full?[country,region,city]:[country,city||region];
  const place=[...new Set(names.filter(Boolean))].join(' · ');
  return place?(place+(full&&!city?'（城市未收录）':'')):'归属地未知';
}
function geoLine(geo){
  return '<span class="geoLine" title="'+html(geoText(geo,true))+'"><i data-i="pin" aria-hidden="true"></i><span>'+html(geoText(geo))+'</span></span>';
}
function geoDetail(geo){
  const edition=geo?.month?'DB-IP · '+html(geo.month):'';
  const note=geo?.status==='ok'?'<small>仅表示网络出口的大致位置，代理或 VPN 可能改变结果。</small>':'';
  return '<section class="geoDetail"><div><i data-i="pin" aria-hidden="true"></i>IP 归属地<small>'+edition+'</small></div><strong>'+html(geoText(geo,true))+'</strong>'+note+'</section>';
}
function row(r,i){
  const ip=!r.ip?'<span class="muted">系统设置</span>':'<button class="ip" data-open="'+i+'">'+html(r.ip)+'</button>'+geoLine(r.geo);
  const ops='<div class="ops"><button class="link" data-open="'+i+'">详情</button>'+actionButton(r,i)+'</div>';
  if(state.view==='audit')return cells([stamp(r.ts),ip,({ban:'手动封禁',unban:'解封',import:'规则导入',autoban:'自动封禁',auto_on:'开启策略',auto_off:'暂停策略'})[r.op]||'操作',r.result==='ok'?pill('已完成','good'):pill('失败','r2'),'<div class="why">'+html(r.note||'—')+'</div>']);
  if(state.view==='blocks')return cells([ip+(r.local?'<span class="mini localWarn">本机公网地址 · 请核对</span>':''),pendingRule(r.block)?pill('待恢复','r1'):pill('已生效','good'),num(r.block.hits),num(r.edgeHits||0),stamp(r.block.since),'<div class="why">'+html(r.block.note||'—')+'</div>',ops]);
  const flag=r.local?'本机公网地址':r.block?(pendingRule(r.block)?'待恢复':r.block.automatic?'自动封禁':'已封禁'):r.cooldown?'解封保护至 '+stamp(r.cooldown):r.protected?'管理保护':state.window==='24h'&&r.sshok?'SSH 登录成功 · 不自动封禁':r.risk===2&&config?.enabled?'待可信事件复核':'';
  return cells([ip+(flag?'<span class="mini'+(r.local?' localWarn':r.block?(pendingRule(r.block)?' stale':' blocked'):'')+'">'+html(flag)+'</span>':''),tag(r),reason(r),num(r.web),num(state.sort==='ssh'?r.ssh:r.failed),'<span class="muted">'+stamp(r.last)+'</span>',ops]);
}
// 环图只使用同一统计窗口的真实计数，0 个异常时不显示占比。
let chartFrame;
window.addEventListener('themechange',()=>{
  const key=$('riskChart').dataset.key;
  if(key){
    const [high,total]=key.split('/').map(Number);
    drawRisk(high,total,false);
  }
});
function drawRisk(high,total,animate=true){
  const canvas=$('riskChart'),ctx=canvas.getContext('2d');
  if(!ctx)return;
  const part=total?high/total:0,percent=total?Math.round(part*100)+'%':'—';
  canvas.title='高风险占异常 IP 的比例：'+percent;
  canvas.setAttribute('aria-label',canvas.title);
  const start=performance.now(),style=getComputedStyle(canvas);
  function paint(t){
    const k=!animate||motionOff.matches?1:Math.min(1,Math.max(0,(t-start)/480));
    ctx.clearRect(0,0,180,180);ctx.lineWidth=15;
    function arc(fraction,color){
      ctx.beginPath();ctx.strokeStyle=style.getPropertyValue(color);
      ctx.arc(90,90,77,-Math.PI/2,Math.PI*(2*fraction-.5));ctx.stroke();
    }
    arc(1,total?'--amber':'--line');if(part)arc(part*(1-(1-k)**3),'--red');
    ctx.font='600 33px Segoe UI, sans-serif';ctx.textAlign='center';ctx.textBaseline='middle';
    ctx.fillStyle=style.getPropertyValue('--ink');ctx.fillText(percent,90,92);
    if(k<1)chartFrame=requestAnimationFrame(paint);
  }
  cancelAnimationFrame(chartFrame);paint(start);
}
const heads={
  blocks:['IP / 归属地','策略状态','内核丢包','站点拦截','纳管时间','备注','操作'],
  audit:['操作时间','IP / 归属地','操作类型','结果','备注'],
  risk:['IP / 归属地','风险等级','异常依据','站点请求','登录异常','最近活动','操作']
};
function columns(){
  const cols=[...(heads[state.view]||heads.risk)];
  if(isSourceView()&&state.sort==='ssh')cols[4]='SSH 失败';
  $('results').dataset.view=state.view;$('thead').innerHTML=cells(cols,'th');
  return cols;
}
function annotate(body,cols){
  for(const tr of body.rows){
    Array.from(tr.cells).forEach((cell,i)=>{cell.dataset.label=cols[i]});
  }
}
function show(d,mode){
  showAutomatic(d.automatic);
  $('enableWeb').hidden=online||d.ready;
  const m=d.metrics,s=d.sync;rows=d.rows;state.page=d.page;
  for(const [id,n] of Object.entries({riskN:m.risk,blockN:m.blocks,webN:m.web,ipN:m.ips,riskCount:m.risk,blockCount:m.blocks}))$(id).textContent=num(n);
  const key=m.high+'/'+m.risk;
  if(mode==='full'||$('riskChart').dataset.key!==key){drawRisk(m.high,m.risk);$('riskChart').dataset.key=key}
  $('highN').innerHTML='<span>高风险 '+num(m.high)+'</span> / 关注 '+num(m.risk-m.high);
  $('ipSub').textContent=m.ips?'异常占比 '+(m.risk*100/m.ips).toFixed(1)+'%':'各来源合并去重';
  $('hits').textContent='内核丢弃 '+num(m.hits)+' 个包';
  $('manual').disabled=false;hasData=true;$('shell').classList.add('ready');
  $('sync').textContent=s.updated?'同步于 '+stamp(s.updated).slice(6):'正在加载日志';
  const warn=[];if(s.autoError)warn.push('自动封禁复核异常，请检查服务日志');if(d.automatic?.enabled&&d.automatic?.limited)warn.push('已达到自动封禁安全上限，稍后复核新增事件');if(d.automatic?.enabled&&!s.sources?.includes('proof')&&s.updated)warn.push('站点来源验证日志暂不可用');if(s.updated&&!s.sources?.includes('ssh'))warn.push('SSH 认证日志暂不可用');if(m.drift)warn.push(m.drift+' 条规则缺少内核或站点标记');if(s.errors)warn.push('部分数据源未同步');if(s.updated&&Date.now()/1000-s.updated>180)warn.push('请核对采集服务和服务器时钟');
  $('warning').textContent=warn.join(' · ');$('warning').hidden=!warn.length;
  $('shell').dataset.health=warn.length?'warning':s.updated?'ok':'pending';
  const cols=columns();
  $('rows').innerHTML=rows.map(row).join('');$('empty').hidden=rows.length>0;
  annotate($('rows'),cols);
  $('empty').innerHTML='<i data-i="file-search"></i>'+(state.q||state.high||state.unblocked?'没有符合筛选条件的地址。<button id="clearSearch" class="link">清除筛选</button>':'暂无符合条件的记录')+(state.q&&state.view==='risk'?'<button id="goAll" class="link">搜索全部来源</button>':'');
  $('count').textContent='共 '+num(d.total)+(state.view==='audit'?' 条记录':' 个 IP');$('page').textContent=d.page+' / '+d.pages;
  $('prev').disabled=d.page<=1;$('next').disabled=d.page>=d.pages;
}
function isSourceView(){return state.view==='risk'||state.view==='all'}
function validQuery(){
  $('resetFilters').hidden=!(state.q||state.high||state.unblocked||(isSourceView()&&state.sort!=='rank'));
  const q=state.q,parts=q.split('.');
  const valid=!q||(parts.length<=4&&parts.every((part,i)=>
    (part===''&&i===parts.length-1&&i>0)||(/^(0|[1-9][0-9]{0,2})$/.test(part)&&Number(part)<=255)));
  $('query').setAttribute('aria-invalid',String(!valid));$('queryError').hidden=valid;
  if(!valid){
    serial++;pending(false);rows=[];$('rows').replaceChildren();$('empty').hidden=true;
    $('prev').disabled=$('next').disabled=true;$('count').textContent='请检查搜索内容';$('page').textContent='—';
  }
  return valid;
}
async function refresh(mode='filter'){
  clearTimeout(wait);
  if(!session||!$('gate').hidden||!validQuery())return;
  if(!hasData)mode='full';
  else if(mode==='quiet'&&!$('empty').hidden&&$('tryAgain'))mode='filter';
  const id=++serial;lastFetch=Date.now();pending(true,mode);
  try{
    const d=await api('state',state);
    if(id===serial&&session)show(d,mode);
  }catch(e){
    if(id!==serial||!session)return;
    $('shell').dataset.health='warning';$('sync').textContent='同步失败';
    $('warning').hidden=false;
    $('warning').textContent='数据未更新：'+e.message+(mode==='quiet'?'。当前显示上次同步的数据。':'。请重试。');
    if(mode!=='quiet'){
      $('empty').hidden=false;$('empty').innerHTML='<i data-i="database-off"></i>暂时无法读取数据 <button id="tryAgain" class="link">重试</button>';
      $('count').textContent='加载失败';
    }
  }finally{if(id===serial)pending(false)}
}
function view(v,keep=false){
  state.view=v;state.page=1;state.high=state.unblocked=false;$('high').checked=$('unblocked').checked=false;
  if(!keep){state.q='';$('query').value=''}
  document.querySelectorAll('nav [data-view]').forEach(b=>{
    const current=b.dataset.view===v;b.classList.toggle('active',current);
    if(current)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  });
  [$('title').textContent,$('subtitle').textContent]=labels[v];
  $('sourceFilters').hidden=$('cards').hidden=!isSourceView();$('time').hidden=v==='audit';
  columns();refresh();
}
$('drawer').onclose=()=>{
  if($('drawer').open)return;
  opened=null;detailSeq++;$('detail').replaceChildren();$('detailFoot').replaceChildren();
};
$('copyIp').onclick=async()=>{
  const id=detailSeq,ip=$('ipTitle').textContent;
  if(!ip)return;
  let message='已复制';
  try{await navigator.clipboard.writeText(ip)}catch{
    if(id!==detailSeq||!$('drawer').open)return;
    const range=document.createRange();range.selectNodeContents($('ipTitle'));
    const selection=window.getSelection();selection.removeAllRanges();selection.addRange(range);
    message='已选中，请手动复制';
  }
  if(id===detailSeq&&$('drawer').open)$('copyResult').textContent=message;
};
async function details(r){
  const id=++detailSeq;
  opened=null;$('copyResult').textContent='';$('ipTitle').textContent=r.ip;$('detail').innerHTML=placeholder;$('detail').scrollTop=0;$('detailFoot').replaceChildren();if(!$('drawer').open)$('drawer').showModal();
  try{const d=await api('detail',{window:state.window,ip:r.ip});if(id!==detailSeq||!$('drawer').open)return;
    const x=d.info;
    const values={web:'站点请求',app:'应用请求',sites:'站点日志',missing:'页面 404',failed:'登录异常',logins:'登录 2xx',admin:'管理探测',regs:'注册 2xx',keys:'建钥 2xx',probes:'敏感路径',ssh:'SSH 密码失败',sshRoot:'root 失败',sshInvalid:'无效用户名数',fw:'UFW 拦截',edgeHits:'站点拦截',sshok:'SSH 成功'};
    const stats=x?'<div class="ipline">'+tag(x)+html(x.reasons.join(' · '))+'</div><p>'+stamp(x.first)+' 至 '+stamp(x.last)+' · 北京时间</p><div class="counts">'+Object.entries(values).map(([k,v])=>'<div>'+v+'<b>'+num(x[k])+'</b></div>').join('')+'</div>':'所选时间内没有活动。';
    const sites=d.top.length?'<h3>访问站点</h3>'+table(['日志名称','请求'],d.top.map(v=>[html(v.site),num(v.n)])):'';
    const rec=d.recent.length?'<h3>最近事件</h3>'+table(['时间','来源','事件','状态'],d.recent.map(v=>[stamp(v.ts),html(v.site),html(eventName(v)),v.code?num(v.code):'—'])):'';
    $('detail').innerHTML=geoDetail(d.geo)+stats+(x&&(x.ssh||x.sshInvalid||x.sshok)?'<p>SSH：root 失败已计入密码失败。无效用户名按不同名称去重，探测记录不重复算作密码失败。近 24 小时有 SSH 成功登录的来源不自动封禁。</p>':'')+'<p>最近 '+({'1h':'1 小时','24h':'24 小时','7d':'7 天'})[state.window]+' · 同一请求可能同时出现在站点与应用日志中。代理来源未经独立验证，请勿仅凭单条日志封禁。2xx 表示接口响应，并非业务落库凭据。</p>'+sites+rec;
    // 打开抽屉后重新核对状态，不从旧列表推断封禁或保护状态。
    opened={...d.policy,ip:r.ip};
    const block=opened.block;
    const status=block?(pendingRule(block)?pill('待恢复','r1'):pill('已托管','good')):
      opened.cooldown?'<small>自动封禁保护至 '+stamp(opened.cooldown)+'</small>':'';
    $('detailFoot').innerHTML=status+actionButton(opened,'current');
  }catch(e){
    if(id!==detailSeq||!$('drawer').open)return;
    $('detail').textContent=e.message;
    const retry=document.createElement('button');retry.className='link';retry.type='button';retry.textContent='重试';
    retry.onclick=()=>details(r);$('detailFoot').replaceChildren(retry);
  }
}
function promptAction(r){
  if($('action').open||$('submit').disabled)return;
  action=r?.block?'unban':'ban';const ban=action==='ban';$('operate').reset();$('ip').readOnly=!!r;$('ip').value=r?.ip||'';
  $('actionName').textContent=ban?'封禁 IP':'解除封禁';$('submit').textContent=ban?'确认封禁':'确认解封';$('submit').className='btn '+(ban?'danger':'solid');
  $('explain').textContent=ban?'封禁网络来源和 已接入站点解析出的客户端 IP，覆盖 Docker 入站。不会自动过期。请先排除代理和共享出口。':'仅移除哨点托管的内核规则和站点标记，其他防火墙策略不受影响。解封后 24 小时内不会自动重封。';
  $('agreeText').textContent=ban?'已核对 IP 并确认不会误封正常访问':'已核对 IP，允许恢复访问';$('error').textContent='';$('action').showModal();
}
$('operate').onsubmit=async e=>{
  e.preventDefault();if($('submit').disabled)return;
  const ip=$('ip').value.trim(),op=action;busy($('submit'),true);
  try{await api(op,{ip,confirm:ip,note:$('note').value.trim()});$('action').close();$('drawer').close();toast(ip+(op==='ban'?' 已封禁':' 已解除托管封禁'));await refresh()}
  catch(err){$('error').textContent=err.message}finally{busy($('submit'),false)}
};
document.addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;const d=b.dataset;
  if(d.close)$(d.close).close();
  else if(d.view)view(d.view);
  else if(d.time&&d.time!==state.window){
    state.window=d.time;state.page=1;resetSummary();
    document.querySelectorAll('[data-time]').forEach(el=>{el.classList.toggle('selected',el===b);el.setAttribute('aria-pressed',String(el===b))});
    refresh('full');
  }
  else if(d.open!==undefined)details(rows[Number(d.open)]);
  else if(d.change!==undefined){
    const target=d.change==='current'?opened:rows[Number(d.change)];
    if(target)promptAction(target);
  }
  else if(b.id==='goAll')view('all',true);
  else if(b.id==='clearSearch'||b.id==='resetFilters'){
    state.sort=$('sort').value='rank';view(state.view);$('query').focus();
  }
  else if(b.id==='tryAgain')refresh();
});
$('manual').onclick=()=>promptAction();$('refresh').onclick=()=>refresh('quiet');
$('sourceFilters').onchange=()=>{
  state.sort=$('sort').value;state.high=$('high').checked;state.unblocked=$('unblocked').checked;
  state.page=1;columns();refresh();
};
$('prev').onclick=()=>{state.page--;refresh()};$('next').onclick=()=>{state.page++;refresh()};
$('query').oninput=e=>{
  clearTimeout(wait);serial++;state.q=e.target.value.trim();state.page=1;
  if(!validQuery())return;
  pending(true,hasData?'filter':'full');wait=setTimeout(()=>refresh(),250);
};
document.addEventListener('keydown',e=>{
  if(e.key!=='/'||e.ctrlKey||e.altKey||e.metaKey||$('shell').hidden||document.querySelector('dialog[open]')||e.target.matches('input,select,textarea'))return;
  e.preventDefault();$('query').focus();$('query').select();
});
$('rules').onclick=()=>{$('ruleTable').innerHTML=table(['触发项','关注','高风险'],[['登录 401、403 或 429',10,50],['管理 401、403 或 404',15,100],['注册 2xx',3,6],['建钥 2xx',5,15],['敏感路径',5,30],['站点 404',80,500],['SSH 密码失败',3,5],['SSH root 密码失败','—',3],['SSH 不同无效用户名','—','3 个'],['UFW 拦截',15,80],['至少 5 站点且 25 个 404','✓','—']]);$('help').showModal()};
$('logout').onclick=async()=>{
  try{await api('logout');lock()}catch(e){if(session)toast('退出未确认，请检查网络后重试')}
};
$('webForm').onsubmit=async e=>{
  e.preventDefault();const setup=phase==='setup';const btn=$('signButton');
  const account=$('account').value.trim(),password=$('password').value;
  if(setup&&password!==$('repeat').value){$('authError').textContent='两次密码不一致';return}
  busy(btn,true);$('authError').textContent='';
  try{
    if(!setup){await api('signin',{account,password,code:$('otp').value});await enter();return}
    const data=await api('enroll',{account,password,grant:$('grant').value.trim()});
    $('webForm').reset();$('webForm').hidden=true;$('bindForm').hidden=false;
    phase='bind';handle=data.handle;$('gateBadge').textContent='首次设置 · 2 / 2';
    $('gateH').textContent='绑定手机验证器';$('gateP').textContent='使用 Google 或 Microsoft Authenticator 扫码，5 分钟内完成验证。请勿分享二维码。';
    $('otpImage').src=data.qr;$('manualSeed').textContent=data.manual;
    $('escapeGate').hidden=false;$('escapeGate').textContent='取消并返回';
    bindTimeout=setTimeout(()=>gate('setup','绑定已过期，请重新开始。'),300000);
  }catch(err){$('authError').textContent=err.message;$('otp').value=''}finally{busy(btn,false)}
};
$('bindForm').onsubmit=async e=>{
  e.preventDefault();const btn=$('bindForm').querySelector('button');busy(btn,true);$('authError').textContent='';
  try{await api('confirm',{handle,code:$('bindCode').value});await enter();if(session)toast('已开通网页登录')}
  catch(err){$('authError').textContent=err.message;$('bindCode').value=''}finally{busy(btn,false)}
};
$('escapeGate').onclick=()=>online?start():enter();
$('enableWeb').onclick=()=>gate('setup');
$('retry').onclick=()=>location.reload();
$('copyCmd').onclick=async()=>{try{await navigator.clipboard.writeText($('setupCmd').textContent);$('copyCmd').textContent='命令已复制'}catch{$('copyCmd').textContent='请手动复制上面的命令'}};
$('authLog').onclick=async()=>{
  const id=++logSeq;
  $('loginRows').innerHTML=placeholder;$('loginHistory').showModal();
  try{const r=await api('logins');
    if(id!==logSeq||!$('loginHistory').open)return;
    const kinds={setup:'开通网页',verify:'绑定认证',login:'网页登录',desktop:'桌面登录',logout:'退出'};
    const headers=['时间','操作','来源','连接对端','结果'];
    if(!r.rows.length){$('loginRows').textContent='暂无登录记录';return}
    $('loginRows').innerHTML=table(headers,r.rows.map(v=>[stamp(v.ts),kinds[v.kind]||'认证',
      html(v.source)+geoLine(v.geo),html(v.peer)+geoLine(v.peerGeo),v.ok?pill('成功','good'):pill('失败','r2')]));
    annotate($('loginRows').querySelector('tbody'),headers);
  }catch(err){if(id===logSeq&&session)$('loginRows').textContent=err.message}
};
$('loginHistory').onclose=()=>{logSeq++;$('loginRows').replaceChildren()};
async function start(){
  const ticket=new URLSearchParams(location.hash.slice(1)).get('ticket');history.replaceState({},'',location.pathname);
  try{
    if(online){const d=await api('webinfo');if(!d.logged){gate(d.ready?'signin':'setup');return}}
    else {
      if(ticket){session=(await api('login',{ticket})).session;saveDesktopSession()}
      else {try{session=sessionStorage.getItem('ipwatch-session')||''}catch{session=''}}
      if(!session){lock();return}
    }
    await enter();
  }catch(err){if(online)gate('error',err.message);else lock('登录票据已过期或隧道不可用，请重开桌面入口。')}
}
start();
