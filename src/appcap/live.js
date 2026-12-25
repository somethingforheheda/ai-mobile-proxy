"use strict";
const $ = id => document.getElementById(id);
const el = (tag, cls, text) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
};
function icon(id) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns,'svg'), use = document.createElementNS(ns,'use');
  use.setAttribute('href', '#i-' + id);
  svg.setAttribute('aria-hidden','true');
  svg.append(use);
  return svg;
}
function button(cls, label, cb, glyph, title=label) {
  const btn = el('button', cls);
  if (glyph) btn.append(icon(glyph));
  if (label) btn.append(document.createTextNode(label));
  btn.title = title;
  btn.setAttribute('aria-label',title);
  btn.onclick = cb;
  return btn;
}
function blank(title, msg, glyph='rows') {
  const n = el('div','blank');
  n.append(icon(glyph), el('strong','',title), el('span','',msg));
  return n;
}
let toastTimer;
function toast(msg,duration=2300) {
  $('toast').textContent=msg;
  $('toast').hidden=false;
  clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>$('toast').hidden=true,duration);
}
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制');
  } catch {toast('复制失败，请选中后按 ⌘C');}
}
function formatBytes(n) {
  return n >= 1048576 ? (n/1048576).toFixed(2)+' MB' : n >= 1024 ? (n/1024).toFixed(1)+' KB' : n+' B';
}
const ms = n => n == null ? '—' : n >= 10000 ? (n/1000).toFixed(2)+' s' : n+' ms';
function clock(s, withMillis=true) {
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toTimeString().slice(0,8) + (withMillis ? '.'+String(d.getMilliseconds()).padStart(3,'0') : '');
}
const actions = {forward:'直通',route:'映射',edit:'改写',mock:'Mock',blocked:'拦截'};
const verbs = ['get','post','put','patch','delete','head'];
function methodClass(m) {
  const v = m.toLowerCase();
  return 'method'+ (verbs.includes(v) ? ' '+v : '');
}
const methodBadge = r => el('span',methodClass(r.method),r.method);
const failed = r => r.status >= 400 || !r.status || r.error || r.action === 'blocked' || r.issue;
function businessCode(detail,obj) {
  for(const key of [...(detail.error_fields||[]),'error_code','errno']){
    if(obj?.[key]!=null)return obj[key];
  }
}
function issueOf(detail) {
  const s = detail.sse;
  const payloads = s ? s.frames.map(f=>f.data) : [detail.response?.body];
  for (const obj of payloads) {
    const code=businessCode(detail,obj);
    if(['string','number'].includes(typeof code) && String(code)!=='0' && String(code)!=='')
      return '业务码 '+String(code).slice(0,40);
  }
  const footerCode=businessCode(detail,s?.footer);
  if(footerCode!=null && String(footerCode)!=='0')return '业务码 '+String(footerCode).slice(0,40);
  return s?.incomplete || s?.frames.some(f=>f.error) ? '分帧异常' : '';
}
function statusBadge(r) {
  return el('span','status'+(failed(r)?' bad':r.status>=300?' warn':''),r.status || 'ERR');
}
const modes = [
  ['全部请求','rows',r=>true],
  ['SSE 流','pulse',r=>r.stream],
  ['映射与改写','route',r=>['route','mock','edit'].includes(r.action)],
  ['异常请求','alert',failed],
];
const clearKey='appcap.clearedThrough';
let cursor=Number(sessionStorage.getItem(clearKey));
let records = [], visible = [], memory=0, dropped=0, missed=0;
let paused=false, cleared=cursor>0, follow=true, selected=null, split=false, expanded=false;
let filterMode=0, host='', endpoint='', sort='id', direction=-1, tab='response';
let quickFilter=[], timer=0, fetching=false;
const collapsed=new Set(), pageLimit=40, byteLimit=64*1024*1024;
const targetKey = r=>[r.method,r.host,r.path].join(' ');
const filters = ['method','status','action','device'];
const clauses=$('clauses');
function addClause(value='',exact=false,after=null) {
  const row=el('div','clause'), enabled=el('input'), field=el('select'), op=el('select');
  const search=el('label','search'), input=el('input');
  enabled.type='checkbox'; enabled.checked=true; enabled.setAttribute('aria-label','启用条件');
  field.setAttribute('aria-label','筛选字段');
  for(const [id,label] of Object.entries({search:'综合',url:'URL',host:'域名',path:'路径',method:'方法',status:'状态码',rule:'规则',device:'设备'}))
    field.add(new Option(label,id));
  op.setAttribute('aria-label','比较方式');
  for(const [id,label] of Object.entries({has:'包含',not:'不包含',is:'等于',starts:'开头是',ends:'结尾是'}))
    op.add(new Option(label,id));
  if(exact){field.value='path'; op.value='is';}
  input.type='search'; input.autocomplete='off'; input.spellcheck=false; input.value=value;
  input.setAttribute('aria-label','筛选请求');input.placeholder='输入接口、域名或关键词';
  search.append(icon('search'),input);
  const remove=button('icon','−',()=>{
    if(clauses.childElementCount===1){resetConditions();}else row.remove();
    changed();
  },null,'删除条件');
  const add=button('icon','＋',()=>addClause('',false,row).focus(),null,'添加条件');
  row.append(enabled,field,op,search,remove,add);
  if(after)after.after(row);else clauses.append(row);
  function changed(){
    if(location.hash)history.replaceState(null,'',location.pathname);
    host=endpoint='';
    applyFilters();
  }
  enabled.onchange=()=>{
    input.disabled=field.disabled=op.disabled=!enabled.checked;
    changed();
  };
  field.onchange=op.onchange=input.oninput=changed;
  row.condition=()=>{
    const q=input.value.trim().toLowerCase();
    if(!enabled.checked||!q)return null;
    const key=field.value, mode=op.value, terms=q.split(/\s+/);
    return r=>{
      const v=String(r[key]??'').toLowerCase();
      if(mode==='not')return !v.includes(q);
      if(mode==='is')return v===q;
      if(mode==='starts')return v.startsWith(q);
      if(mode==='ends')return v.endsWith(q);
      return key==='search'?terms.every(term=>v.includes(term)):v.includes(q);
    };
  };
  $('combine').hidden=clauses.childElementCount<2;
  return input;
}
function resetConditions(path=''){
  clauses.replaceChildren();$('combine').value='any';addClause(path,!!path);
}
function matches(r) {
  return (!$('method').value || r.method===$('method').value)
      && (!$('device').value || r.device===$('device').value)
      && (!$('action').value || r.action===$('action').value)
      && (!$('status').value || Math.floor((r.status||0)/100)===Number($('status').value))
      && (!quickFilter.length || ($('combine').value==='all'
          ?quickFilter.every(test=>test(r)):quickFilter.some(test=>test(r))));
}
function applyFilters() {
  $('combine').hidden=clauses.childElementCount<2;
  quickFilter=Array.from(clauses.children,row=>row.condition()).filter(Boolean);
  for (const id of filters) $(id).classList.toggle('active',!!$(id).value);
  follow=true;
  $('work').classList.remove('show');
  update(true);
}
// Bookmarks wait for an endpoint even when there are no matching records yet.
// Keep typed keywords and query parameters out of browser history.
function loadPath() {
  const exactPath=/^#\/[\w./-]+$/.test(location.hash) ? location.hash.slice(1) : '';
  resetConditions(exactPath);
  for(const id of filters) $(id).value='';
  host=endpoint='';
  filterMode=0;
  applyFilters();
}
function reset() {
  history.replaceState(null,'',location.pathname);
  loadPath();
}
function sidebar(rows) {
  const quick = $('quick'), nav=$('endpoints');
  const scroll=nav.scrollTop;
  quick.replaceChildren();
  modes.forEach(([label,glyph,predicate],i)=>{
    const b=button(filterMode===i && !host ? 'active':'',label,()=>{
      filterMode=i; host=endpoint=''; applyFilters();
    },glyph);
    b.append(el('span','count',rows.filter(predicate).length));
    quick.append(b);
  });
  const groups=new Map();
  for(const row of rows) {
    if(!modes[filterMode][2](row)) continue;
    if(!groups.has(row.host)) groups.set(row.host,new Map());
    const g=groups.get(row.host), key=targetKey(row);
    if(!g.has(key)) g.set(key,{r:row,count:0});
    g.get(key).count++;
  }
  const sections = document.createDocumentFragment();
  let num=0;
  for(const [domain,group] of [...groups].sort(([a],[b])=>a.localeCompare(b))) {
    num+=group.size;
    const heading=el('div','host'), isFolded=collapsed.has(domain);
    const fold=button('fold','',()=>{
      if(isFolded) collapsed.delete(domain); else collapsed.add(domain);
      sidebar(rows);
    },isFolded?'right':'chevron',isFolded?'展开域名':'收起域名');
    const primary=button('domain'+(host===domain&&!endpoint?' active':''),'',()=>{
      host=(host===domain && !endpoint)?'':domain; endpoint='';applyFilters();
    },'host',domain);
    primary.append(el('span','',domain),el('span','count',[...group.values()].reduce((sum,item)=>sum+item.count,0)));
    heading.append(fold,primary);sections.append(heading);
    if(isFolded)continue;
    for(const [key,{r,count}] of [...group].sort((a,b)=>a[1].r.path.localeCompare(b[1].r.path))) {
      const b=button('endpoint'+(key===endpoint?' active':''),'',()=>{
        if(endpoint===key){host=endpoint='';}else{host=domain;endpoint=key;}
        applyFilters();
      },null,r.method+' '+r.path);
      b.append(methodBadge(r),el('span','epPath',r.path),el('span','count',count));
      sections.append(b);
    }
  }
  $('endCount').textContent=num;
  if(!groups.size)sections.append(blank('暂无接口','等待匹配的请求'));
  nav.replaceChildren(sections);nav.scrollTop=scroll;
}
function effectLabels(fx){
  if(!fx)return [];
  const labels=[];
  if(fx.file)labels.push('本地映射');
  if(fx.remote)labels.push('远程映射');
  if(fx.script)labels.push('脚本');
  if(fx.frames?.length || (fx.response?.length && !fx.error))labels.push('改写');
  if(fx.skipped)labels.push('未改写');
  return labels;
}
function rowElement(r) {
  const b=button('flow'+(r.id===selected?.id?' selected':''),'',()=>pick(r),null,
    r.method+' '+r.host+r.path+' · '+r.started+' · #'+r.id);
  b.id='row-'+r.id;
  b.setAttribute('role','option');b.tabIndex=-1;
  b.setAttribute('aria-selected',String(selected?.id===r.id));
  const req=el('div','req'), line=el('div','mainline'), sub=el('div','subline');
  line.append(methodBadge(r),el('span','urlText',r.path));
  sub.append(el('span','',clock(r.started)), el('span','','#'+r.id));
  if(r.stream)sub.append(el('span','mode','SSE '+r.frameCount+' 帧'));
  if(r.action!=='forward') {
    const labels=r.badges.length?r.badges:[actions[r.action]||r.action];
    sub.append(el('span','mode',labels.join(' · ')));
  }
  if(r.issue)sub.append(el('span','issue',r.issue));
  if(!r.issue && !r.stream && r.action==='forward')sub.append(el('span','ellipsis',r.host));
  req.append(line,sub);
  const slow=r.duration_ms>=1000?' slow':'';
  const bar=el('span','latency'+slow), fill=el('i');
  fill.style.width=Math.min(100,Math.max(3,r.duration_ms/10))+'%';
  bar.append(fill);
  b.append(req,statusBadge(r),el('span','duration'+slow,ms(r.duration_ms)),bar);
  return b;
}
function lockSelection() {
  follow=false;
  $('follow').classList.remove('on');
  $('follow').setAttribute('aria-pressed','false');
}
function pick(r) {
  lockSelection();
  $('work').classList.add('show');
  const prev=$('row-'+selected?.id);
  if(prev){prev.classList.remove('selected');prev.setAttribute('aria-selected','false');}
  selected=r;
  const cur=$('row-'+r.id);
  if(cur){cur.classList.add('selected');cur.setAttribute('aria-selected','true');cur.scrollIntoView({block:'nearest'});}
  inspect(r);
}
function update(resetScroll=false) {
  const rows=records.filter(matches);
  sidebar(rows);
  visible=rows.filter(r=>modes[filterMode][2](r) && (!host||host===r.host) && (!endpoint||endpoint===targetKey(r)));
  const prev=selected;
  if(follow || !visible.includes(selected))selected=visible[visible.length-1]||null;
  visible.sort((a,b)=>direction*((a[sort]||0)-(b[sort]||0))||b.id-a.id);
  $('follow').classList.toggle('on',follow);
  $('follow').setAttribute('aria-pressed',String(follow));
  $('count').textContent=visible.length+' / '+pageLimit;
  $('count').title='当前匹配 '+visible.length+' 条，列表最多保留最近 '+pageLimit+' 条请求';
  $('reset').disabled=!(quickFilter.length||clauses.childElementCount>1||clauses.querySelector("input:not(:checked)[type=checkbox]")||host||filterMode||filters.some(k=>$(k).value));
  const list=$('list');
  const scroll=resetScroll?0:list.scrollTop;
  const anchor=scroll>0 && !follow ? document.elementFromPoint(list.getBoundingClientRect().left+10,list.getBoundingClientRect().top+8)?.closest('.flow'):null;
  const offset=anchor?.offsetTop;
  const frag=document.createDocumentFragment();
  for(const r of visible) frag.append(rowElement(r));
  if(!visible.length) {
    const hint=paused?'恢复更新后可接收新请求':(endpoint||host)?'等待 '+(endpoint||host):'新请求匹配后会自动显示';
    const n=records.length?blank('没有匹配的请求',hint,'search'):
      blank(cleared?'请求列表已清空':'等待抓包记录',hint,'pulse');
    if(!$('reset').disabled)n.append(button('btn','重置筛选',reset));
    frag.append(n);
  }
  list.replaceChildren(frag);
  const moved=anchor&&$(anchor.id);
  list.scrollTop=moved?scroll+moved.offsetTop-offset:scroll;
  if(follow && selected && sort!=='id')$('row-'+selected.id)?.scrollIntoView({block:'nearest'});
  if(follow && sort==='id')list.scrollTop=direction<0?0:list.scrollHeight;
  if(prev!==selected || !selected)inspect(selected);
  $('footCount').textContent='显示 '+visible.length+' / '+records.length+' 条'+(dropped?' · 已移出 '+dropped+' 条':'')+(missed?' · 已跳过 '+missed+' 条':'');
  $('footSession').textContent=selected?'会话 '+selected.session:'';
  const latest=records[records.length-1];
  $('last').textContent=latest?'最近请求 '+clock(latest.started):'';
}


// Keep integers such as file IDs and trace_id precise in the viewer and clipboard.
function parseData(raw) {
  return JSON.parse(raw, (key,value,ctx)=>{
    if(typeof value==='number' && !Number.isSafeInteger(value) && ctx?.source && JSON.rawJSON)
      return JSON.rawJSON(ctx.source);
    return value;
  });
}
const missing={
  empty:'响应正文为空',unavailable:'没有可用正文',too_large:'正文超过记录上限，代理仅保存了摘要。',
  omitted:'当前内容类型没有记录正文，可查看标头。',invalid_or_unsupported:'正文解析失败或编码不受支持。'
};
function responseContent(data) {
  const r=data.response;
  if(data.sse)return data.sse.frames.map(f=>Object.hasOwn(f,'data')?f.data:{error:f.error||'invalid_json'});
  return r && Object.hasOwn(r,'body')?r.body:undefined;
}
function fields(pairs) {
  // Compact repeated query/header/form values without losing any of them.
  const out=Object.create(null);
  for(const [key,val] of pairs||[]){
    if(!Object.hasOwn(out,key))out[key]=val;
    else if(Array.isArray(out[key]))out[key].push(val);
    else out[key]=[out[key],val];
  }
  return out;
}
function requestContent(req) {
  if(!req)return undefined;
  const result={method:req.method,url:req.scheme+'://'+req.host+
    ((req.scheme==='https'&&req.port===443)||(req.scheme==='http'&&req.port===80)?'':':'+req.port)+req.path};
  if(req.query?.length)result.query=fields(req.query);
  if(Object.hasOwn(req,'body'))result.body=req.kind==='form'?fields(req.body):req.body;
  else if(req.kind!=='empty')result.kind=req.kind;
  if(req.headers)result.headers=fields(req.headers);
  return result;
}
let data=null, streamView;
function inspect(row) {
  $('empty').hidden=!!row;
  $('inspector').hidden=!row;
  if(!row) {
    data=null; $('panes').replaceChildren();$('work').classList.remove('show','wide');split=expanded=false;
    return;
  }
  if(tab==='before')tab='response';
  data=parseData(row.data);
  streamView={choice:'all',search:''};
  $('verb').className=methodClass(row.method);$('verb').textContent=row.method;
  $('path').textContent=row.path;$('path').title=row.path;
  $('copyUrl').onclick=()=>copy((data.origin||'https://'+row.host)+row.path);
  const meta=$('meta');
  meta.replaceChildren(statusBadge(row));
  function metric(text,glyph,title) {
    const n=el('span');
    if(glyph)n.append(icon(glyph));
    n.append(document.createTextNode(text));n.title=title||text;meta.append(n);
  }
  metric(row.host,'host');
  metric(ms(row.duration_ms),'time',row.duration_ms+' ms');
  if(data.response?.bytes!=null)metric(formatBytes(data.response.bytes),null,data.response.bytes+' B');
  metric(row.device);
  metric('#'+row.id+' · '+clock(row.started),null,new Date(row.started).toLocaleString());
  const route=$('route');
  route.hidden=!row.rule && !data.target && row.action==='forward';
  const via=[...(row.badges.length?row.badges:[actions[row.action]||row.action]),row.rule];
  if(data.test_account)via.push('测试账号');
  if(data.effects?.file)via.push(data.effects.file);
  if(data.target)via.push(data.target);
  if(data.peer && data.target)via.push(data.peer.join(':'));
  route.title=via.filter(Boolean).join('  ·  ');
  route.replaceChildren(icon('route'),el('span','',route.title));
  const hints=[];
  if(data.effects?.skipped)hints.push('已匹配规则，未改写 · '+data.effects.skipped);
  if(row.error)hints.push(row.error);
  const s=data.sse;
  if(s?.auto_framed)metric('自动拼帧',null,'已根据流中的结束标记合并消息');
  if(s?.incomplete)hints.push('代理标记流未完整结束');
  if(s?.capture_stopped==='capture_bytes'){
    hints.push('记录达到 capture_bytes 上限，后续内容仍透传。调大 profile 中的上限后重启代理并重新抓取');
  }else if(s?.capture_stopped)hints.push('已停止记录后续内容 · '+s.capture_stopped);
  if(s?.edit_skipped)hints.push('已跳过改写 · '+s.edit_skipped);
  if(s?.frames.length>1 && s.events.length===s.frames.length &&
     s.frames.every(f=>f.error==='invalid_json' && f.parts===1) && !s.events.some(e=>e.end)){
    hints.push('逐条解析 JSON 均失败。若一个 JSON 拆成多条消息，请检查命中规则的 sse.end_marker 并重新抓取');
  }else if(s?.frames.some(f=>f.error))hints.push('有业务帧解析失败');
  if(row.issue.startsWith('业务码'))hints.push(row.issue);
  $('notice').hidden=!hints.length;
  $('notice').textContent=hints.join(' · ');
  $('notice').classList.toggle('bad',!!(row.error||row.issue));
  $('footSession').textContent='会话 '+row.session;
  if(!split && tab==='sse' && !s)tab='response';
  drawPanes();
}
function drawPanes() {
  if(!data)return;
  updateCurlButton();
  const s=data.sse;
  $('work').classList.toggle('wide',expanded||split);
  $('wide').classList.toggle('on',expanded||split);
  $('wide').replaceChildren(icon(expanded||split?'close':'expand'));
  $('wide').setAttribute('aria-label',expanded||split?'还原布局':'展开详情');
  $('wide').title=expanded||split?'还原布局 (Esc)':'展开详情';
  $('split').classList.toggle('on',split);$('split').setAttribute('aria-pressed',String(split));
  const tabs=$('tabs'), panes=$('panes');
  panes.replaceChildren();tabs.replaceChildren();tabs.hidden=split;
  const req=requestContent(data.request), resp=responseContent(data);
  const reason=missing[data.response?.kind]||selected.error||'没有响应数据';
  if(split) {
    panes.append(viewer(req,'请求'),viewer(resp,'响应',s,reason));
    return;
  }
  const names={response:'响应',request:'请求',headers:'标头'};
  if(data.effects)names.effects='改写明细';
  if(s)names.sse='SSE '+s.frames.length+' 帧';
  if(data.before_request||data.before_response)names.before='改写前';
  names.all='完整记录';
  if(!Object.hasOwn(names,tab))tab='response';
  for(const [key,title] of Object.entries(names)){
    const btn=button(tab===key?'active':'',title,()=>{tab=key;drawPanes();});
    btn.setAttribute('aria-pressed',String(tab===key));
    tabs.append(btn);
  }
  switch(tab){
    case 'response':panes.append(viewer(resp,'',s,reason));break;
    case 'request':panes.append(viewer(req));break;
    case 'headers':panes.append(viewer({request:fields(data.request?.headers),response:fields(data.response?.headers)}));break;
    case 'sse':panes.append(viewer(s,'',s,'',true));break;
    case 'effects':{
      const fx=data.effects;
      const log={'命中规则':fx.rule,'处理方式':selected.badges.join(' · ')||actions[fx.action]};
      if(fx.file)log['本地文件']=fx.file;
      if(fx.upstream===false)log['访问上游']=false;
      if(fx.remote)log['远程映射']={目标:fx.remote,地址:fx.destination,测试账号:!!data.test_account};
      if(fx.delay_ms)log['延迟毫秒']=fx.delay_ms;
      if(fx.script)log['脚本步骤']=fx.script;
      if(fx.replace?.length)log['替换路径']=fx.replace;
      if(fx.skipped)log['未改写原因']=fx.skipped;
      if(fx.error)log['错误']=fx.error;
      if(fx.frames?.length)log['SSE 改写帧']=fx.frames;
      if(fx.response)log['响应改动']=fx.response;
      if(fx.request)log['请求改动']=fx.request;
      if(fx.upstream===false)log['本地返回']=data.response;
      panes.append(viewer(log));break;
    }
    case 'before':panes.append(viewer({request:data.before_request,response:data.before_response}));break;
    case 'all':{
      const {search,stream,frameCount,issue,url,badges,data:raw,...summary}=selected;
      panes.append(viewer({...summary,...data}));break;
    }
  }
}
// Navigation stays with the selected request when switching to split view or SSE details.
function framePicker(sse, info, view, bodies, selectValue) {
  const {frames}=sse, strip=el('div','controls frames'), rail=el('div','frameRail');
  strip.setAttribute('role','group');
  strip.setAttribute('aria-label','业务帧视图');
  const menu=el('label','frameMenu'), caption=el('span'), choose=el('select');
  choose.setAttribute('aria-label','选择业务帧');
  menu.append(caption,icon('chevron'),choose);
  function add(value,label,note,title,cls='') {
    const b=button('frameButton '+cls,label,()=>show(value),null,title);
    if(note)b.append(el('small','',note));
    b.dataset.frame=value;
    b.setAttribute('aria-pressed','false');
    return b;
  }
  const all=info?'完整 SSE':'合并查看';
  choose.add(new Option(info?all:'全部业务帧','all'));
  strip.append(add('all',all,'',info?'查看事件、业务帧和结束信息':'按到达顺序查看全部业务帧，保留每帧的完整字段'),rail);
  const tabs=frames.map((f,i)=>{
    const label='第 '+(i+1)+' 帧', time=ms(f.at_ms);
    const note=f.error?'解析失败':time;
    const detail=[label,time,f.parts+' 个片段',f.error,f.changed?.length?'已改写':''].filter(Boolean);
    choose.add(new Option(label+' · '+note,String(i)));
    const b=add(String(i),label,note,detail.join(' · '),f.error?'invalid':'');
    rail.append(b);
    return {b,note};
  });
  // Concatenate only a common list, without inventing rules for conflicting fields.
  if(frames.length>1 && frames.every(f=>Array.isArray(f.data?.data))) {
    const count=frames.reduce((n,f)=>n+f.data.data.length,0);
    rail.append(add('joined','拼接 data',count+' 项','按顺序拼接各帧的 data 数组，保留重复项'));
    choose.add(new Option('拼接 data · '+count+' 项','joined'));
  }
  if(sse.footer)choose.add(new Option('结束信息','footer'));
  choose.add(new Option('事件时间','events'));
  strip.append(menu);
  function show(value) {
    choose.value=value;
    view.choice=value;
    const meta=value==='events'||value==='footer';
    caption.textContent=meta?choose.selectedOptions[0].text:'更多';
    menu.classList.toggle('active',meta);
    strip.querySelector('[aria-pressed="true"]')?.setAttribute('aria-pressed','false');
    const active=strip.querySelector('[data-frame="'+value+'"]');
    if(active){
      active.setAttribute('aria-pressed','true');
      if(active.parentNode===rail)requestAnimationFrame(()=>active.scrollIntoView({block:'nearest',inline:'nearest'}));
    }
    selectValue(value);
  }
  choose.onchange=()=>show(choose.value);
  // Count once per search, even if the user steps through multiple large frames.
  let previous='';
  function highlight(query) {
    if(view.choice==='events'||view.choice==='footer')query='';
    const joined=view.choice==='joined';
    const key=query && (joined?'data:':'frame:')+query;
    if(key===previous)return;
    previous=key;
    tabs.forEach(({b,note},i)=>{
      let count=0;
      if(query) {
        const value=joined?frames[i].data.data:bodies[i];
        const str=displayText(value).toLowerCase();
        let pos=0;
        while((pos=str.indexOf(query,pos))>=0){count++;pos+=query.length;}
      }
      b.classList.toggle('found',count>0);
      b.lastElementChild.textContent=query && !frames[i].error?count+' 处':note;
      b.setAttribute('aria-label',b.title+(query?' · 匹配 '+count+' 处':''));
    });
  }
  return {strip,show,highlight};
}

const displayText=value=>typeof value==='string'?value:JSON.stringify(value,null,2);

function viewer(initial,label='',sse=null,reason='',info=false) {
  const pane=el('section','pane');
  if(label){
    const caption=el('div','paneLabel');
    caption.append(el('b','',label),el('span','count',label==='请求'?selected.method:'HTTP '+(selected.status||'—')));
    pane.append(caption);
  }
  if(sse) {
    const m=el('div','metrics');
    const entries=[['首个事件',ms(sse.first_event_ms)],['首个业务帧',ms(sse.first_frame_ms)],
      ['总耗时',ms(sse.total_ms)],['事件 / 帧',sse.events.length+' / '+sse.frames.length]];
    for(const [key,val] of entries){
      const n=el('div');n.append(el('span','',key),el('b','',val));m.append(n);
    }
    pane.append(m);
  }
  if(initial===undefined){
    pane.append(blank('无正文',reason,'code'));
    return pane;
  }
  const bar=el('div','controls'), area=el('div','code');
  let current=initial,wrap=true,folded=new Set(),text='',hits=[],hit=-1,matched='',searchTimer;
  if(!sse)bar.append(el('span','hint',typeof current==='string'?'TEXT':'JSON'));
  const search=el('label','search'),input=el('input'),counter=el('span','counter');
  input.type='search';input.placeholder='查找字段或值';input.spellcheck=false;
  input.setAttribute('aria-label','查找'+label+'字段或值');
  search.append(icon('search'),input,counter);
  const prev=button('icon prev','',()=>advance(-1),'chevron','上一个匹配 (Shift+Enter)');
  const next=button('icon','',()=>advance(1),'chevron','下一个匹配 (Enter)');
  const wrapBtn=button('icon on','',()=>{
    wrap=!wrap;area.classList.toggle('wrap',wrap);wrapBtn.classList.toggle('on',wrap);
  },'rows','自动换行');
  const compact=button('icon','',()=>{
    if(folded.size)folded.clear();
    else for(const [n] of blocks)if(n>0)folded.add(n);
    input.value='';paint();
  },'tree','折叠或展开全部子节点');
  const copyBtn=button('plain','复制',()=>copy(text),'copy','复制完整内容');
  bar.append(search,prev,next,el('div','space'),compact,wrapBtn,copyBtn);
  area.classList.add('wrap');
  let lines=[],blocks=new Map(),chunks=[],activeMark;
  const view=sse && streamView;
  let picker;
  if(sse) {
    input.value=view.search;
    const bodies=info?sse.frames:initial;
    picker=framePicker(sse,info,view,bodies,value=>{
      if(value==='all')current=initial;
      else if(value==='joined')current=sse.frames.flatMap(f=>f.data.data);
      else if(value==='events'||value==='footer')current=sse[value];
      else current=bodies[+value];
      clearTimeout(searchTimer);
      folded.clear();
      render();
    });
    pane.append(picker.strip);
  }
  pane.append(bar,area);
  function render(){
    text=displayText(current);
    area.scrollTop=0;
    lines=text.split('\n');
    blocks=new Map();
    if(typeof current!=='string' && text.length<=1500000){
      const stack=[];
      for(let i=0;i<lines.length;i++){
        const end=lines[i].slice(-1);
        if(end==='{'||end==='[')stack.push(i);
        else if(/^\s*[\]}]/.test(lines[i]) && stack.length)blocks.set(stack.pop(),i);
      }
    }
    compact.disabled=blocks.size<=1;
    paint();
  }
  // Keep large responses scrollable without laying out a single multi-megabyte text node.
  // Search counts offsets across the entire response, but only materializes the active mark.
  function chunkText(frag){
    const pattern=matched && new RegExp(matched.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'gi');
    for(let start=0;start<text.length;){
      let end=start;
      for(let i=0;i<128 && end-start<16384;i++){
        const newline=text.indexOf('\n',end);
        if(newline<0){end=text.length;break;}
        end=newline+1;
      }
      const part=text.slice(start,end), pre=el('pre','text chunk',part);
      const chunk={pre,part,first:hits.length};
      if(pattern){
        for(const m of part.matchAll(pattern))hits.push(m.index);
      }
      chunks.push(chunk);
      frag.append(pre);
      start=end;
    }
  }
  function advance(step) {
    if(!hits.length)return;
    if(activeMark)activeMark.classList.remove('current');
    hit=(hit+step+hits.length)%hits.length;
    if(chunks.length){
      if(activeMark)activeMark.replaceWith(activeMark.textContent);
      const {pre,part}=chunks.findLast(c=>c.first<=hit);
      const start=hits[hit],end=start+matched.length;
      activeMark=el('mark','',part.slice(start,end));
      pre.replaceChildren(part.slice(0,start),activeMark,part.slice(end));
    }else activeMark=hits[hit];
    activeMark.classList.add('current');
    requestAnimationFrame(()=>activeMark?.scrollIntoView({block:'center',inline:'nearest'}));
    counter.textContent=(hit+1)+'/'+hits.length;
  }
  function addMatch(parent,str,start,len){
    const m=el('mark','',str.slice(start,start+len));
    hits.push(m);parent.append(m);
  }
  function put(parent,str) {
    if(!matched){parent.append(document.createTextNode(str));return;}
    const lower=str.toLowerCase();
    let from=0,idx;
    while((idx=lower.indexOf(matched,from))>=0){
      if(idx>from)parent.append(document.createTextNode(str.slice(from,idx)));
      addMatch(parent,str,idx,matched.length);
      from=idx+matched.length;
    }
    if(from<str.length)parent.append(document.createTextNode(str.slice(from)));
  }
  function paint(){
    if(view)view.search=input.value;
    matched=input.value.toLowerCase();
    picker?.highlight(matched);
    hits=[];hit=-1;chunks=[];activeMark=null;
    const frag=document.createDocumentFragment();
    if(text.length>1500000 || (lines.length>6000 && (!folded.size || matched)) ||
        (typeof current==='string' && text.length>65536)) {
      chunkText(frag);
    }else if(typeof current==='string'){
      const pre=el('pre','text');put(pre,text);frag.append(pre);
    }else{
      for(let i=0;i<lines.length;i++){
        const n=i, line=lines[i], row=el('div','line'), ln=el('span','ln',i+1);
        const isFolded=!matched&&folded.has(i);
        function toggle(){
          if(folded.has(n))folded.delete(n);else folded.add(n);
          const offset=row.getBoundingClientRect().top;paint();
          const after=area.querySelector('[data-line="'+n+'"]');
          if(after)area.scrollTop+=after.getBoundingClientRect().top-offset;
        }
        if(!matched&&blocks.has(i)){
          ln.append(button('toggle','',toggle,isFolded?'right':'chevron',isFolded?'展开':'折叠'));
        }else ln.append(el('span','pad'));
        const code=el('code');
        row.dataset.line=i;
        if(matched)put(code,line);
        else {
          const tokens=/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|true|false|null/g;
          let from=0;
          for(const m of line.matchAll(tokens)){
            const val=m[0], end=m.index+val.length;
            if(m.index>from)code.append(document.createTextNode(line.slice(from,m.index)));
            const cls=val==='"[REDACTED]"'?'mask':val[0]==='"'?(line[end]===':'?'k':'s'):/^[-\d]/.test(val)?'n':'b';
            code.append(el('span',cls,val));from=end;
          }
          if(from<line.length)code.append(document.createTextNode(line.slice(from)));
        }
        if(isFolded){
          const finish=blocks.get(i), ellipsis=button('collapsed','… '+(finish-i-1)+' 行',toggle);
          code.append(ellipsis,document.createTextNode(lines[finish].trimStart()));
          i=finish;
        }
        row.append(ln,code);frag.append(row);
      }
    }
    area.replaceChildren(frag);
    prev.disabled=next.disabled=!hits.length;
    counter.textContent=matched?'0/0':'';
    if(hits.length)advance(1);
    compact.classList.toggle('on',!!folded.size);
  }
  input.oninput=()=>{clearTimeout(searchTimer);searchTimer=setTimeout(paint,120);};
  input.onkeydown=e=>{
    if(e.key==='Enter'){e.preventDefault();clearTimeout(searchTimer);if(matched!==input.value.toLowerCase())paint();else advance(e.shiftKey?-1:1);}
    if(e.key==='Escape'){e.stopPropagation();input.value='';paint();}
  };
  if(picker)picker.show(view.choice);else render();
  return pane;
}


function setConnection(cls,title) {
  $('connection').className='connection '+cls;
  $('connection').textContent=title;
}
function addRecord(row) {
  const detail=JSON.parse(row.data);
  row.stream=!!detail.sse;
  row.frameCount=detail.sse?.frames.length;
  const request=detail.before_request||detail.request;
  const query=new URLSearchParams(request?.query||[]).toString();
  row.url=(detail.origin||'https://'+row.host)+row.path+(query?'?'+query:'');
  row.badges=effectLabels(detail.effects);
  row.issue=issueOf(detail);
  row.search=[row.host,row.path,row.method,row.status,row.device,row.action,row.rule,row.issue,row.id,row.session,row.url,...row.badges,detail.target,actions[row.action]].join(' ').toLowerCase();
  records.push(row);
  cursor=row.id;
  memory+=row.data.length*2;
  for(const id of ['device','method']){
    if(!Array.from($(id).options).some(o=>o.value===row[id]))$(id).add(new Option(row[id],row[id]));
  }
  while(records.length>1 && (records.length>pageLimit || memory>byteLimit)){
    memory-=records.shift().data.length*2;dropped++;
  }
}
for (const name of ['pointerdown','wheel','focusin']) {
  $('inspector').addEventListener(name,lockSelection,{passive:true});
}
$('list').addEventListener('wheel',lockSelection,{passive:true});
let revision=0,clearing=false;
async function readFlows(tail) {
  const res=await fetch('/api/flows?after='+cursor+'&tail='+tail,{
    headers:{'X-AppCap-View':'1'},cache:'no-store',signal:AbortSignal.timeout(6500)
  });
  if(!res.ok)throw new Error(String(res.status));
  return res.json();
}
async function poll(){
  if(fetching || paused || clearing)return;
  clearTimeout(timer);
  fetching=true;
  const version=revision;
  let delay=600;
  try{
    const delta=await readFlows(pageLimit);
    if(version!==revision)return;
    if(delta.latest<cursor){
      sessionStorage.removeItem(clearKey);
      records=[];cursor=memory=dropped=missed=0;selected=null;cleared=false;delay=50;
      toast('记录库已更换，正在重新载入');
      update(true);
    }
    if(delta.flows.length){
      if(cursor)missed+=delta.flows[0].id-cursor-1;
      for(const row of delta.flows) addRecord(row);
      update();
      if(cursor<delta.latest)delay=20;
    }
    setConnection('live','实时更新');
  }catch(e){
    if(version===revision)setConnection('off',e.message==='503'?'等待抓包库':'重连中');
    delay=1800;
  }finally{
    fetching=false;
    if(!paused)timer=setTimeout(poll,version===revision?delay:0);
  }
}
const curlButton=$('copyCurl');
const curlUnavailable={
  disabled:['未开启复制','抓取时未开启复制。请给 appcap start 加上 --local-curl 后重新抓包。'],
  blocked:['请求已拦截','代理已拦截此请求，未保留可复制的原文。请检查命中的规则。'],
  oversize:['请求过大','该请求超过复制缓存的容量上限，未保留原文。'],
  ended:['会话已结束','原抓包会话已结束。请在当前代理会话重新抓包。'],
  expired:['原文已过期','原文已过期或被新请求挤出缓存。请重新抓包后尽快复制。'],
  legacy:['原文不可用','旧记录没有可用的复制会话。请用 --local-curl 启动代理并重新抓包。']
};
function updateCurlButton(){
  const original=!split && tab==='before' && data.before_request;
  const [label,reason]=curlUnavailable[selected.curlIssue||data.curl_status]||[];
  curlButton.dataset.variant=original?'original':'current';
  curlButton.querySelector('span').textContent=label||(original?'复制原始 cURL':'复制为 cURL');
  curlButton.classList.toggle('unavailable',!!reason);
  const what=original?'原始请求':data.before_request?'改写后的请求':'请求';
  const count=data.curl_test_headers;
  const detail=!original && count!=null?'，保留 '+count+' 个测试头':'';
  curlButton.title=reason||('复制'+what+detail+'。可能含登录凭据，仅供本机调试。');
}
curlButton.onclick=async()=>{
  lockSelection();
  const row=selected, variant=curlButton.dataset.variant, status=data.curl_status;
  const issue=row.curlIssue||status;
  if(curlUnavailable[issue])return toast(curlUnavailable[issue][1],5000);
  const what=variant==='original'?'原始请求':data.before_request?'改写后请求':'请求';
  curlButton.disabled=true;
  try {
    const res=await fetch('/api/copy-curl/'+row.session+'/'+row.id+'/'+variant,{
      method:'POST',headers:{'X-AppCap-View':'1'},referrerPolicy:'same-origin',
      signal:AbortSignal.timeout(6500)
    });
    if(res.status===204){
      toast('已复制 #'+row.id+' '+what+'的 cURL，可能含凭据，请勿直接转发');
    } else if(res.status===409 || res.status===410){
      row.curlIssue=res.status===410?'expired':status==='cached'?'ended':'legacy';
      if(selected===row)updateCurlButton();
      toast(curlUnavailable[row.curlIssue][1],5000);
    } else {
      toast('无法复制，请检查本机代理和剪贴板。',5000);
    }
  } catch {
    toast('连接本机服务失败，请检查 AppCap 是否正在运行。',5000);
  } finally {
    curlButton.disabled=false;
  }
};
$('pause').onclick=()=>{
  paused=!paused;revision++;clearTimeout(timer);
  $('pause').replaceChildren(icon(paused?'play':'pause'),document.createTextNode(paused?'恢复更新':'暂停更新'));
  $('pause').classList.toggle('on',paused);
  setConnection(paused?'paused':'',paused?'已暂停':'同步中');
  if(!paused)poll();
};
$('clear').onclick=async()=>{
  revision++;clearTimeout(timer);
  clearing=$('clear').disabled=true;
  try {
    // Include rows waiting behind a paused view or a partially loaded batch.
    const {latest}=await readFlows(0);
    sessionStorage.setItem(clearKey,String(latest));
    cursor=latest;records=[];cleared=true;memory=dropped=missed=0;
    update(true);
    toast('已清空请求列表，保留筛选和抓包记录');
  } catch {
    toast('未能清空列表，请重试');
  } finally {
    clearing=$('clear').disabled=false;
    if(!paused)poll();
  }
};
function layout() {
  if(!data)return;
  split=expanded=false;
  drawPanes();
}
$('wide').onclick=()=>{
  if(split||expanded)layout();
  else {expanded=true;drawPanes();}
};
$('split').onclick=()=>{split=!split;drawPanes();};
$('back').onclick=()=>{$('work').classList.remove('show');layout();};
$('reset').onclick=reset;
$('combine').onchange=applyFilters;
window.addEventListener('hashchange',loadPath);
for(const id of filters)$(id).onchange=applyFilters;
$('follow').onclick=()=>{follow=!follow;update(follow);};
for(const b of document.querySelectorAll('[data-sort]')){
  b.dataset.base=b.textContent.split(' ')[0];
  b.onclick=()=>{
    direction=sort===b.dataset.sort?-direction:-1;sort=b.dataset.sort;
    for(const other of document.querySelectorAll('[data-sort]'))
      other.textContent=other.dataset.base+(b===other?(direction<0?' ↓':' ↑'):'');
    follow=false;update(true);
  };
}
document.addEventListener('keydown',e=>{
  if(e.target.matches('input,select')||e.ctrlKey||e.metaKey||e.altKey)return;
  if(e.key==='/'){e.preventDefault();clauses.querySelector('input[type=search]:enabled')?.select();}
  if(e.key==='Escape')$('back').click();
  if(visible.length && !expanded && !split && ['ArrowDown','ArrowUp','j','k'].includes(e.key)){
    e.preventDefault();
    const step=['ArrowDown','j'].includes(e.key)?1:-1;
    pick(visible[Math.min(visible.length-1,Math.max(0,visible.indexOf(selected)+step))]);
  }
});
window.matchMedia('(max-width:740px)').addEventListener('change',layout);
loadPath();poll();
