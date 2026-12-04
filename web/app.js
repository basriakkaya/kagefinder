'use strict';
/* KageFinder paneli. Bütün metinler textContent ile yazılır; sunucudan gelen
   hiçbir değer HTML olarak yorumlanmaz. Metinler i18n.js üzerinden iki dillidir. */
const BRAND={github:'https://github.com/basriakkaya/kagefinder',email:'basriakkaya@pm.me',sites:['kageterm.com','kageai.tech']};
const $=id=>document.getElementById(id);
function h(tag,props,...kids){
  const n=document.createElement(tag);
  for(const k in props||{}){const v=props[k];if(v==null||v===false)continue;
    if(k==='class')n.className=v;else if(k==='text')n.textContent=v;else if(k.startsWith('on'))n.addEventListener(k.slice(2),v);
    else if(k==='style')n.style.cssText=v;else n.setAttribute(k,v===true?'':v)}
  for(const c of kids.flat())if(c!=null&&c!==false)n.append(c);
  return n;
}
const ICONS={
  overview:'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z',hosts:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.500 2.500 3.800 5.500 3.800 9s-1.300 6.500-3.800 9c-2.500-2.500-3.800-5.500-3.800-9S9.500 5.500 12 3z',
  services:'M4 5h16v6H4zM4 13h16v6H4zM7.500 8h.01M7.500 16h.01',api:'M6 4v10a4 4 0 0 0 4 4h4M6 9h8M14 6.500v5M14 15.500v5',
  findings:'M12 3l8 3v6c0 4.500-3.200 7.800-8 9-4.800-1.200-8-4.500-8-9V6zM12 8.500v4.500M12 16h.01',jobs:'M3 12h4l3-8 4 16 3-8h4',
  scope:'M12 3v3M12 18v3M3 12h3M18 12h3M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z',settings:'M4 7h10M18 7h2M4 17h4M12 17h8M16 5v4M10 15v4',search:'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-3.500-3.500',
  x:'M6 6l12 12M18 6 6 18',play:'M7 5l12 7-12 7z',stop:'M7 7h10v10H7z',plus:'M12 5v14M5 12h14',upload:'M12 16V5M7 9.500l5-5 5 5M5 19h14',
  refresh:'M20 12a8 8 0 1 1-2.300-5.700M20 4v5h-5',copy:'M9 9h10v11H9zM5 15V4h10',ext:'M14 5h5v5M19 5l-8 8M11 7H5v12h12v-6',pause:'M8 5v14M16 5v14',info:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v6M12 7.500h.01'};
function icon(name){const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('class','ic');s.setAttribute('aria-hidden','true');
  const p=document.createElementNS('http://www.w3.org/2000/svg','path');p.setAttribute('d',ICONS[name]);s.append(p);return s}

/* ---- Sabitler ---- */
const CLASSES=[{k:'2',label:'2xx',c:'var(--ok)'},{k:'3',label:'3xx',c:'var(--redir)'},{k:'403',label:'403',c:'var(--deny)'},{k:'4',label:'4xx',c:'var(--client)'},{k:'5',label:'5xx',c:'var(--server)'},{k:'1',label:'1xx',c:'var(--info)'}];
const CLS=Object.fromEntries(CLASSES.map(c=>[c.k,c]));
const DNSC={cozuldu:'var(--ok)','kayit-yok':'var(--info)',nxdomain:'var(--client)',hata:'var(--server)','yanit-yok':'var(--deny)'};
const JOBC={bekliyor:'var(--info)',calisiyor:'var(--eye)',tamamlandi:'var(--ok)',eksik:'var(--deny)',basarisiz:'var(--server)',iptal:'var(--info)'};
const STEPC={bekliyor:'var(--line2)',calisiyor:'var(--eye)',tamam:'var(--ok)',hata:'var(--server)',kota:'var(--deny)',atlandi:'var(--info)',iptal:'var(--info)'};
const SEVC={high:'var(--server)',medium:'var(--deny)',low:'var(--redir)'},SEV_ORDER={high:0,medium:1,low:2};
const METHOD_C={GET:'var(--ok)',POST:'var(--redir)',PUT:'var(--deny)',PATCH:'var(--deny)',DELETE:'var(--server)'};
const CHGC={devralma:'var(--server)',host:'var(--redir)',servis:'var(--ok)',durum:'var(--deny)',dns:'var(--client)',sertifika:'var(--info)'};
const LIGHTS=[[0,()=>T('Kapalı')],[30,()=>T('30 dakikada bir')],[60,()=>T('Saatte bir')],[180,()=>T('3 saatte bir')],[360,()=>T('6 saatte bir')]];
const INTERVALS=[[0,()=>T('Yalnız elle')],[1,()=>T('Saatte bir')],[3,()=>T('3 saatte bir')],[6,()=>T('6 saatte bir')],[12,()=>T('12 saatte bir')],[24,()=>T('Günde bir')],[72,()=>T('3 günde bir')],[168,()=>T('Haftada bir')]];
const TEMPLATE='observed_at,url,status\n';
const DEFAULT_OPT={Recursive:true,Permute:true,Brute:'temel',TLS:true,Archive:true,Amass:false,Learn:true,Mine:true,Takeover:true,VHost:false,Crawl:true,Shots:true,Notify:true,Deep:false,ASN:false,PortScan:''};

/* ---- Durum ---- */
const store={get(k,d){try{const v=localStorage.getItem('kf.'+k);return v==null?d:JSON.parse(v)}catch{return d}},set(k,v){try{localStorage.setItem('kf.'+k,JSON.stringify(v))}catch{}}};
const blankSvc=()=>({q:'',cls:'',proto:'',src:'',changed:false,tab:'table'});
const S={meta:null,pid:store.get('pid',''),data:null,view:'overview',online:null,clock:0,
  f:{svc:blankSvc(),host:{q:'',dns:'',src:'',tab:'hosts'},api:{q:'',method:'',kind:'',tab:'paths'},find:{q:''}}};
const project=()=>S.meta?.Projects?.find(p=>p.ID===S.pid)||null;
const activeJob=pid=>S.meta?.Jobs?.find(j=>j.Project===pid&&(j.State==='calisiyor'||j.State==='bekliyor'))||null;

/* ---- Biçimlendirme ---- */
const loc=()=>LANG==='tr'?'tr-TR':'en-GB';
let dtfs,df,nf;function locale(){dtfs=new Intl.DateTimeFormat(loc(),{dateStyle:'medium',timeStyle:'medium'});df=new Intl.DateTimeFormat(loc(),{dateStyle:'medium'});nf=new Intl.NumberFormat(loc())}locale();
const N=n=>nf.format(n||0);
const ms=v=>{if(!v)return 0;const t=Date.parse(v);return t>0?t:0};
const now=()=>Date.now()+S.clock;
const full=t=>t?dtfs.format(t):'—';
function ago(t){
  if(!t)return '—';
  const s=Math.round((now()-t)/1000);
  if(s<0){const f=-s;if(f<90)return T('birazdan');if(f<5400)return T('{0} dk sonra',Math.round(f/60));if(f<129600)return T('{0} sa sonra',Math.round(f/3600));return T('{0} gün sonra',Math.round(f/86400))}
  if(s<8)return T('az önce');if(s<60)return T('{0} sn önce',s);
  const m=Math.round(s/60);if(m<60)return T('{0} dk önce',m);
  const hh=Math.round(m/60);if(hh<24)return T('{0} sa önce',hh);
  const d=Math.round(hh/24);if(d<31)return T('{0} gün önce',d);
  return df.format(t);
}
function span(a,b){if(!a)return '';const s=Math.max(0,Math.round(((b||now())-a)/1000));return s<60?s+' '+T('sn'):s<3600?Math.floor(s/60)+' '+T('dk')+' '+(s%60)+' '+T('sn'):Math.floor(s/3600)+' '+T('sa')+' '+Math.floor(s%3600/60)+' '+T('dk')}
const bytes=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KiB':(n/1048576).toFixed(1)+' MiB';
const cls=s=>s===403?'403':String(s)[0];
const meaning=s=>CC('cls.'+cls(s));
const dot=c=>h('i',{class:'dot',style:'--c:'+c});
const code=s=>h('span',{class:'code',title:meaning(s)},dot(CLS[cls(s)]?.c||'var(--info)'),String(s));
const schemeTag=r=>h('span',{class:'scheme'+(r.scheme==='https'?' s':''),text:r.scheme.toUpperCase()});
const stateTag=(ns,map,k)=>h('span',{class:'state'+(k==='calisiyor'?' run':'')},dot(map[k]||'var(--info)'),CC(ns+'.'+k));
const srcName=s=>s.includes(':')?T('Subfinder sağlayıcısı: {0}',s.split(':')[1]):CC('src.'+s);
const timeEl=t=>h('time',{title:full(t),text:ago(t)});
const scoreEl=n=>h('span',{class:'score',style:'--v:'+n,title:T('Puan')+': '+n},h('i'),String(n));
const errText=e=>{const a=e.code&&e.code.startsWith('ANL-422')?CC('anl.'+e.arg):e.arg;return C('err.'+e.code,a)||e.code+(e.arg?' '+e.arg:'')};
const evText=e=>C('ev.'+e.Code,e.Code==='ANL-422'?CC('anl.'+e.Detail):e.Detail)||e.Code+' '+(e.Detail||'');
const stepErr=s=>s.Error?CC('serr.'+s.Error,s.Info):'';

function decorate(d){
  d.svcBy=new Map();d.hostBy=new Map();d.onHost=new Map();
  for(const r of d.Services||(d.Services=[])){
    let u;try{u=new URL(r.Address)}catch{u={protocol:'http:',hostname:r.Address,port:''}}
    r.scheme=u.protocol.replace(':','');r.host=u.hostname;r.custom=!!u.port;r.port=u.port||(r.scheme==='https'?'443':'80');
    r.f=ms(r.First);r.l=ms(r.Last);r.History=r.History||[];r.Tech=r.Tech||[];r.Sources=r.Sources||[];r.Why=r.Why||[];r.Score=r.Score||0;
    r.c=r.History.length?ms(r.History[r.History.length-1].At):0;
    r.lc=(r.Address+' '+r.Status+' '+(r.Title||'')+' '+(r.Server||'')+' '+r.Tech.map(t=>t.Name).join(' ')).toLowerCase();
    d.svcBy.set(r.Address,r);
    if(!d.onHost.has(r.host))d.onHost.set(r.host,[]);d.onHost.get(r.host).push(r);
  }
  for(const x of d.Hosts||(d.Hosts=[])){
    x.f=ms(x.First);x.l=ms(x.Last);x.src=Object.keys(x.Sources||{}).filter(s=>!s.includes(':')).sort();
    x.dns=x.DNS?x.DNS.State:'';x.svcs=d.onHost.get(x.Name)||[];x.nsvc=x.svcs.length;x.Ports=x.Ports||[];
    x.rec=x.DNS?[...(x.DNS.CNAME||[]),...(x.DNS.A||[]),...(x.DNS.AAAA||[])].join(', '):'';
    x.lc=(x.Name+' '+x.rec).toLowerCase();d.hostBy.set(x.Name,x);
  }
  for(const e of d.Endpoints||(d.Endpoints=[])){e.Refs=e.Refs||[];e.Params=e.Params||[];e.kinds=[...new Set(e.Refs.map(r=>r.Kind))].sort();
    e.key=e.Method+' '+(e.Host||'')+e.Path;e.lc=e.key.toLowerCase()+' '+e.Refs.map(r=>r.File).join(' ').toLowerCase()}
  for(const x of d.Findings||(d.Findings=[])){x.Refs=x.Refs||[];x.f=ms(x.First);x.title=CC('rule.'+x.Rule);x.lc=(x.title+' '+x.Rule+' '+x.Refs.map(r=>r.File).join(' ')).toLowerCase();x.rank=SEV_ORDER[x.Severity]??9}
  for(const c of d.Certs||(d.Certs=[])){c.nb=ms(c.NotBefore);c.na=ms(c.NotAfter);c.f=ms(c.First);c.lc=c.Name}
  d.Files=d.Files||[];d.Changes=d.Changes||[];d.RDAP=d.RDAP||[];
  return d;
}

/* ---- Sunucu ---- */
async function api(path,opt={}){
  let res;
  const init={method:opt.method||'GET',cache:'no-store',headers:{}};
  if(init.method==='POST')init.headers['X-Kage-Panel']='1';
  if(opt.json!==undefined){init.body=JSON.stringify(opt.json);init.headers['Content-Type']='application/json'}else if(opt.body!==undefined)init.body=opt.body;
  try{res=await fetch(path,init)}catch{setOnline(false);throw {code:'NET-000',arg:''}}
  setOnline(true);
  if(res.status===304)return null;
  if(!res.ok){const text=(await res.text()).trim(),i=text.indexOf('|');throw i>0?{code:text.slice(0,i),arg:text.slice(i+1)}:{code:'NET-000',arg:String(res.status)}}
  return res.json();
}
function setOnline(ok){if(S.online===ok)return;S.online=ok;paintConn()}
function paintConn(){const c=$('conn');c.dataset.state=S.online==null?'':S.online?'ok':'bad';c.lastElementChild.textContent=S.online==null?T('Bağlanıyor'):S.online?T('Panel bağlı'):T('Bağlantı yok')}
function oops(e,title){toast(title,errText(e),true);poll()}
async function act(path,opt,okTitle,okText){
  try{const r=await api(path,{method:'POST',...opt});await poll();if(okTitle)toast(okTitle,typeof okText==='function'?okText(r):okText);return r}
  catch(e){oops(e,T('İşlem tamamlanamadı'));return null}
}
let pollTimer=0,polling=false;
async function poll(){
  if(polling)return;polling=true;clearTimeout(pollTimer);
  let changed=false;
  try{
    const m=await api('/api/meta?rev='+(S.meta?S.meta.Rev:0));
    if(m){S.meta=m;S.clock=ms(m.Now)-Date.now();m.Projects=m.Projects||[];m.Jobs=m.Jobs||[];m.Events=m.Events||[];m.Pipeline=m.Pipeline||[];m.Sources=m.Pipeline.map(x=>x.ID);m.Need=Object.fromEntries(m.Pipeline.map(x=>[x.ID,x.Tool]));
      for(const p of m.Projects){p.Roots=p.Roots||[];p.Exclude=p.Exclude||[];p.Opt=p.Opt||{}}for(const j of m.Jobs)j.Steps=j.Steps||[];changed=true}
    if(S.meta){
      if(!project()){S.pid=S.meta.Projects[0]?.ID||'';store.set('pid',S.pid);S.data=null;changed=true}
      const p=project();
      if(p&&(!S.data||S.data.ID!==p.ID||S.data.Rev!==p.Rev)){
        const d=await api('/api/project/'+p.ID+'?rev='+(S.data&&S.data.ID===p.ID?S.data.Rev:0));
        if(d){S.data=decorate(d);changed=true}
      }
    }
  }catch(e){if(!S.meta)changed=true}
  polling=false;
  if(changed)refresh();
  const busy=S.meta?.Jobs?.some(j=>j.State==='calisiyor'||j.State==='bekliyor');
  pollTimer=setTimeout(()=>{if(!document.hidden)poll()},busy?1500:6000);
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)poll()});

/* ---- Sanal tablo: yalnızca görünen satırlar DOM'da tutulur ---- */
class VList{
  constructor(o){
    this.o=o;this.items=[];this.raw=[];this.sortKey=o.sort||null;this.dir=o.dir||1;this.active=-1;this.activeKey=null;this.first=-1;this.last=-1;
    this.head=h('div',{class:'vhead',role:'row'});this.rows=h('div',{class:'vrows'});this.pad=h('div',{class:'vpad'},this.rows);
    this.emptyBox=h('div',{class:'vempty',hidden:true});
    this.body=h('div',{class:'vbody',tabindex:'0',role:'rowgroup','aria-label':o.label},this.pad,this.emptyBox);
    this.foot=h('div',{class:'vfoot'});
    this.el=h('div',{class:'vlist',role:'table','aria-label':o.label},this.head,this.body);
    let raf=0;this.body.addEventListener('scroll',()=>{if(!raf)raf=requestAnimationFrame(()=>{raf=0;this.paint()})},{passive:true});
    this.body.addEventListener('keydown',e=>this.key(e));
    this.mq=matchMedia('(max-width:820px)');this.mq.addEventListener('change',()=>this.layout());
    new ResizeObserver(()=>this.paint(true)).observe(this.body);
    this.layout();
  }
  cols(){const n=this.mq.matches;return this.o.cols.filter(c=>!(c.wide&&n)).map(c=>n?{...c,w:c.w.replace(/minmax\(\d+px/,'minmax(0')}:c)}
  layout(){
    const cols=this.cols();this.el.style.setProperty('--cols',cols.map(c=>c.w).join(' '));
    this.head.replaceChildren(...cols.map(c=>{
      const cell=h('div',{role:'columnheader',class:c.r?'r':null});
      if(c.val){const b=h('button',{type:'button',text:c.label(),onclick:()=>{if(this.sortKey===c.k)this.dir=-this.dir;else{this.sortKey=c.k;this.dir=c.desc?-1:1}this.layout();this.set(this.raw)}});
        if(this.sortKey===c.k)b.setAttribute('aria-sort',this.dir>0?'ascending':'descending');cell.append(b)}else cell.textContent=c.label();
      return cell}));
    this.paint(true);
  }
  set(items,empty){
    this.raw=items;const col=this.o.cols.find(c=>c.k===this.sortKey),d=this.dir,id=this.o.id;
    this.items=col?[...items].sort((x,y)=>{const a=col.val(x),b=col.val(y);return (a<b?-1:a>b?1:id(x)<id(y)?-1:id(x)>id(y)?1:0)*d}):items;
    this.pad.style.height=this.items.length*36+'px';
    this.active=this.activeKey==null?-1:this.items.findIndex(x=>id(x)===this.activeKey);
    this.emptyBox.hidden=this.items.length>0;if(!this.items.length&&empty)this.emptyBox.replaceChildren(...empty);
    this.paint(true);
  }
  paint(force){
    const rh=36,top=this.body.scrollTop,vh=this.body.clientHeight||600;
    const first=Math.max(0,Math.floor(top/rh)-6),last=Math.min(this.items.length,Math.ceil((top+vh)/rh)+6);
    if(!force&&first===this.first&&last===this.last)return;
    this.first=first;this.last=last;const cols=this.cols(),frag=document.createDocumentFragment();
    for(let i=first;i<last;i++){const it=this.items[i];
      frag.append(h('div',{class:'vrow'+(i===this.active?' active':''),role:'row',onclick:()=>this.open(i)},cols.map(c=>{const cell=h('div',{role:'cell',class:c.cls||(c.r?'r':null)});const v=c.cell(it);if(v!=null)cell.append(v);return cell})))}
    this.rows.style.transform='translateY('+first*rh+'px)';this.rows.replaceChildren(frag);
  }
  mark(i){this.active=i;this.activeKey=i>=0&&this.items[i]?this.o.id(this.items[i]):null;this.paint(true)}
  open(i){if(!this.items[i])return;this.mark(i);this.o.open&&this.o.open(this.items[i])}
  clear(){this.active=-1;this.activeKey=null;this.paint(true)}
  key(e){
    const n=this.items.length;if(!n)return;let i=this.active;
    if(e.key==='ArrowDown')i=Math.min(n-1,i+1);else if(e.key==='ArrowUp')i=Math.max(0,i-1);else if(e.key==='PageDown')i=Math.min(n-1,i+12);else if(e.key==='PageUp')i=Math.max(0,i-12);
    else if(e.key==='Home')i=0;else if(e.key==='End')i=n-1;else if(e.key==='Enter'&&i>=0){e.preventDefault();this.open(i);return}else return;
    e.preventDefault();const b=this.body;
    if(i*36<b.scrollTop)b.scrollTop=i*36;else if((i+1)*36>b.scrollTop+b.clientHeight)b.scrollTop=(i+1)*36-b.clientHeight;
    this.mark(i);
  }
}

/* ---- Ortak parçalar ---- */
function toast(title,text,bad){
  const n=h('div',{class:'toast'+(bad?' bad':'')},h('b',{text:title}),text?h('span',{text}):null);
  $('toasts').append(n);while($('toasts').childElementCount>3)$('toasts').firstElementChild.remove();setTimeout(()=>n.remove(),bad?9000:4500);
}
function download(name,text){const a=h('a',{href:URL.createObjectURL(new Blob([text],{type:'text/csv;charset=utf-8'})),download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),4000)}
async function copy(text){try{await navigator.clipboard.writeText(text);toast(T('Kopyalandı'),text)}catch{toast(T('Kopyalanamadı'),T('Tarayıcı panoya erişime izin vermedi.'),true)}}
function kv(pairs){return h('dl',{class:'kv'},pairs.filter(Boolean).map(([k,v,wide])=>h('div',{class:wide?'wide':null},h('dt',{text:k}),h('dd',null,v==null||v===''?h('span',{class:'faint',text:'—'}):v))))}
function searchBox(value,placeholder,oninput){
  let t;const input=h('input',{class:'input',type:'search',placeholder,'aria-label':placeholder,autocomplete:'off',spellcheck:'false',value,oninput:e=>{clearTimeout(t);t=setTimeout(()=>oninput(e.target.value),80)}});
  return h('div',{class:'search'},icon('search'),input);
}
function chipRow(label,options,get,set){
  const row=h('div',{class:'chips',role:'group','aria-label':label});
  row.fill=()=>row.replaceChildren(...options().map(o=>h('button',{class:'chip',type:'button','aria-pressed':String(get()===o.k),title:o.title,onclick:()=>{set(get()===o.k&&o.k!==''?'':o.k)}},o.c&&dot(o.c),o.label,o.n!=null&&h('b',{text:N(o.n)}))));
  return row;
}
function selectBox(label,options,value,onchange){return h('select',{'aria-label':label,onchange:e=>onchange(e.target.value)},options.map(([v,t])=>h('option',{value:v,selected:String(v)===String(value),text:t})))}
function tabs(list,get,set){return list.map(([k,t,n])=>h('button',{type:'button',role:'tab','aria-selected':String(get()===k),onclick:()=>set(k)},t,n!=null&&h('b',{text:N(n)})))}
const card=(title,side,...body)=>h('section',{class:'card'},h('header',null,h('h2',{text:title}),side),...body);

/* Çekmece */
let drawerBack=null,drawerOnClose=null;
function openDrawer(title,body,foot,onClose){
  if(!$('drawer').classList.contains('on'))drawerBack=document.activeElement;
  drawerOnClose=onClose||null;$('dTitle').textContent=title;$('dBody').replaceChildren(...body.filter(Boolean));$('dFoot').replaceChildren(...(foot||[]).filter(Boolean));
  $('drawer').inert=false;$('drawer').classList.add('on');$('scrim').classList.add('on');$('dBody').scrollTop=0;$('dClose').focus({preventScroll:true});
}
function closeDrawer(){
  if(!$('drawer').classList.contains('on'))return;$('drawer').classList.remove('on');$('drawer').inert=true;$('scrim').classList.remove('on');
  if(drawerOnClose)drawerOnClose();drawerOnClose=null;if(drawerBack&&drawerBack.isConnected)drawerBack.focus({preventScroll:true});drawerBack=null;
}
$('dClose').append(icon('x'));$('dClose').addEventListener('click',closeDrawer);$('scrim').addEventListener('click',closeDrawer);

/* Pencere */
function modal(build){const f=$('mForm');f.replaceChildren();f.onsubmit=null;build(f);$('modal').showModal()}
function confirmBox(o){
  modal(f=>{
    const cancel=h('button',{class:'btn',type:'button',text:T('Vazgeç'),onclick:()=>$('modal').close()});
    f.append(h('h2',{id:'mTitle',text:o.title}),h('p',{text:o.text}),kv([[T('Hedef'),h('span',{class:'mono',text:o.name}),true],[T('Veri türü'),o.type,true],[T('Etkilenen kayıt'),o.count,true]]),
      h('div',{class:'actions'},cancel,h('button',{class:'btn danger',type:'submit',text:o.accept})));
    f.onsubmit=e=>{e.preventDefault();$('modal').close();o.run()};
    setTimeout(()=>cancel.focus(),0);
  });
}
const field=(label,hint,el)=>h('label',null,label,el,hint&&h('small',{text:hint}));
function projectForm(f,p,submitLabel,onDone,full){
  const o={...DEFAULT_OPT,...(p?p.Opt:{})};
  const name=h('input',{class:'input',required:true,maxlength:'60',value:p?p.Name:'',placeholder:T('Örnek: Acme bug bounty')});
  const roots=h('textarea',{rows:'2',placeholder:'example.com',spellcheck:'false'});roots.value=p?p.Roots.join('\n'):'';
  const exclude=h('textarea',{rows:'3',placeholder:'dev.example.com\n*.internal.example.com',spellcheck:'false'});exclude.value=p?(p.Exclude||[]).join('\n'):'';
  const ports=h('input',{class:'input',value:p?p.Ports:'80,443',placeholder:'80,443',inputmode:'numeric'});
  const interval=h('select',null,INTERVALS.map(([v,t])=>h('option',{value:v,selected:(p?p.Interval:0)===v,text:t()})));
  const light=h('select',null,LIGHTS.map(([v,t])=>h('option',{value:v,selected:(p?p.Light||0:0)===v,text:t()})));
  const err=h('p',{class:'formerr',role:'alert'});
  f.append(field(T('Proje adı'),null,name),
    field(T('Kök alan adları'),T('Her satıra bir alan adı. Yalnızca test etme iznin olan alan adlarını ekle; keşif ve istekler bu adların altıyla sınırlı kalır.'),roots),
    field(T('Hariç tutulanlar'),T('Her satıra bir host, *.alt-alan kalıbı veya servis adresi. Bu kayıtlara istek gönderilmez.'),exclude),
    h('div',{class:'two'},field(T('HTTP portları'),T('80 yalnız HTTP, 443 yalnız HTTPS, diğerleri iki protokolle denenir.'),ports),field(T('Otomatik tarama'),T('Bütün açık adımlarla tam tarama. Panel çalıştığı sürece uygulanır.'),interval)),
    field(T('Hafif tur'),T('Tam taramalar arasında yalnız pasif kaynakları, sertifika kayıtlarını ve DNS\'i yoklar; yeni host görülürse yalnız onu gözler ve bildirir.'),light));
  /* Keşif adımları */
  const sw=(key,label,hint,active)=>{const box=h('input',{type:'checkbox',checked:!!o[key]});box.addEventListener('change',()=>o[key]=box.checked);
    return h('label',{class:'switch'},box,h('span',null,h('b',null,label,' ',h('em',{class:active?'act':'pas',title:active?T('DNS çözücülere veya hedefe istek gönderir; program kurallarına göre aç'):T('Hedefe istek göndermez'),text:active?T('Aktif'):T('Pasif')})),h('small',{text:hint})))};
  const wl=k=>(S.meta?.Wordlists||[]).filter(x=>k==='user'?x.Kind==='kullanici':x.Name===k&&x.Kind!=='kullanici').reduce((a,x)=>a+x.Count,0);
  const brute=h('select',null,[['',T('Kapalı')],['temel',T('Temel liste ({0} kelime)',N(wl('temel')+wl('user')))],['genis',wl('genis')?T('Geniş liste ({0} kelime)',N(wl('temel')+wl('user')+wl('genis'))):T('Geniş liste (imajda yok)')],['dev',S.meta?.Huge?T('Çok geniş liste ({0} kelime, puredns)',N(wl('temel')+wl('user')+wl('genis')+wl('dev'))):T('Çok geniş liste (imajda yok)')]].map(([v,t])=>h('option',{value:v,selected:o.Brute===v,text:t})));
  const pmode=['','top100','top1000'].includes(o.PortScan)?o.PortScan:'custom';
  const pcustom=h('input',{class:'input',placeholder:'8080,8443,9000',value:pmode==='custom'?o.PortScan:'',hidden:pmode!=='custom'});
  const pscan=h('select',{onchange:e=>{pcustom.hidden=e.target.value!=='custom'}},[['',T('Kapalı')],['top100',T('En yaygın 100 port')],['top1000',T('En yaygın 1000 port')],['custom',T('Özel liste')]].map(([v,t])=>h('option',{value:v,selected:pmode===v,text:t})));
  if(full)f.append(h('fieldset',{class:'steps-set'},h('legend',{text:T('Keşif adımları')}),
    sw('Deep',T('Derin pasif keşif'),T('Subfinder\'ın bütün kaynakları; daha yavaş'),false),
    sw('Recursive',T('Özyinelemeli keşif'),T('En az üç host barındıran alt bölgelerde pasif keşfi yineler'),false),
    sw('Archive',T('Arşiv URL\'leri'),T('gau ile Wayback ve benzeri arşivlerden host ve yol toplar'),false),
    sw('Amass',T('Amass pasif keşif'),T('amass ile ek pasif kaynaklar ve DNS doğrulaması; yavaştır, bellek ister'),false),
    sw('ASN',T('Ağ blokları'),T('asnmap ile şirketin IP bloklarında ters DNS; PDCP anahtarı ister'),true),
    sw('Learn',T('Kelime öğrenme'),T('Bulunan adlardaki kalıplardan hedefe özel kelimeler üretir, köklerde ve alt bölgelerde dener'),true),
    sw('Permute',T('Ad türetme'),T('alterx ile bulunan adlardan yeni adaylar üretir, yalnız çözülenleri tutar'),true),
    h('label',{class:'switch sel'},h('span',null,h('b',null,T('Kaba kuvvet'),' ',h('em',{class:'act',text:T('Aktif')})),h('small',{text:T('Kelime listesindeki adları DNS\'te dener')})),brute),
    sw('Mine',T('DNS kayıt madenciliği'),T('NS, MX, TXT ve CNAME kayıtlarında geçen adları ve komşu adreslerin ters kayıtlarını toplar'),true),
    sw('Takeover',T('Sahipsiz CNAME tespiti'),T('CNAME\'i artık var olmayan bir bulut kaynağına giden hostları bulgu olarak işaretler'),true),
    sw('TLS',T('TLS sertifika adları'),T('tlsx ile canlı servislerin sertifikasındaki adları okur'),true),
    sw('Crawl',T('Gezinme'),T('katana ile canlı sayfalarda bağlantıları izler, betikleri analiz eder'),true),
    h('label',{class:'switch sel'},h('span',null,h('b',null,T('Port taraması'),' ',h('em',{class:'act',text:T('Aktif')})),h('small',{text:T('naabu ile TCP bağlantı taraması; yalnız program izin veriyorsa aç')})),h('span',{class:'pair'},pscan,pcustom)),
    sw('VHost',T('Sanal host keşfi'),T('Canlı IP adreslerine çözülmeyen adları Host başlığıyla dener; yalnız program izin veriyorsa aç'),true),
    sw('Shots',T('Ekran görüntüleri'),T('Servislerin ekran görüntüsünü alır; Chromium gerekir'),true),
    sw('Notify',T('Bildirim'),T('İş bitince değişiklikleri Telegram veya Discord\'a gönderir'),false)));
  f.append(err);
  const lines=v=>v.split(/[\n,]+/).map(s=>s.trim()).filter(Boolean);
  f.onsubmit=async e=>{
    e.preventDefault();err.textContent='';
    const opt={...o,Brute:brute.value,PortScan:pscan.value==='custom'?pcustom.value.trim():pscan.value};
    const body={Name:name.value,Roots:lines(roots.value),Exclude:lines(exclude.value),Ports:ports.value,Interval:+interval.value,Light:+light.value,Opt:opt};
    try{const r=await api(p?'/api/project/'+p.ID+'/update':'/api/projects',{method:'POST',json:body});onDone(r)}catch(x){err.textContent=errText(x);if(x.code==='NET-000')oops(x,T('Kaydedilemedi'))}
  };
  return h('button',{class:'btn primary',type:'submit'},h('span',{text:submitLabel}));
}
function newProject(){
  modal(f=>{
    f.append(h('h2',{id:'mTitle',text:T('Yeni proje')}));
    const submit=projectForm(f,null,T('Projeyi oluştur'),async r=>{$('modal').close();S.pid=r.ID;store.set('pid',r.ID);S.data=null;await poll();go('overview');toast(T('Proje oluşturuldu'),T('Taramayı başlatmak için Genel bakış ekranını kullan.'))},false);
    f.append(h('div',{class:'actions'},h('button',{class:'btn',type:'button',text:T('Vazgeç'),onclick:()=>$('modal').close()}),submit));
  });
}

/* İşlemler */
function runScan(sources){
  const p=project();if(!p)return;
  act('/api/project/'+p.ID+'/run',{json:{Sources:sources||[]}},null).then(r=>{if(!r)return;
    r.Existing?toast(T('Zaten çalışan bir iş var'),T('Bu proje için ikinci kopya başlatılmadı; çalışan iş gösteriliyor.')):toast(T('İş kuyruğa alındı'),sources?T('Yalnız {0} çalıştırılacak.',sources.map(srcName).join(', ')):T('Açık bütün adımlar çalıştırılacak.'))});
}
function cancelJob(id){act('/api/job/'+id+'/cancel',{},T('İptal istendi'),T('Çalışan adım durduruluyor; tamamlanan adımların sonuçları korunur.'))}
async function importCSV(file){
  if(!file)return;
  const r=await act('/api/project/'+(S.pid||'_')+'/import',{body:file},null);
  if(!r)return;if(r.Project&&r.Project!==S.pid){S.pid=r.Project;store.set('pid',S.pid);S.data=null;await poll()}
  toast(T('CSV içe aktarıldı'),T('{0}: {1} servis okundu, {2} yeni servis eklendi.',file.name,N(r.Total),N(r.Added)));
}
async function analyzeFiles(files){
  const p=project();if(!p)return;
  for(const file of files){
    try{const r=await api('/api/project/'+p.ID+'/analyze?name='+encodeURIComponent(file.name),{method:'POST',body:file});
      const x=r.Result;x.Unchanged?toast(T('Dosya değişmemiş'),T('{0}: içerik aynı olduğu için yeniden analiz edilmedi.',file.name)):toast(T('Dosya analiz edildi'),T('{0}: {1} yol, {2} olası sır eşleşmesi.',file.name,N(x.Endpoints),N(x.Findings)))}
    catch(e){oops(e,T('{0} analiz edilemedi',file.name))}
  }
  poll();
}
$('csvFile').addEventListener('change',e=>{const f=e.target.files[0];e.target.value='';importCSV(f)});
$('srcFile').addEventListener('change',e=>{const f=[...e.target.files];e.target.value='';analyzeFiles(f)});
function removeThing(kind,target,o){
  const p=project();if(!p)return;
  confirmBox({...o,run:async()=>{closeDrawer();const r=await act('/api/project/'+p.ID+'/remove?kind='+kind+'&target='+encodeURIComponent(target||''),{},o.done,o.name);if(r&&kind==='project'){S.pid='';S.data=null;await poll();go('overview')}}});
}

/* ---- Görünümler ---- */
const V={};
function eventRow(e){return h('li',{class:'wrap'},h('div',{class:'grow wrap'},h('p',null,h('span',{class:'err',text:e.Code}),' ',e.Source?h('span',{class:'tag',text:srcName(e.Source)}):null,' ',evText(e)),C('next.'+e.Code)&&h('small',{text:C('next.'+e.Code)})),timeEl(ms(e.Time)))}
function changeText(c){return c.Kind==='durum'||c.Kind==='dns'?(c.Kind==='dns'?CC('dns.'+c.From)+' → '+CC('dns.'+c.To):c.From+' → '+c.To):CC('chg.'+c.Kind)+(c.To?' · HTTP '+c.To:'')+(c.Source?' · '+srcName(c.Source):'')}
function welcome(){
  return h('div',{class:'welcome'},h('img',{src:'/mark.webp',alt:'',width:'120',height:'120'}),h('h2',{text:T('İlk projeni oluştur')}),
    h('p',{text:T('Test etme iznin olan bir kök alan adı ekle. KageFinder alt alan adlarını pasif ve aktif yöntemlerle toplar, DNS ve HTTP yanıtlarını gözler, değişiklikleri kaydeder ve haber verir.')}),
    h('div',{class:'actions'},h('button',{class:'btn primary',type:'button',onclick:newProject},icon('plus'),h('span',{text:T('Yeni proje')})),h('button',{class:'btn',type:'button',onclick:()=>$('csvFile').click()},icon('upload'),h('span',{text:T('CSV içe aktar')}))),
    h('p',{class:'faint small'},T('CSV başlığı {0} olmalı.','observed_at,url,status'),' ',h('a',{href:'#',onclick:e=>{e.preventDefault();download('gozlem-sablonu.csv',TEMPLATE)},text:T('Boş şablonu indir')})));
}
/* Kaynak verimi: her kaynağın kaç host getirdiği ve kaçını yalnız onun bulduğu. */
function sourceYield(hosts){
  const total={},uniq={},prov={};
  for(const x of hosts){const top=x.src.filter(s=>s!=='kapsam');for(const s of top)total[s]=(total[s]||0)+1;if(top.length===1)uniq[top[0]]=(uniq[top[0]]||0)+1;
    for(const s of Object.keys(x.Sources||{}))if(s.startsWith('subfinder:'))prov[s.slice(10)]=(prov[s.slice(10)]||0)+1}
  const rows=Object.keys(total).sort((a,b)=>total[b]-total[a]||(a<b?-1:1)),max=Math.max(1,...Object.values(total));
  if(!rows.length)return h('p',{class:'blank',text:T('İlk taramadan sonra her kaynağın kaç host getirdiği burada görünür.')});
  const top=Object.entries(prov).sort((a,b)=>b[1]-a[1]).slice(0,8),keys=Object.keys(S.meta.Settings.Keys||{}).length;
  return [h('ul',{class:'rows yield'},rows.map(s=>h('li',null,h('div',{class:'grow'},h('p',{text:CC('src.'+s)}),h('div',{class:'meter'},h('i',{style:'--v:'+Math.round(total[s]/max*100)}))),
      h('span',{class:'mono',text:N(total[s])}),h('span',{class:'mono r'+(uniq[s]?'':' faint'),title:T('Benzersiz: yalnızca o kaynağın bulduğu host sayısı'),text:N(uniq[s]||0)})))),
    h('div',{class:'pad'},top.length?h('div',{class:'chips'},top.map(([k,n])=>h('span',{class:'tag mono',text:k+' '+N(n)}))):null,
      h('p',{class:'faint small'},keys?T('{0} sağlayıcı anahtarı tanımlı.',N(keys)):T('Sağlayıcı anahtarı tanımlı değil; Subfinder yalnız anahtarsız kaynakları kullanıyor.'),' ',h('a',{href:'#/settings',text:T('Anahtarları yönet')})))];
}
function pipeRows(steps,job,tools,opt,sources){
  const need=S.meta.Need; // adım-araç eşlemesi sunucudaki keşif hattından gelir
  return h('ul',{class:'rows pipe'},sources.map(src=>{
    const st=steps[src],t=tools[need[src]]||{Installed:true},running=st&&st.State==='calisiyor';
    const off=opt&&!opt[src]&&!st;
    const status=off?h('span',{class:'state faint'},dot('var(--line2)'),T('Kapalı')):!t.Installed?h('span',{class:'state'},dot('var(--server)'),T('Kurulu değil')):st?stateTag('step',STEPC,st.State):h('span',{class:'state faint'},dot('var(--line2)'),T('Çalışmadı'));
    return h('li',{class:off?'off':null},h('div',{class:'name'},h('b',{text:CC('src.'+src)}),h('small',{class:'faint',text:CC('role.'+src)})),
      h('div',{class:'grow'},st&&st.Error?h('p',{class:'dim',title:stepErr(st),text:stepErr(st)}):st&&st.State==='tamam'?h('p',{class:'dim',text:N(st.Count)+' '+CC('unit.'+src)+' · '+span(ms(st.Started),ms(st.Ended))}):running?h('p',{class:'dim',text:T('{0} süredir çalışıyor',span(ms(st.Started)))}):h('p',{class:'faint',text:t.Installed?(t.Version?T('Sürüm {0}',t.Version):T('Hazır')):T('İmaj yeniden derlenmeli')}),
        running&&h('div',{class:'bar2'},h('i'))),
      status,h('span',{class:'r',text:st&&st.Ended?ago(ms(st.Ended)):''}));
  }));
}

V.overview={title:()=>T('Genel bakış'),
  mount(root){this.root=root},
  actions(){
    const p=project();if(!p)return [];const job=activeJob(p.ID),lab=p.Paused?T('Zamanlamayı sürdür'):T('Zamanlamayı duraklat');
    return [h('button',{class:'btn icon ghost',type:'button','aria-label':lab,title:lab,onclick:()=>act('/api/project/'+p.ID+'/pause?on='+(p.Paused?0:1),{},p.Paused?T('Zamanlama sürdürüldü'):T('Proje duraklatıldı'),p.Paused?'':T('Yeni zamanlanmış işler başlamayacak.'))},icon(p.Paused?'play':'pause')),
      job?h('button',{class:'btn',type:'button',onclick:()=>cancelJob(job.ID)},icon('stop'),h('span',{text:T('İşi iptal et')})):h('button',{class:'btn primary',type:'button',disabled:!p.Roots.length,title:p.Roots.length?'':T('Önce Kapsam bölümünden kök alan adı ekle'),onclick:()=>runScan()},icon('play'),h('span',{text:T('Taramayı başlat')}))];
  },
  update(){
    const p=project(),d=S.data,root=this.root;
    if(!p){root.replaceChildren(welcome());return}
    if(!d){root.replaceChildren(h('p',{class:'blank',text:T('Proje verisi yükleniyor')}));return}
    const job=activeJob(p.ID),jobs=S.meta.Jobs.filter(j=>j.Project===p.ID),shown=job||jobs.find(j=>j.Ended&&j.State!=='iptal')||jobs[0];
    const counts={};for(const r of d.Services){const c=cls(r.Status);counts[c]=(counts[c]||0)+1}
    const stateText=p.Paused?h('span',{class:'state'},dot('var(--deny)'),T('Duraklatıldı')):job?stateTag('job',JOBC,job.State):h('span',{class:'state'},dot('var(--info)'),T('Boşta'));
    const hero=h('div',{class:'hero'},h('h2',{text:p.Name}),stateText,
      h('div',{class:'roots'},p.Roots.length?p.Roots.map(r=>h('span',{class:'tag mono',text:r})):h('span',{class:'tag',text:T('Kök alan adı yok, yalnız CSV')})),
      h('div',{class:'meta'},h('div',null,T('Son tamamlanan iş')+' ',h('b',{title:full(ms(p.LastRun)),text:p.LastRun?ago(ms(p.LastRun)):T('yok')})),
        h('div',{class:'faint',text:p.Paused?T('Zamanlama duraklatıldı'):p.Interval&&p.NextRun?T('Sonraki tarama {0}',ago(ms(p.NextRun))):T('Otomatik tarama kapalı')}),
        p.Light&&p.NextLight&&!p.Paused?h('div',{class:'faint',text:T('Sonraki hafif tur {0}',ago(ms(p.NextLight)))}):null));
    const metric=(label,n,sub,view,fn)=>h('button',{class:'metric',type:'button',onclick:()=>{fn&&fn();go(view,true)}},h('span',{text:label}),h('b',{text:N(n)}),h('small',{text:sub}));
    const metrics=h('div',{class:'card metrics'},
      metric(T('Host'),d.Hosts.length,T('{0} tanesi DNS\'te çözülüyor',N(p.Counts.Resolved)),'hosts',()=>{S.f.host={q:'',dns:'',src:'',tab:'hosts'}}),
      metric(T('Servis'),d.Services.length,T('{0} tanesinin durumu değişti',N(d.Services.filter(r=>r.c).length)),'services',()=>{S.f.svc=blankSvc()}),
      metric(T('403 yanıtı'),counts['403']||0,T('Erişimi reddedilen kök adres'),'services',()=>{S.f.svc={...blankSvc(),cls:'403'}}),
      metric(T('Sertifika adı'),d.Certs.length,T('{0} wildcard ad',N(d.Certs.filter(c=>c.Wildcard).length)),'hosts',()=>{S.f.host.tab='certs'}),
      metric(T('API yolu'),d.Endpoints.length,T('{0} dosya ve kaynaktan',N(new Set(d.Endpoints.flatMap(e=>e.Refs.map(r=>r.File))).size)),'api',()=>{S.f.api.tab='paths'}),
      metric(T('Bulgu'),d.Findings.length,d.Findings.length?T('Elle doğrulama bekliyor'):T('Kural eşleşmesi yok'),'findings'));
    const tools=Object.fromEntries(S.meta.Tools.map(t=>[t.Name,t])),steps={};
    for(const src of S.meta.Sources)for(const j of jobs){const s=j.Steps.find(x=>x.Source===src);if(s){steps[src]=s;break}}
    const pipeCard=card(T('Keşif hattı'),h('span',{text:job?T('İş #{0}',job.ID)+' · '+CC('job.'+job.State):shown?T('Son iş #{0}',shown.ID)+' · '+CC('job.'+shown.State):T('Henüz iş çalışmadı')}),pipeRows(steps,job,tools,p.Steps||{},S.meta.Sources));
    const spec=h('div',{class:'spectrum',role:'group','aria-label':T('HTTP yanıt dağılımı')}),legend=h('div',{class:'legend'});
    for(const c of CLASSES){const n=counts[c.k]||0;if(!n)continue;const lab=c.label+' '+CC('cls.'+c.k)+': '+N(n);
      spec.append(h('button',{type:'button',style:'--n:'+n+';--c:'+c.c,title:lab,'aria-label':lab,onclick:()=>{S.f.svc={...blankSvc(),cls:c.k};go('services',true)}}));
      legend.append(h('span',null,dot(c.c),c.label+' '+CC('cls.'+c.k),h('b',{text:N(n)})))}
    const specCard=card(T('HTTP yanıt dağılımı'),h('span',{text:d.Services.length?T('Dilime tıklayarak servisleri süz'):''}),d.Services.length?h('div',{class:'pad'},spec,legend):h('p',{class:'blank',text:T('Henüz servis gözlemi yok.')}));
    const rdap=d.RDAP.length?card(T('Alan adı kaydı'),h('span',{text:'RDAP · '+ago(ms(d.RDAP[0].At))}),
      h('ul',{class:'rows'},d.RDAP.map(x=>h('li',null,h('div',{class:'grow'},h('p',{class:'mono',text:x.Domain}),h('small',{text:x.Registrar||T('Kayıt kuruluşu bildirilmedi')})),
        h('div',{class:'r',style:'text-align:right'},h('div',{text:x.Registered?T('Kayıt {0}',df.format(ms(x.Registered))):T('Kayıt tarihi yok')}),h('div',{text:x.Expires?T('Bitiş {0}',df.format(ms(x.Expires))):''})))))):null;
    const top=[...d.Services].filter(r=>r.Score>0).sort((a,b)=>b.Score-a.Score||b.l-a.l).slice(0,7);
    const prio=card(T('Öncelikli hedefler'),h('span',{title:T('Puan, elle incelemeye değer servisleri öne çıkarır; güvenlik bulgusu değildir.'),text:T('Puan')}),
      top.length?h('ul',{class:'rows'},top.map(r=>h('li',{class:'link',tabindex:'0',role:'button',onclick:()=>{go('services');V.services.detail(r)},onkeydown:e=>{if(e.key==='Enter'){go('services');V.services.detail(r)}}},scoreEl(r.Score),
        h('div',{class:'grow'},h('p',{class:'mono',title:r.Address,text:r.Address.replace(/^https?:\/\//,'')}),h('small',{text:r.Why.map(w=>CC('why.'+w)).join(' · ')})),code(r.Status)))):h('p',{class:'blank',text:T('İlk taramadan sonra burada en yüksek puanlı servisler görünür.')}));
    const yieldCard=card(T('Kaynak verimi'),h('span',{title:T('Benzersiz: yalnızca o kaynağın bulduğu host sayısı'),text:T('host · benzersiz')}),sourceYield(d.Hosts));
    const changes=card(T('Son değişiklikler'),h('span',{text:d.Changes.length?T('{0} kayıt',N(d.Changes.length)):''}),
      d.Changes.length?h('ul',{class:'rows'},d.Changes.slice(0,8).map(c=>h('li',null,dot(CHGC[c.Kind]||'var(--info)'),h('div',{class:'grow'},h('p',{class:'mono',title:c.Subject,text:c.Subject}),h('small',{text:changeText(c)})),timeEl(ms(c.At))))):
        h('p',{class:'blank'},h('b',{text:T('Henüz değişiklik yok')}),T('İlk taramadan sonra görülen yeni hostlar, yeni servisler ve durum kodu değişimleri burada listelenir.')));
    const evs=S.meta.Events.filter(e=>!e.Project||e.Project===p.ID).slice(0,5);
    const errors=card(T('Hata akışı'),evs.length?h('button',{class:'btn ghost mini',type:'button',text:T('Tümünü gör'),onclick:()=>go('jobs')}):null,evs.length?h('ul',{class:'rows'},evs.map(eventRow)):h('p',{class:'blank',text:T('Kayıtlı hata yok.')}));
    root.replaceChildren(hero,metrics,h('div',{class:'grid2'},h('div',{class:'stack'},pipeCard,specCard,rdap),h('div',{class:'stack'},prio,changes,yieldCard,errors)));
  }};

/* Servisler */
V.services={title:()=>T('Servisler'),fill:true,
  mount(root){
    const f=S.f.svc,up=()=>this.update();
    this.list=new VList({label:T('Servis tablosu'),id:r=>r.Address,sort:'p',dir:-1,open:r=>this.detail(r),cols:[
      {k:'p',label:()=>T('Puan'),w:'62px',desc:true,val:r=>r.Score,cell:r=>scoreEl(r.Score)},
      {k:'a',label:()=>T('Servis'),w:'minmax(200px,2.2fr)',val:r=>r.host+r.scheme+r.port,cell:r=>h('div',{class:'svc mono',title:r.Address},schemeTag(r),h('span',null,r.host,r.custom&&h('span',{class:'faint',text:':'+r.port})))},
      {k:'s',label:()=>'HTTP',w:'64px',val:r=>r.Status,cell:r=>code(r.Status)},
      {k:'t',label:()=>T('Başlık'),w:'minmax(90px,1.3fr)',wide:true,val:r=>(r.Title||'').toLowerCase(),cell:r=>r.Title?h('span',{title:r.Title,text:r.Title}):r.Location?h('span',{class:'dim',title:r.Location,text:'→ '+r.Location}):h('span',{class:'faint',text:'—'})},
      {k:'x',label:()=>T('Teknoloji'),w:'minmax(90px,1.1fr)',wide:true,cell:r=>{const names=techNames(r);return names.length?h('div',{class:'cellrow',title:names.join(', ')},names.slice(0,2).map(n=>h('span',{class:'tag',text:n})),names.length>2&&h('span',{class:'faint',text:'+'+(names.length-2)})):h('span',{class:'faint',text:'—'})}},
      {k:'c',label:()=>T('Son değişiklik'),w:'150px',wide:true,desc:true,val:r=>r.c,cell:r=>{const l=r.History[r.History.length-1];return l?h('span',{class:'mono dim',title:full(r.c),text:l.From+' → '+l.To+'  '+ago(r.c)}):h('span',{class:'faint',text:'—'})}},
      {k:'l',label:()=>T('Son görülme'),w:'104px',cls:'t r',r:true,desc:true,val:r=>r.l,cell:r=>h('span',{title:full(r.l),text:ago(r.l)})}]});
    this.tabs=h('div',{class:'tabs',role:'tablist'});
    this.search=searchBox(f.q,T('Host, başlık, teknoloji veya kod ara'),v=>{f.q=v;up()});
    this.chips=chipRow(T('HTTP durum filtresi'),()=>{const c={};for(const r of S.data?.Services||[]){const k=cls(r.Status);c[k]=(c[k]||0)+1}
      return [{k:'',label:T('Tümü')},...CLASSES.filter(x=>c[x.k]||x.k==='403'||f.cls===x.k).map(x=>({k:x.k,label:x.label,c:x.c,n:c[x.k]||0,title:CC('cls.'+x.k)}))]},()=>f.cls,v=>{f.cls=v;up()});
    this.proto=selectBox(T('Protokol'),[['',T('Tüm protokoller')],['https','HTTPS'],['http','HTTP']],f.proto,v=>{f.proto=v;up()});
    this.src=selectBox(T('Kaynak'),[['',T('Tüm kaynaklar')],['httpx','httpx'],['csv','CSV']],f.src,v=>{f.src=v;up()});
    this.changed=h('button',{class:'chip',type:'button',onclick:()=>{f.changed=!f.changed;up()}});
    this.gallery=h('div',{class:'gallery'});this.gfoot=h('div',{class:'vfoot'});
    this.wrap=h('div',{style:'display:contents'});
    root.append(this.tabs,h('div',{class:'toolbar'},this.search,this.chips,h('span',{class:'sp'}),this.changed,this.proto,this.src),this.wrap);
  },
  actions(){return [h('button',{class:'btn ghost',type:'button',text:T('Dışa aktar'),onclick:()=>this.export()}),h('button',{class:'btn',type:'button',onclick:()=>$('csvFile').click()},icon('upload'),h('span',{text:T('CSV içe aktar')}))]},
  rows(){const f=S.f.svc,q=f.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return (S.data?.Services||[]).filter(r=>(!f.cls||cls(r.Status)===f.cls)&&(!f.proto||r.scheme===f.proto)&&(!f.src||r.Sources.includes(f.src))&&(!f.changed||r.c)&&q.every(t=>r.lc.includes(t)))},
  update(){
    const f=S.f.svc,all=S.data?.Services||[],rows=this.rows(),p=project();this.chips.fill();
    this.tabs.replaceChildren(...tabs([['table',T('Tablo'),all.length],['shots',T('Ekran görüntüleri'),all.filter(r=>r.Shot).length]],()=>f.tab,k=>{f.tab=k;this.update()}));
    this.changed.setAttribute('aria-pressed',String(f.changed));this.changed.replaceChildren(T('Durumu değişenler'),h('b',{text:N(all.filter(r=>r.c).length)}));
    if(f.tab==='shots'){
      if(this.gallery.parentNode!==this.wrap)this.wrap.replaceChildren(this.gallery,this.gfoot);
      const shots=rows.filter(r=>r.Shot).sort((a,b)=>b.Score-a.Score).slice(0,240);
      this.gallery.replaceChildren(...(shots.length?shots.map(r=>h('button',{class:'shot',type:'button',title:r.Address,onclick:()=>this.detail(r)},h('img',{loading:'lazy',alt:'',src:'/api/shot/'+p.ID+'/'+r.Shot}),h('span',null,code(r.Status),h('em',{class:'mono',text:r.host+(r.custom?':'+r.port:'')})))):
        [h('div',{class:'vempty',style:'position:static;padding:60px 20px'},h('b',{text:T('Henüz ekran görüntüsü yok')}),h('p',{text:T('Ekran görüntüleri tarama sırasında, Kapsam bölümünde açıksa ve imajda Chromium kuruluysa alınır.')}))]));
      this.gfoot.textContent=T('{0} görüntü',N(shots.length));return}
    if(this.list.el.parentNode!==this.wrap)this.wrap.replaceChildren(this.list.el,this.list.foot);
    this.list.set(rows,all.length?[h('b',{text:T('Eşleşen servis yok')}),h('p',{text:T('Arama metni veya seçili süzgeçler hiçbir kayıtla eşleşmiyor.')}),h('div',{class:'actions'},h('button',{class:'btn',type:'button',text:T('Süzgeçleri temizle'),onclick:()=>{S.f.svc=blankSvc();go('services',true)}}))]:
      [h('b',{text:T('Henüz servis yok')}),h('p',{text:p?.Roots.length?T('Taramayı başlattığında httpx, DNS\'i çözülen hostlardaki HTTP servislerini buraya yazar. Elindeki gözlemleri CSV olarak da içe aktarabilirsin.'):T('Bu projede kök alan adı yok. Gözlemleri CSV olarak içe aktar veya Kapsam bölümünden alan adı ekle.')}),
        h('div',{class:'actions'},p?.Roots.length?h('button',{class:'btn primary',type:'button',onclick:()=>runScan()},icon('play'),h('span',{text:T('Taramayı başlat')})):null,h('button',{class:'btn',type:'button',text:T('CSV içe aktar'),onclick:()=>$('csvFile').click()}))]);
    this.list.foot.textContent=rows.length===all.length?T('{0} servis',N(all.length)):T('{0} / {1} servis gösteriliyor',N(rows.length),N(all.length));
    if(this.openKey){const r=S.data?.svcBy.get(this.openKey);r?this.detail(r,true):closeDrawer()}
  },
  export(){const rows=this.rows();if(!rows.length)return toast(T('Dışa aktarılacak servis yok'),'',true);
    download('kagefinder-'+new Date().toISOString().slice(0,10)+'.csv',TEMPLATE+rows.map(r=>new Date(r.l).toISOString().replace('.000Z','Z')+','+r.Address+','+r.Status).join('\n')+'\n');
    toast(T('Dışa aktarıldı'),T('{0} servisin son gözlemi CSV olarak indirildi.',N(rows.length)))},
  detail(r,quiet){
    const sig=JSON.stringify([r.Status,r.l,r.History.length,r.Tech.length,r.Title,r.Shot,r.Score]);if(quiet&&sig===this.sig)return;this.sig=sig;this.openKey=r.Address;
    const host=S.data.hostBy.get(r.host),sibs=(S.data.onHost.get(r.host)||[]).filter(x=>x!==r),hist=[...r.History].reverse(),p=project();
    openDrawer(r.Address,[
      h('div',{class:'verdict'},h('span',{class:'big',style:'--c:'+(CLS[cls(r.Status)]?.c||'var(--info)'),text:r.Status}),h('p',null,h('b',{text:meaning(r.Status)}),T('Son gözlem {0}, kaynak: {1}',ago(r.l),r.Sources.map(srcName).join(', '))),scoreEl(r.Score)),
      r.Shot&&h('a',{class:'shotbig',href:'/api/shot/'+p.ID+'/'+r.Shot,target:'_blank',rel:'noopener',title:T('Ekran görüntüsü')},h('img',{alt:T('Ekran görüntüsü'),src:'/api/shot/'+p.ID+'/'+r.Shot})),
      r.Why.length?h('section',null,h('h3',{text:T('Öncelik gerekçeleri')}),h('div',{class:'chips'},r.Why.map(w=>h('span',{class:'tag hot',text:CC('why.'+w)})))):null,
      r.Status===403&&h('p',{class:'note',text:T('403, sunucunun kök adrese yapılan isteği reddettiğini gösterir. Tek başına bir WAF ürününe, açık erişime veya güvenlik etkisine işaret etmez.')}),
      kv([[T('Protokol'),r.scheme.toUpperCase()],[T('Port'),r.port+(r.custom?'':' '+T('(varsayılan)'))],[T('İlk görülme'),full(r.f)],[T('Son görülme'),full(r.l)],
        [T('Sayfa başlığı'),r.Title,true],r.Location&&[T('Yönlendirme hedefi'),h('span',{class:'mono',text:r.Location}),true],[T('Sunucu başlığı'),r.Server],[T('CDN göstergesi'),r.CDN]]),
      h('section',null,h('h3',{text:T('Teknoloji kanıtı')}),r.Tech.length?h('div',{class:'list'},r.Tech.map(t=>h('div',null,h('span',{class:'grow'},t.Name,t.Version&&h('span',{class:'mono dim',text:'  '+t.Version})),h('small',{title:t.Evidence+' · '+full(ms(t.At)),text:t.Tool+' · '+ago(ms(t.At))})))):
        h('p',{class:'faint',text:r.Sources.includes('httpx')?T('Bu yanıtta teknoloji tespit edilmedi.'):T('Gözlenmedi. Bu servis yalnızca CSV ile eklendi; teknoloji tespiti tarama sırasında yapılır.')})),
      h('section',null,h('h3',{text:T('DNS')}),host&&host.DNS?kv([[T('Durum'),stateTag('dns',DNSC,host.DNS.State)],[T('Son sorgu'),ago(ms(host.DNS.At))],host.DNS.CNAME&&['CNAME',h('span',{class:'mono',text:host.DNS.CNAME.join(', ')}),true],
        host.DNS.A&&['A',h('span',{class:'mono',text:host.DNS.A.join(', ')}),true],host.DNS.AAAA&&['AAAA',h('span',{class:'mono',text:host.DNS.AAAA.join(', ')}),true]]):h('p',{class:'faint',text:T('Gözlenmedi. Bu host için henüz DNS sorgusu yapılmadı.')})),
      h('section',null,h('h3',{text:T('Durum değişikliği geçmişi')}),hist.length?h('ol',{class:'timeline'},hist.map(c=>h('li',null,code(c.From),'  →  ',code(c.To),h('time',{text:full(ms(c.At))+' · '+ago(ms(c.At))}))),hist.length===20&&h('li',{class:'faint',text:T('Yalnızca son 20 değişiklik saklanır.')})):
        h('p',{class:'faint',text:T('Kayıtlı durum değişikliği yok. Aynı kodla gelen gözlemler yalnızca son görülme zamanını günceller.')})),
      h('section',null,h('h3',{text:T('Aynı hosttaki diğer servisler')}),sibs.length?h('div',{class:'list'},sibs.map(x=>h('button',{type:'button',onclick:()=>this.detail(x)},schemeTag(x),h('span',{class:'grow mono',text:x.host+(x.custom?':'+x.port:'')}),code(x.Status)))):h('p',{class:'faint',text:T('Bu host için başka protokol veya port gözlenmedi.')}))],
     [h('button',{class:'btn',type:'button',onclick:()=>copy(r.Address)},icon('copy'),h('span',{text:T('Kopyala')})),h('a',{class:'btn',href:r.Address,target:'_blank',rel:'noopener noreferrer'},icon('ext'),h('span',{text:T('Yeni sekmede aç')})),
      h('button',{class:'btn danger',type:'button',style:'margin-left:auto',onclick:()=>removeThing('service',r.Address,{title:T('Bu servis silinsin mi?'),accept:T('Servisi sil'),done:T('Servis silindi'),name:r.Address,type:T('Tek servis kaydı ve değişiklik geçmişi'),count:T('1 servis'),
        text:p.Roots.length?T('Servis kaydı kalıcı olarak silinir ve sonraki taramalarda geri gelmemesi için hariç tutma listesine eklenir.'):T('Servis kaydı ve değişiklik geçmişi kalıcı olarak silinir. Diğer servisler etkilenmez.')})},h('span',{text:T('Servisi sil')}))],
     ()=>{this.openKey=null;this.sig='';this.list.clear()});
  }};
function techNames(r){const seen=new Map();for(const t of r.Tech){const k=t.Name.toLowerCase();if(!seen.has(k))seen.set(k,t.Name)}return [...seen.values()]}

/* Hostlar ve sertifika adları */
V.hosts={title:()=>T('Hostlar'),fill:true,
  mount(root){
    const f=S.f.host,up=()=>this.update();
    this.list=new VList({label:T('Host tablosu'),id:x=>x.Name,sort:'n',open:x=>this.detail(x),cols:[
      {k:'n',label:()=>T('Host'),w:'minmax(180px,2fr)',val:x=>x.Name,cell:x=>h('span',{class:'mono',title:x.Name,text:x.Name})},
      {k:'d',label:()=>T('DNS'),w:'128px',val:x=>x.dns,cell:x=>x.DNS?h('span',{class:'cellrow'},stateTag('dns',DNSC,x.dns),x.DNS.Wildcard&&h('span',{class:'tag',title:T('Rastgele bir alt alan adı da aynı adrese çözüldü'),text:'wildcard?'})):h('span',{class:'faint',text:T('Sorgulanmadı')})},
      {k:'r',label:()=>T('Kayıtlar'),w:'minmax(110px,1.4fr)',wide:true,cell:x=>x.rec?h('span',{class:'mono dim',title:x.rec,text:!(x.DNS.A||[]).length&&(x.DNS.AAAA||[]).length?T('yalnız IPv6')+' · '+x.rec:x.rec}):h('span',{class:'faint',text:'—'})},
      {k:'k',label:()=>T('Kaynaklar'),w:'minmax(110px,1.1fr)',wide:true,desc:true,val:x=>x.src.length,cell:x=>h('div',{class:'cellrow',title:x.src.map(srcName).join(', ')},x.src.slice(0,2).map(s=>h('span',{class:'tag',text:CC('src.'+s)})),x.src.length>2&&h('span',{class:'faint',text:'+'+(x.src.length-2)}))},
      {k:'o',label:()=>T('Açık port'),w:'110px',wide:true,desc:true,val:x=>x.Ports.length,cell:x=>x.Ports.length?h('span',{class:'mono dim',title:x.Ports.join(', '),text:x.Ports.slice(0,4).join(',')+(x.Ports.length>4?'…':'')}):h('span',{class:'faint',text:'—'})},
      {k:'v',label:()=>T('Servis'),w:'120px',wide:true,desc:true,val:x=>x.nsvc,cell:x=>x.nsvc?h('div',{class:'cellrow'},x.svcs.slice(0,3).map(s=>code(s.Status))):h('span',{class:'faint',text:'—'})},
      {k:'f',label:()=>T('İlk görülme'),w:'104px',cls:'t r',r:true,desc:true,val:x=>x.f,cell:x=>h('span',{title:full(x.f),text:ago(x.f)})}]});
    this.certs=new VList({label:T('Sertifika adları'),id:c=>c.Name,sort:'n',cols:[
      {k:'n',label:()=>T('Sertifikadaki ad'),w:'minmax(200px,2fr)',val:c=>c.Name,cell:c=>h('span',{class:'cellrow'},h('span',{class:'mono',text:c.Name}),c.Wildcard&&h('span',{class:'tag',title:T('Wildcard adlardan somut host türetilmez'),text:'wildcard'}))},
      {k:'i',label:()=>T('Düzenleyen'),w:'minmax(120px,1fr)',wide:true,val:c=>c.Issuer,cell:c=>h('span',{class:'dim',text:c.Issuer})},
      {k:'b',label:()=>T('En yeni sertifika'),w:'130px',wide:true,desc:true,val:c=>c.nb,cell:c=>h('span',{class:'t',text:c.nb?df.format(c.nb):'—'})},
      {k:'e',label:()=>T('Geçerlilik sonu'),w:'150px',cls:'t',val:c=>c.na,cell:c=>h('span',{style:c.na&&c.na<now()?'color:var(--server)':null,text:c.na?df.format(c.na)+(c.na<now()?' '+T('(doldu)'):''):'—'})},
      {k:'f',label:()=>T('İlk kayıt'),w:'104px',cls:'t r',r:true,desc:true,val:c=>c.f,cell:c=>h('span',{title:full(c.f),text:ago(c.f)})}]});
    this.tabs=h('div',{class:'tabs',role:'tablist'});
    this.search=searchBox(f.q,T('Host veya kayıt ara'),v=>{f.q=v;up()});
    this.chips=chipRow(T('DNS durumu'),()=>{const c={};for(const x of S.data?.Hosts||[])c[x.dns]=(c[x.dns]||0)+1;
      return [{k:'',label:T('Tümü')},...Object.keys(DNSC).filter(k=>c[k]).map(k=>({k,label:CC('dns.'+k),c:DNSC[k],n:c[k]})),c['']?{k:'-',label:T('Sorgulanmadı'),n:c['']}:null].filter(Boolean)},()=>f.dns,v=>{f.dns=v;up()});
    this.src=h('span');this.wrap=h('div',{style:'display:contents'});
    root.append(this.tabs,h('div',{class:'toolbar'},this.search,this.chips,h('span',{class:'sp'}),this.src),this.wrap);
  },
  actions(){const p=project();return p&&p.Roots.length?[h('button',{class:'btn',type:'button',disabled:!!activeJob(p.ID),onclick:()=>runScan(['dnsx'])},icon('refresh'),h('span',{text:T('DNS\'i yeniden sorgula')}))]:[]},
  update(){
    const f=S.f.host,d=S.data,hosts=d?.Hosts||[],certs=d?.Certs||[],p=project();
    this.tabs.replaceChildren(...tabs([['hosts',T('Hostlar'),hosts.length],['certs',T('Sertifika adları'),certs.length]],()=>f.tab,k=>{f.tab=k;this.update()}));
    const q=f.q.trim().toLowerCase();
    if(f.tab==='certs'){
      this.chips.hidden=true;this.src.hidden=true;if(this.certs.el.parentNode!==this.wrap)this.wrap.replaceChildren(this.certs.el,this.certs.foot);
      const rows=certs.filter(c=>!q||c.lc.includes(q));
      this.certs.set(rows,[h('b',{text:certs.length?T('Eşleşen ad yok'):T('Sertifika kaydı yok')}),h('p',{text:certs.length?T('Arama metnini değiştir.'):T('Sertifika şeffaflık kayıtları tarama sırasında okunur. Wildcard adlar yalnızca ad olarak saklanır; onlardan host türetilmez.')})]);
      this.certs.foot.textContent=T('{0} / {1} ad',N(rows.length),N(certs.length));return}
    this.chips.hidden=false;this.src.hidden=false;if(this.list.el.parentNode!==this.wrap)this.wrap.replaceChildren(this.list.el,this.list.foot);
    this.chips.fill();
    const sources=[...new Set(hosts.flatMap(x=>x.src))].sort();
    this.src.replaceChildren(selectBox(T('Kaynak'),[['',T('Tüm kaynaklar')],...sources.map(s=>[s,CC('src.'+s)])],f.src,v=>{f.src=v;this.update()}));
    const rows=hosts.filter(x=>(!f.dns||(f.dns==='-'?!x.dns:x.dns===f.dns))&&(!f.src||x.src.includes(f.src))&&(!q||x.lc.includes(q)));
    this.list.set(rows,hosts.length?[h('b',{text:T('Eşleşen host yok')}),h('p',{text:T('Arama metni veya seçili süzgeçler hiçbir kayıtla eşleşmiyor.')}),h('div',{class:'actions'},h('button',{class:'btn',type:'button',text:T('Süzgeçleri temizle'),onclick:()=>{S.f.host={q:'',dns:'',src:'',tab:'hosts'};go('hosts',true)}}))]:
      [h('b',{text:T('Henüz host yok')}),h('p',{text:p?.Roots.length?T('Taramayı başlattığında pasif kaynaklardan, türetmeden ve kaba kuvvetten gelen adaylar burada birleştirilir.'):T('Host keşfi için projeye kök alan adı ekle.')})]);
    this.list.foot.textContent=rows.length===hosts.length?T('{0} host',N(hosts.length)):T('{0} / {1} host gösteriliyor',N(rows.length),N(hosts.length));
    if(this.openKey){const x=d?.hostBy.get(this.openKey);x?this.detail(x,true):closeDrawer()}
  },
  detail(x,quiet){
    const sig=JSON.stringify([x.dns,x.l,x.nsvc,Object.keys(x.Sources).length,x.Ports.length]);if(quiet&&sig===this.sig)return;this.sig=sig;this.openKey=x.Name;
    const providers=Object.entries(x.Sources).sort((a,b)=>a[0]<b[0]?-1:1),cert=(S.data.Certs||[]).find(c=>c.Name===x.Name);
    const dnsHead={cozuldu:(x.DNS&&(x.DNS.A||[]).length)?T('Adres kaydı döndü'):T('Yalnız IPv6 kaydı döndü'),nxdomain:T('Alan adı yok'),'yanit-yok':T('Çözücü süresinde yanıt vermedi'),'kayit-yok':T('Ad var, adres kaydı yok'),hata:T('Çözücü hata döndürdü')};
    openDrawer(x.Name,[
      x.DNS?h('div',{class:'verdict'},h('span',{class:'big sm',style:'--c:'+DNSC[x.dns],text:CC('dns.'+x.dns)}),h('p',null,h('b',{text:dnsHead[x.dns]}),T('Son sorgu')+' '+ago(ms(x.DNS.At)))):h('p',{class:'note',text:T('Bu host için henüz DNS sorgusu yapılmadı.')}),
      x.DNS&&x.DNS.Wildcard&&h('p',{class:'note',text:T('Wildcard DNS şüphesi: aynı kök altında rastgele üretilen bir ad da bu adrese çözüldü. Host gerçekte tanımlı olmayabilir.')}),
      x.DNS&&kv([x.DNS.CNAME&&['CNAME',h('span',{class:'mono',text:x.DNS.CNAME.join(', ')}),true],x.DNS.A&&['A',h('span',{class:'mono',text:x.DNS.A.join(', ')}),true],x.DNS.AAAA&&['AAAA',h('span',{class:'mono',text:x.DNS.AAAA.join(', ')}),true],[T('İlk görülme'),full(x.f)],[T('Son görülme'),full(x.l)]]),
      h('section',null,h('h3',{text:T('Bu hostu gören kaynaklar')}),h('div',{class:'list'},providers.map(([s,t])=>h('div',null,h('span',{class:'grow',text:srcName(s)}),h('small',{title:full(ms(t.First))+' · '+full(ms(t.Last)),text:T('ilk {0} · son {1}',ago(ms(t.First)),ago(ms(t.Last)))}))))),
      h('section',null,h('h3',{text:T('Açık portlar')}),x.Ports.length?h('div',{class:'chips'},x.Ports.map(p=>h('span',{class:'tag mono',text:String(p)}))):h('p',{class:'faint',text:T('Port taraması bu projede kapalı veya henüz çalışmadı.')})),
      h('section',null,h('h3',{text:T('Servisler')}),x.svcs.length?h('div',{class:'list'},x.svcs.map(s=>h('button',{type:'button',onclick:()=>{closeDrawer();S.f.svc={...blankSvc(),q:x.Name};go('services',true);setTimeout(()=>V.services.detail(s),0)}},schemeTag(s),h('span',{class:'grow mono',text:s.host+(s.custom?':'+s.port:'')}),code(s.Status)))):
        h('p',{class:'faint',text:x.dns==='cozuldu'?T('Bu hostta HTTP yanıtı gözlenmedi.'):T('Gözlenmedi. HTTP gözlemi yalnızca DNS\'i çözülen hostlarda yapılır.')})),
      h('section',null,h('h3',{text:T('Sertifika')}),cert?kv([[T('Düzenleyen'),cert.Issuer],[T('Geçerlilik sonu'),cert.na?df.format(cert.na):'—']]):h('p',{class:'faint',text:T('Bu ad için sertifika kaydı görülmedi.')}))],
     [h('button',{class:'btn',type:'button',onclick:()=>copy(x.Name)},icon('copy'),h('span',{text:T('Kopyala')})),
      h('button',{class:'btn danger',type:'button',style:'margin-left:auto',onclick:()=>removeThing('host',x.Name,{title:T('Bu host silinsin mi?'),accept:T('Hostu sil'),done:T('Host silindi ve hariç tutuldu'),name:x.Name,type:T('Host kaydı ve servisleri'),count:T('1 host, {0} servis',N(x.nsvc)),
        text:T('Host ve ona ait servisler kalıcı olarak silinir. Host, sonraki taramalarda geri gelmemesi için hariç tutma listesine eklenir; Kapsam bölümünden geri alabilirsin.')})},h('span',{text:T('Hostu sil ve hariç tut')}))],
     ()=>{this.openKey=null;this.sig='';this.list.clear()});
  }};

/* API ağacı */
function pathEl(p){const out=h('span',{class:'path mono',title:p});let i=0;for(const m of p.matchAll(/\{[^{}]*\}/g)){out.append(p.slice(i,m.index),h('i',{text:m[0]}));i=m.index+m[0].length}out.append(p.slice(i));return out}
const refText=r=>r.File+(r.Line?':'+r.Line+':'+r.Col:'');
V.api={title:()=>T('API ağacı'),fill:true,
  mount(root){
    const f=S.f.api,up=()=>this.update();
    this.list=new VList({label:T('API yolları'),id:e=>e.key,sort:'p',open:e=>this.detail(e),cols:[
      {k:'m',label:()=>T('Yöntem'),w:'62px',val:e=>e.Method,cell:e=>h('span',{class:'method',style:'--c:'+(METHOD_C[e.Method]||'var(--dim)'),title:e.Method?null:T('Kodda yalnızca yol metni görüldü; yöntem bilinmiyor'),text:e.Method||'?'})},
      {k:'p',label:()=>T('Yol şablonu'),w:'minmax(220px,3fr)',val:e=>(e.Host||'')+e.Path+e.Method,cell:e=>h('span',{class:'cellrow'},e.Host&&h('span',{class:'mono faint',text:e.Host}),pathEl(e.Path),e.Dynamic&&h('span',{class:'tag',title:T('Yolun bir bölümü statik olarak çözülemedi'),text:T('Dinamik')}))},
      {k:'k',label:()=>T('Kaynak'),w:'150px',cell:e=>h('div',{class:'cellrow'},e.kinds.map(k=>h('span',{class:'tag',text:CC('kind.'+k)})))},
      {k:'r',label:()=>T('Konum'),w:'minmax(120px,1.2fr)',wide:true,cell:e=>h('span',{class:'mono dim',title:refText(e.Refs[0]),text:refText(e.Refs[0])+(e.Refs.length>1?'  +'+(e.Refs.length-1):'')})},
      {k:'l',label:()=>T('Canlı gözlem'),w:'110px',wide:true,cls:'faint',cell:()=>T('Gözlenmedi')}]});
    this.files=new VList({label:T('Analiz edilen dosyalar'),id:x=>x.Name,sort:'t',dir:-1,open:x=>removeThing('file',x.Name,{title:T('Bu dosyanın analizi silinsin mi?'),accept:T('Analizi sil'),done:T('Dosya analizi silindi'),name:x.Name,type:T('Dosyadan çıkarılan yollar ve bulgu konumları'),count:T('{0} yol, {1} eşleşme',N(x.Endpoints),N(x.Findings)),text:T('Yalnızca bu dosyaya dayanan yollar ve bulgular kaldırılır. Başka dosyalarda da görülen kayıtlar korunur.')}),cols:[
      {k:'n',label:()=>T('Dosya'),w:'minmax(200px,2fr)',val:x=>x.Name,cell:x=>h('span',{class:'mono',title:x.Name,text:x.Name})},
      {k:'k',label:()=>T('Tür'),w:'90px',cell:x=>h('span',{class:'tag',text:CC('kind.'+x.Kind)})},
      {k:'e',label:()=>T('Yol'),w:'70px',r:true,desc:true,val:x=>x.Endpoints,cell:x=>N(x.Endpoints)},{k:'f',label:()=>T('Eşleşme'),w:'80px',r:true,desc:true,val:x=>x.Findings,cell:x=>N(x.Findings)},
      {k:'s',label:()=>T('Boyut'),w:'90px',r:true,wide:true,desc:true,val:x=>x.Size,cell:x=>bytes(x.Size)},{k:'h',label:()=>T('İçerik özeti'),w:'120px',wide:true,cell:x=>h('span',{class:'mono faint',text:x.Hash.slice(0,12)})},
      {k:'t',label:()=>T('Analiz'),w:'104px',cls:'t r',r:true,desc:true,val:x=>ms(x.At),cell:x=>ago(ms(x.At))}]});
    this.tabs=h('div',{class:'tabs',role:'tablist'});
    this.search=searchBox(f.q,T('Yol veya dosya ara'),v=>{f.q=v;up()});
    this.method=h('span');this.kind=selectBox(T('Kaynak türü'),[['',T('Tüm kaynaklar')],...['js','openapi','arsiv','tarama'].map(k=>[k,CC('kind.'+k)])],f.kind,v=>{f.kind=v;up()});
    this.wrap=h('div',{style:'display:contents'});
    root.append(this.tabs,h('div',{class:'toolbar'},this.search,this.method,h('span',{class:'sp'}),this.kind),this.wrap);
  },
  actions(){return project()?[h('button',{class:'btn primary',type:'button',onclick:()=>$('srcFile').click()},icon('upload'),h('span',{text:T('JS veya OpenAPI yükle')}))]:[]},
  update(){
    const f=S.f.api,d=S.data,eps=d?.Endpoints||[],files=d?.Files||[];
    this.tabs.replaceChildren(...tabs([['paths',T('Yollar'),eps.length],['files',T('Dosyalar'),files.length]],()=>f.tab,k=>{f.tab=k;this.update()}));
    const q=f.q.trim().toLowerCase();
    const upload=()=>h('div',{class:'actions'},h('button',{class:'btn primary',type:'button',onclick:()=>$('srcFile').click()},icon('upload'),h('span',{text:T('Dosya seç')})));
    if(f.tab==='files'){
      this.method.hidden=this.kind.hidden=true;if(this.files.el.parentNode!==this.wrap)this.wrap.replaceChildren(this.files.el,this.files.foot);
      this.files.set(files.filter(x=>!q||x.Name.toLowerCase().includes(q)),[h('b',{text:T('Analiz edilmiş dosya yok')}),h('p',{text:T('Projene ait JavaScript paketlerini veya JSON biçimindeki OpenAPI belgesini yükle. Dosyalar yalnızca bu bilgisayarda statik olarak incelenir.')}),upload()]);
      this.files.foot.textContent=T('{0} dosya · Bir satıra tıklayarak analizini silebilirsin',N(files.length));return}
    this.method.hidden=this.kind.hidden=false;if(this.list.el.parentNode!==this.wrap)this.wrap.replaceChildren(this.list.el,this.list.foot);
    const methods=[...new Set(eps.map(e=>e.Method))].sort();
    this.method.replaceChildren(selectBox(T('Yöntem'),[['',T('Tüm yöntemler')],...methods.map(m=>[m||'?',m||T('Bilinmiyor')])],f.method,v=>{f.method=v;this.update()}));
    const rows=eps.filter(e=>(!f.method||(e.Method||'?')===f.method)&&(!f.kind||e.kinds.includes(f.kind))&&(!q||e.lc.includes(q)));
    this.list.set(rows,eps.length?[h('b',{text:T('Eşleşen yol yok')}),h('p',{text:T('Arama metni veya seçili süzgeçler hiçbir kayıtla eşleşmiyor.')})]:
      [h('b',{text:T('Henüz API yolu çıkarılmadı')}),h('p',{text:T('Yollar üç yerden gelir: yüklediğin JS ve OpenAPI dosyaları, arşiv kaynaklarındaki eski URL\'ler ve canlı sayfalarda gezinme. Kodda veya arşivde görülen bir yol, canlı ya da erişilebilir olduğu anlamına gelmez.')}),upload()]);
    this.list.foot.textContent=(rows.length===eps.length?T('{0} yol',N(eps.length)):T('{0} / {1} yol',N(rows.length),N(eps.length)))+' · '+T('Kaynak gözlemi, canlı servis gözlemi değildir');
  },
  detail(e){
    openDrawer((e.Method||'?')+' '+e.Path,[
      h('p',{class:'note',text:T('Bu yol bir kaynakta görüldü. Canlı veya erişilebilir olup olmadığı ayrıca ölçülmedi.')}),
      kv([[T('Yöntem'),e.Method||T('Bilinmiyor')],[T('Canlı gözlem'),T('Gözlenmedi')],e.Host&&[T('Host'),h('span',{class:'mono',text:e.Host}),true],[T('Yol şablonu'),pathEl(e.Path),true],
        [T('Parametreler'),e.Params.length?h('span',{class:'mono',text:e.Params.map(p=>p.startsWith('?')?p.slice(1)+' '+T('(sorgu)'):p+' '+T('(yol)')).join(', ')}):null,true],e.Dynamic&&[T('Not'),T('Yolun bir bölümü statik olarak çözülemedi ve Dinamik olarak işaretlendi.'),true]]),
      h('section',null,h('h3',{text:T('Kaynak konumları')}),h('div',{class:'list'},e.Refs.map(r=>h('div',null,h('span',{class:'tag',text:CC('kind.'+r.Kind)}),h('span',{class:'grow mono',title:r.File,text:r.File}),h('small',{class:'mono',text:r.Line?T('satır {0}, sütun {1}',r.Line,r.Col):T('belge')})))))],
     [h('button',{class:'btn',type:'button',onclick:()=>copy(e.Path)},icon('copy'),h('span',{text:T('Yolu kopyala')}))],()=>this.list.clear());
  }};

/* Bulgular */
V.findings={title:()=>T('Bulgular'),fill:true,
  mount(root){
    this.list=new VList({label:T('Bulgu tablosu'),id:x=>x.ID,sort:'s',open:x=>this.detail(x),cols:[
      {k:'s',label:()=>T('Önem'),w:'92px',val:x=>x.rank,cell:x=>h('span',{class:'sev'},dot(SEVC[x.Severity]),CC('sev.'+x.Severity))},
      {k:'t',label:()=>T('Bulgu'),w:'minmax(180px,1.6fr)',val:x=>x.title,cell:x=>x.title},
      {k:'m',label:()=>T('Maskeli değer'),w:'minmax(150px,1fr)',wide:true,cell:x=>h('span',{class:'mono dim',text:x.Masked})},
      {k:'g',label:()=>T('Güven'),w:'80px',wide:true,val:x=>x.Confidence,cell:x=>CC('sev.'+x.Confidence)},
      {k:'r',label:()=>T('Konum'),w:'minmax(120px,1.2fr)',cell:x=>h('span',{class:'mono dim',title:refText(x.Refs[0]),text:refText(x.Refs[0])+(x.Refs.length>1?'  +'+(x.Refs.length-1):'')})},
      {k:'f',label:()=>T('İlk görülme'),w:'104px',cls:'t r',r:true,wide:true,desc:true,val:x=>x.f,cell:x=>ago(x.f)}]});
    this.search=searchBox(S.f.find.q,T('Bulgu veya dosya ara'),v=>{S.f.find.q=v;this.update()});
    root.append(h('div',{class:'toolbar'},this.search,h('span',{class:'sp'}),h('span',{class:'faint',text:T('Yalnız proje dosyalarında kural tabanlı tarama')})),this.list.el,this.list.foot);
  },
  actions(){return project()?[h('button',{class:'btn',type:'button',onclick:()=>$('srcFile').click()},icon('upload'),h('span',{text:T('Dosya yükle')}))]:[]},
  update(){
    const all=S.data?.Findings||[],q=S.f.find.q.trim().toLowerCase(),rows=all.filter(x=>!q||x.lc.includes(q));
    this.list.set(rows,all.length?[h('b',{text:T('Eşleşen bulgu yok')})]:[h('b',{text:T('Kayıtlı bulgu yok')}),h('p',{text:T('Proje dosyaları bilinen anahtar ve belirteç biçimleri için taranır. Eşleşmeler maskelenir; ham değer hiçbir yere kaydedilmez. Bir eşleşme tek başına geçerli bir sır olduğunu kanıtlamaz.')})]);
    this.list.foot.textContent=T('{0} / {1} bulgu · Metin eşleşmesi otomatik olarak kritik sayılmaz',N(rows.length),N(all.length));
  },
  detail(x){
    openDrawer(x.title,[
      h('div',{class:'verdict'},h('span',{class:'big sm',style:'--c:'+SEVC[x.Severity],text:CC('sev.'+x.Severity)}),h('p',null,h('b',{text:T('Güven düzeyi: {0}',CC('sev.'+x.Confidence))}),T('İlk görülme')+' '+ago(x.f))),
      kv([[T('Gerekçe'),CC('why.'+x.Rule),true],[T('Maskeli değer'),h('span',{class:'mono',text:x.Masked}),true],[T('Kural'),h('span',{class:'mono',text:x.Rule})],[T('Konum sayısı'),N(x.Refs.length)]]),
      h('p',{class:'note',text:T('Ham değer kaydedilmedi. Doğrulamak için dosyayı belirtilen konumda aç. Değer gerçekse ilgili sağlayıcıda iptal edilmesi için program sahibine bildir.')}),
      h('section',null,h('h3',{text:T('Konumlar')}),h('div',{class:'list'},x.Refs.map(r=>h('div',null,h('span',{class:'grow mono',title:r.File,text:r.File}),h('small',{class:'mono',text:T('satır {0}, sütun {1}',r.Line,r.Col)})))))],[],()=>this.list.clear());
  }};

/* İşler */
V.jobs={title:()=>T('İşler'),
  mount(root){this.root=root;this.all=false},
  actions(){const p=project();return p&&p.Roots.length&&!activeJob(p.ID)?[h('button',{class:'btn primary',type:'button',onclick:()=>runScan()},icon('play'),h('span',{text:T('Taramayı başlat')}))]:[]},
  update(){
    const p=project(),names=Object.fromEntries(S.meta.Projects.map(x=>[x.ID,x.Name]));
    const jobs=S.meta.Jobs.filter(j=>this.all||!p||j.Project===p.ID),evs=S.meta.Events.filter(e=>this.all||!p||!e.Project||e.Project===p.ID);
    const scope=h('div',{class:'chips'},[[false,T('Bu proje')],[true,T('Tüm projeler')]].map(([v,t])=>h('button',{class:'chip',type:'button','aria-pressed':String(this.all===v),text:t,onclick:()=>{this.all=v;this.update()}})));
    const tools=Object.fromEntries(S.meta.Tools.map(t=>[t.Name,t]));
    const jobCard=j=>{
      const active=j.State==='calisiyor'||j.State==='bekliyor',steps=Object.fromEntries(j.Steps.map(s=>[s.Source,s]));
      return h('section',{class:'card'},h('header',null,h('h2',null,T('İş #{0}',j.ID)+' ',h('span',{class:'faint',style:'font-weight:400',text:(names[j.Project]||T('Silinmiş proje'))+' · '+(j.Kind==='zamanlanmış'?T('Zamanlanmış'):j.Kind==='hafif'?T('Hafif tur'):T('Elle başlatıldı'))})),
          stateTag('job',JOBC,j.State),h('span',{title:full(ms(j.Started||j.Queued)),text:j.Started?T('{0} başladı',ago(ms(j.Started)))+(j.Ended?' · '+T('{0} sürdü',span(ms(j.Started),ms(j.Ended))):''):T('Kuyrukta')}),
          active&&h('button',{class:'btn mini',type:'button',text:T('İptal et'),onclick:()=>cancelJob(j.ID)})),
        j.Error&&h('p',{class:'dim jerr',text:CC('jerr.'+j.Error,j.Info)}),pipeRows(steps,j,tools,null,j.Steps.map(s=>s.Source)));
    };
    const single=p&&p.Roots.length&&!activeJob(p.ID)?selectBox(T('Tek adım çalıştır'),[['',T('Tek adım çalıştır')],...S.meta.Sources.map(s=>[s,CC('src.'+s)])],'',v=>{if(v)runScan([v])}):null;
    this.root.replaceChildren(h('div',{class:'toolbar'},scope,h('span',{class:'sp'}),h('span',{class:'faint',text:T('Her proje için aynı anda tek iş çalışır')}),single),
      h('div',{class:'grid2'},h('div',{class:'stack'},jobs.length?jobs.map(jobCard):h('section',{class:'card'},h('p',{class:'blank'},h('b',{text:T('Henüz iş çalışmadı')}),T('Bir taramayı Genel bakış ekranından veya buradan başlatabilirsin.')))),
        card(T('Hata akışı'),h('span',{text:evs.length?T('{0} kayıt, yeniden başlatmada korunur',N(evs.length)):''}),evs.length?h('ul',{class:'rows'},evs.slice(0,40).map(eventRow)):h('p',{class:'blank',text:T('Kayıtlı hata yok.')}))));
  }};

/* Kapsam: proje ayarları ve veri */
V.scope={title:()=>T('Kapsam'),
  mount(root){this.root=root;this.for=null},
  actions(){return []},
  update(){
    const p=project();if(!p){this.for=null;this.root.replaceChildren(welcome());return}
    // Form, kullanıcı yazarken yeniden çizilmez; yalnızca proje veya dil değiştiğinde kurulur.
    if(this.for!==p.ID+LANG){
      this.for=p.ID+LANG;const form=h('form',{class:'form'});
      const submit=projectForm(form,p,T('Değişiklikleri kaydet'),async()=>{this.for=null;await poll();toast(T('Kapsam kaydedildi'),T('Yeni ayarlar sonraki işten itibaren uygulanır.'))},true);
      form.append(h('div',null,submit));
      this.side=h('div',{class:'stack'});
      this.root.replaceChildren(h('div',{class:'grid2'},card(T('Proje ve kapsam'),null,h('div',{class:'pad'},form)),this.side));
    }
    const d=S.data,row=(title,sub,btn)=>h('div',{class:'danger-row'},h('div',null,title,h('small',{text:sub})),btn);
    const cands=(d&&d.Candidates)||[],open=cands.filter(c=>!c.Ignored),hidden=cands.length-open.length;
    const act=async(c,what,msg)=>{try{await api('/api/project/'+p.ID+'/candidate?do='+what+'&root='+encodeURIComponent(c.Root),{method:'POST'});if(what==='add')this.for=null;await poll();toast(msg,c.Root)}catch(x){oops(x,T('İşlem tamamlanamadı'))}};
    const candRow=c=>h('li',{class:c.Ignored?'off':null},h('div',{class:'grow'},h('p',{class:'mono',title:c.Root,text:c.Root}),h('small',{title:c.Sample,text:c.Evidence.map(e=>CC('ev.'+e)).join(' · ')+(c.Sample?' · '+c.Sample.replace(/^https?:\/\//,''):'')})),
      c.Ignored?h('button',{class:'btn ghost mini',type:'button',text:T('Geri al'),onclick:()=>act(c,'restore',T('Aday geri alındı'))}):
      [h('button',{class:'btn ghost mini',type:'button',text:T('Yoksay'),onclick:()=>act(c,'ignore',T('Aday yok sayıldı'))}),
       h('button',{class:'btn mini',type:'button',text:T('Kapsama ekle'),onclick:()=>confirmBox({title:T('Bu alan adı kapsama eklensin mi?'),text:T('Eklenen kök alan adına sonraki taramada istek gönderilir. Yalnızca test etme iznin varsa ekle.'),name:c.Root,type:T('Kök alan adı'),count:c.Evidence.map(e=>CC('ev.'+e)).join(', '),accept:T('Kapsama ekle'),run:()=>act(c,'add',T('Kök alan adı eklendi'))})})]);
    const candCard=card(T('Aday kök alan adları'),h('span',{text:open.length?T('{0} aday',N(open.length)):''}),
      open.length||(this.showIgnored&&hidden)?h('ul',{class:'rows'},(this.showIgnored?cands:open).slice(0,60).map(candRow)):h('p',{class:'blank'},h('b',{text:T('Aday yok')}),T('Sertifikalarda veya güvenlik başlıklarında kapsam içi adlarla birlikte görülen başka kök alan adları burada listelenir. Onaylamadıkça hiçbiri taranmaz.')),
      hidden?h('div',{class:'pad'},h('button',{class:'btn ghost mini',type:'button',text:this.showIgnored?T('Yok sayılanları gizle'):T('Yok sayılan {0} adayı göster',N(hidden)),onclick:()=>{this.showIgnored=!this.showIgnored;this.update()}})):null);
    this.side.replaceChildren(candCard,card(T('Veri'),h('span',{text:T('Diskte {0}',bytes(p.Bytes))}),
      row(T('CSV içe aktar'),T('observed_at,url,status başlıklı gözlem dosyası'),h('div',{class:'pair'},h('button',{class:'btn ghost',type:'button',text:T('Şablon'),onclick:()=>download('gozlem-sablonu.csv',TEMPLATE)}),h('button',{class:'btn',type:'button',text:T('Dosya seç'),onclick:()=>$('csvFile').click()}))),
      row(T('İş geçmişi ve önbelleği temizle'),T('Envanter korunur; iş kayıtları, hata akışı, RDAP ve dosya özetleri silinir'),h('button',{class:'btn',type:'button',text:T('Temizle'),onclick:()=>removeThing('cache','',{title:T('İş geçmişi ve önbellek temizlensin mi?'),accept:T('Temizle'),done:T('Önbellek temizlendi'),name:p.Name,type:T('İş kayıtları, hata akışı, RDAP yanıtı, dosya özetleri'),count:T('Hostlar ve servisler etkilenmez'),text:T('Envanter olduğu gibi kalır. Dosyalar bir sonraki yüklemede yeniden analiz edilir.')})})),
      row(T('Envanteri sıfırla'),T('Hostlar, servisler, sertifika adları, API yolları, bulgular ve ekran görüntüleri silinir; kapsam korunur'),h('button',{class:'btn danger',type:'button',text:T('Sıfırla'),onclick:()=>removeThing('data','',{title:T('Envanter sıfırlansın mı?'),accept:T('Envanteri sıfırla'),done:T('Envanter sıfırlandı'),name:p.Name,type:T('Projenin bütün gözlem verisi'),count:T('{0} host, {1} servis, {2} yol',N(d?.Hosts.length),N(d?.Services.length),N(d?.Endpoints.length)),text:T('Proje ayarları ve kapsam korunur. Silinen kayıtlar geri getirilemez; sonraki tarama envanteri baştan oluşturur.')})})),
      row(T('Projeyi sil'),T('Proje, bütün verisi ve zamanlanmış işleri kaldırılır'),h('button',{class:'btn danger',type:'button',text:T('Projeyi sil'),onclick:()=>removeThing('project','',{title:T('Proje silinsin mi?'),accept:T('Projeyi sil'),done:T('Proje silindi'),name:p.Name,type:T('Proje, kapsam, envanter ve zamanlama'),count:T('{0} host, {1} servis',N(d?.Hosts.length),N(d?.Services.length)),text:T('Çalışan işi iptal edilir, zamanlaması kapatılır ve bütün verisi kalıcı olarak silinir. Diğer projeler etkilenmez.')})}))));
  }};

/* Ayarlar: anahtarlar, bildirim, güncelleme, araçlar */
V.settings={title:()=>T('Ayarlar'),
  mount(root){this.root=root;this.built=null;this.upd=null},
  actions(){return []},
  async save(body,ok){try{await api('/api/settings',{method:'POST',json:body});this.built=null;await poll();toast(ok)}catch(e){oops(e,T('Kaydedilemedi'))}},
  update(){
    const st=S.meta.Settings;
    if(this.built!==LANG){
      this.built=LANG;
      const secret=(label,hint,view)=>{const i=h('input',{class:'input',type:'password',autocomplete:'off',placeholder:view.Set?(view.Tail?T('Kayıtlı (…{0})',view.Tail):T('Kayıtlı')):T('Boş')});return [field(label,hint,i),i]};
      /* Anahtarlar */
      const [ghF,gh]=secret(T('GitHub belirteci'),T('github-subdomains ve Subfinder\'ın GitHub kaynağı için'),st.GitHubToken),[pdF,pd]=secret(T('ProjectDiscovery anahtarı'),T('Chaos ve asnmap için'),st.PDCPKey);
      const provs=h('div',{class:'provs'}),edits={};
      const addRow=(name,view)=>{const n=h('input',{class:'input mono',value:name,placeholder:T('sağlayıcı adı (örnek: securitytrails)'),readonly:!!view,list:'provList'}),k=h('input',{class:'input',type:'password',autocomplete:'off',placeholder:view?(view.Tail?T('Kayıtlı (…{0})',view.Tail):T('Kayıtlı')):T('Anahtar')});
        const row=h('div',{class:'prov'},n,k,h('button',{class:'btn ghost mini',type:'button',text:T('Kaldır'),onclick:()=>{if(view)edits[name]='';row.remove()}}));row.read=()=>{const nm=n.value.trim().toLowerCase();if(nm&&k.value)edits[nm]=k.value};provs.append(row)};
      for(const [name,view] of Object.entries(st.Keys||{}).sort())addRow(name,view);
      const keysForm=h('form',{class:'form',onsubmit:e=>{e.preventDefault();for(const r of provs.children)r.read();const body={Keys:edits};if(gh.value)body.GitHubToken=gh.value;if(pd.value)body.PDCPKey=pd.value;this.save(body,T('Anahtarlar kaydedildi'))}},
        h('p',{class:'dim',text:T('Anahtarlar yalnızca bu bilgisayarda saklanır ve arayüze geri gönderilmez. Anahtarsız kaynakların çoğu devre dışı kalır; en büyük artış buradan gelir.')}),
        h('div',{class:'two'},ghF,pdF),h('label',null,T('Subfinder sağlayıcıları'),provs),
        h('datalist',{id:'provList'},['bevigil','binaryedge','bufferover','builtwith','c99','censys','certspotter','chaos','chinaz','dnsdb','dnsdumpster','fofa','fullhunt','github','hunter','intelx','leakix','netlas','quake','robtex','securitytrails','shodan','threatbook','virustotal','whoisxmlapi','zoomeyeapi'].map(v=>h('option',{value:v}))),
        h('div',{class:'pair'},h('button',{class:'btn',type:'button',onclick:()=>addRow('',null)},icon('plus'),h('span',{text:T('Ekle')})),h('button',{class:'btn primary',type:'submit'},h('span',{text:T('Anahtarları kaydet')}))));
      /* Bildirimler */
      const [tgF,tg]=secret(T('Telegram bot belirteci'),null,st.TelegramToken),[dcF,dc]=secret(T('Discord webhook adresi'),null,st.Discord);
      const chat=h('input',{class:'input',value:st.TelegramChat||'',placeholder:'-1001234567890'}),nl=h('select',null,[['tr',T('Türkçe')],['en',T('İngilizce')]].map(([v,t])=>h('option',{value:v,selected:st.Lang===v,text:t})));
      const notifyForm=h('form',{class:'form',onsubmit:e=>{e.preventDefault();const body={TelegramChat:chat.value,Lang:nl.value};if(tg.value)body.TelegramToken=tg.value;if(dc.value)body.Discord=dc.value;this.save(body,T('Bildirim ayarları kaydedildi'))}},
        h('p',{class:'dim',text:T('Her iş bitiminde tek bir özet gönderilir: yeni hostlar, yeni servisler, durum değişiklikleri ve yeni sertifika adları. Değişiklik yoksa mesaj gitmez.')}),
        h('div',{class:'two'},tgF,field(T('Telegram sohbet kimliği'),null,chat)),h('div',{class:'two'},dcF,field(T('Bildirim dili'),null,nl)),
        h('div',{class:'pair'},h('button',{class:'btn',type:'button',text:T('Deneme mesajı gönder'),onclick:async()=>{try{await api('/api/settings/test',{method:'POST'});toast(T('Deneme mesajı gönderildi'))}catch(x){oops(x,T('İşlem tamamlanamadı'))}}}),h('button',{class:'btn primary',type:'submit'},h('span',{text:T('Bildirimleri kaydet')}))));
      /* Güncelleme */
      const repo=h('input',{class:'input mono',value:st.Repo||'',placeholder:T('sahip/depo')}),branch=h('input',{class:'input mono',value:st.Branch||'main'});
      this.updBox=h('div',{class:'updbox'});
      const updForm=h('form',{class:'form',onsubmit:e=>{e.preventDefault();this.upd=null;this.save({Repo:repo.value,Branch:branch.value},T('Depo ayarı kaydedildi'))}},
        h('div',{class:'two'},field(T('Depo'),null,repo),field(T('Dal'),null,branch)),this.updBox,
        h('div',{class:'pair'},h('button',{class:'btn',type:'button',text:T('Güncellemeyi denetle'),onclick:()=>this.check()}),h('button',{class:'btn primary',type:'submit'},h('span',{text:T('Değişiklikleri kaydet')}))));
      this.toolsCard=h('div');this.wordsList=h('div');
      const wname=h('input',{class:'input mono',placeholder:T('liste adı (örnek: sirket-adlari)'),maxlength:'40',required:true}),wtext=h('textarea',{rows:'4',placeholder:'vpn-tr\nportal2\nstaging.api',spellcheck:'false'});
      const wfile=h('input',{type:'file',accept:'.txt,text/plain',hidden:true,onchange:async()=>{const f=wfile.files[0];if(!f)return;if(f.size>48*1048576){toast(T('Dosya çok büyük'),T('En çok 48 MiB yüklenebilir.'),true);wfile.value='';return}
        if(!wname.value)wname.value=f.name.replace(/\.[^.]+$/,'').toLowerCase().replace(/[^a-z0-9._-]+/g,'-').slice(0,40);this.pending=f;wtext.value='';wtext.placeholder=T('{0} seçildi ({1})',f.name,bytes(f.size))}});
      const wordsForm=h('form',{class:'form',onsubmit:async e=>{e.preventDefault();const body=this.pending||wtext.value;if(!this.pending&&!wtext.value.trim())return;
          try{const r=await api('/api/wordlists/'+encodeURIComponent(wname.value.trim().toLowerCase()),{method:'POST',body});this.pending=null;wfile.value='';wtext.value='';wtext.placeholder='vpn-tr\nportal2';await poll();
            toast(T('{0} kelime eklendi',N(r.Added)),T('{0} yinelenen ve {1} geçersiz satır atıldı.',N(r.Duplicate),N(r.Invalid)))}catch(x){oops(x,T('Liste eklenemedi'))}}},
        h('p',{class:'dim',text:T('Kendi kelimelerini ekle: her satıra bir ad. Hazır listelerde veya başka bir listende zaten bulunan kelimeler atılır, böylece her kelime bir kez denenir. Listeler bütün projelerin kaba kuvvet adımında kullanılır.')}),
        this.wordsList,field(T('Liste adı'),T('Aynı adla yeniden eklersen kelimeler o listeye birleştirilir.'),wname),field(T('Kelimeler'),null,wtext),wfile,
        h('div',{class:'pair'},h('button',{class:'btn',type:'button',onclick:()=>wfile.click()},icon('upload'),h('span',{text:T('Dosya seç')})),h('button',{class:'btn primary',type:'submit'},h('span',{text:T('Listeye ekle')}))));
      this.root.replaceChildren(h('div',{class:'grid2'},h('div',{class:'stack'},card(T('Sağlayıcı anahtarları'),null,h('div',{class:'pad'},keysForm)),card(T('Kelime listeleri'),h('span',{text:T('Kaba kuvvet için')}),h('div',{class:'pad'},wordsForm)),card(T('Bildirimler'),null,h('div',{class:'pad'},notifyForm))),
        h('div',{class:'stack'},card(T('Güncelleme'),h('span',{text:T('Sürüm')+' '+S.meta.Version}),h('div',{class:'pad'},updForm)),this.toolsCard)));
      this.paintUpd();
    }
    const lists=S.meta.Wordlists||[],sig=JSON.stringify(lists)+LANG;
    if(this.wordsSig!==sig){this.wordsSig=sig;this.wordsList.replaceChildren(h('div',{class:'list'},lists.map(w=>h('div',null,
      h('span',{class:'grow'+(w.Kind==='kullanici'?' mono':''),text:w.Kind==='kullanici'?w.Name:CC('wl.'+w.Name)}),h('span',{class:'tag',text:CC('wlkind.'+w.Kind)}),h('small',{class:'mono',text:T('{0} kelime',N(w.Count))}),
      w.Kind==='kullanici'?h('button',{class:'btn ghost mini',type:'button',text:T('Sil'),onclick:async()=>{try{await api('/api/wordlists/'+encodeURIComponent(w.Name)+'?do=remove',{method:'POST'});await poll();toast(T('Liste silindi'),w.Name)}catch(x){oops(x,T('İşlem tamamlanamadı'))}}}):null))))}
    this.toolsCard.replaceChildren(card(T('Araçlar'),h('span',{text:T('İmajda kurulu sürümler')}),h('ul',{class:'rows tools'},S.meta.Tools.map(t=>h('li',null,h('div',{class:'grow'},h('p',{text:CC('tool.'+t.Name)})),
      t.Kind==='ağ'?h('span',{class:'tag',text:T('Ağ kaynağı')}):t.Installed?h('span',{class:'state'},dot('var(--ok)'),t.Version?T('Sürüm {0}',t.Version):T('Kurulu')):h('span',{class:'state'},dot('var(--server)'),T('Kurulu değil')))))));
  },
  async check(){try{this.upd=await api('/api/update')}catch(e){this.upd=null;oops(e,T('İşlem tamamlanamadı'));return}this.paintUpd()},
  paintUpd(){
    const u=this.upd,b=this.updBox;if(!b)return;
    if(!u){b.replaceChildren(S.meta.Settings.Repo?null:h('p',{class:'note',text:T('Depo adresi henüz tanımlanmadı.')}));return}
    if(!u.Configured){b.replaceChildren(h('p',{class:'note',text:T('Depo adresi henüz tanımlanmadı.')}));return}
    b.replaceChildren(kv([[T('Çalışan sürüm'),h('span',{class:'mono',text:u.Version+(u.Commit?' · '+u.Commit.slice(0,10):'')})],[T('Depodaki son gönderim'),h('span',{class:'mono',text:(u.Latest||'').slice(0,10)+' · '+ago(ms(u.Date))})],[T('Not'),u.Message,true]]),
      u.Newer?h('p',{class:'note hot'},T('Yeni sürüm var. Terminalde şu komutu çalıştır:'),' ',h('code',{text:'kagefinder update'})):h('p',{class:'note',text:u.Known?T('Güncelsin.'):T('Bu derlemenin gönderim kimliği bilinmiyor; depodaki son gönderim yukarıda.')}));
  }};

/* ---- Gezinme ---- */
const NAV=['overview','hosts','services','api','findings','jobs','scope','settings'];
let mounted=null;
function go(view,force){
  if(!V[view])view='overview';
  if(location.hash!=='#/'+view){history.replaceState(null,'','#/'+view)}
  if(S.view!==view||force){closeDrawer();S.view=view;mounted=null}
  refresh();
}
function refresh(){
  const p=project(),c=p?p.Counts:{},v=V[S.view];
  const badge={hosts:c.Hosts,services:c.Services,api:c.Endpoints,findings:c.Findings};
  const running=S.meta?.Jobs?.some(j=>j.State==='calisiyor');
  $('nav').replaceChildren(...NAV.map(k=>h('a',{href:'#/'+k,'aria-current':S.view===k?'page':null,title:V[k].title()},icon(k),h('span',{text:V[k].title()}),k==='jobs'&&running?h('i',{class:'live',title:T('Çalışan iş var')}):badge[k]?h('b',{text:N(badge[k])}):null)));
  $('projName').textContent=p?p.Name:T('Proje yok');$('projRoot').textContent=p?(p.Roots[0]||T('yalnız CSV'))+(p.Roots.length>1?' +'+(p.Roots.length-1):''):'';
  $('title').textContent=v.title();$('subtitle').textContent=p&&S.view!=='overview'&&S.view!=='settings'?p.Name:'';
  $('seekText').textContent=T('Ara veya komut çalıştır');$('aboutBtn').title=T('Hakkında');$('langBtn').textContent=LANG==='tr'?'EN':'TR';$('langBtn').title=T('Dili değiştir: English');paintTheme();
  $('nav').setAttribute('aria-label',T('Bölümler'));$('dClose').setAttribute('aria-label',T('Ayrıntıyı kapat'));$('pInput').placeholder=T('Host, servis veya komut ara');$('pHelp').replaceChildren(h('span',null,h('kbd',{text:'↑'}),h('kbd',{text:'↓'}),' '+T('gez')),h('span',null,h('kbd',{text:'Enter'}),' '+T('seç')),h('span',null,h('kbd',{text:'Esc'}),' '+T('kapat')));
  document.documentElement.lang=LANG;paintConn();
  document.title=(p?p.Name+' · ':'')+v.title()+' · KageFinder';
  const root=$('view');
  if(!S.meta){mounted=null;root.className='view';root.replaceChildren(h('p',{class:'blank'},h('b',{text:S.online===false?T('Panel sunucusuna ulaşılamıyor'):T('Yükleniyor')}),S.online===false?C('err.NET-000'):''));$('actions').replaceChildren();return}
  if(!p&&(v.fill||S.view==='jobs')){mounted=null;root.className='view';root.replaceChildren(welcome());$('actions').replaceChildren();return}
  if(mounted!==S.view+LANG){root.replaceChildren();root.className='view'+(v.fill?' fill':'');v.mount(root);mounted=S.view+LANG}
  $('actions').replaceChildren(...v.actions());
  v.update();
}
addEventListener('hashchange',()=>go(location.hash.slice(2)));
$('nav').addEventListener('click',e=>{const a=e.target.closest('a');if(a){e.preventDefault();go(a.getAttribute('href').slice(2))}});
/* Tema: ad listesi theme.js ve app.css içindeki [data-theme] kümeleriyle aynı olmalıdır. */
const THEMES=['kara','yesil'];
const theme=()=>document.documentElement.dataset.theme||THEMES[0];
const themeName=k=>k==='yesil'?T('Yeşil'):T('Siyah');
function paintTheme(){const b=$('themeBtn');b.title=T('Tema: {0}',themeName(theme()));b.setAttribute('aria-label',b.title);$('favicon').href=theme()==='kara'?'/favicon-mono.png':'/favicon.png'}
function setTheme(k){if(!THEMES.includes(k))return;document.documentElement.dataset.theme=k;store.set('theme',k);paintTheme()}
$('themeBtn').addEventListener('click',()=>setTheme(THEMES[(THEMES.indexOf(theme())+1)%THEMES.length]));
function setLang(l){LANG=l;store.set('lang',l);locale();mounted=null;closeDrawer();refresh();paintSplash()}
$('langBtn').addEventListener('click',()=>setLang(LANG==='tr'?'en':'tr'));

/* Proje menüsü */
function switchProject(id){if(id===S.pid)return;S.pid=id;store.set('pid',id);S.data=null;mounted=null;go(S.view,true);poll()}
function toggleMenu(open){
  const m=$('projMenu');if(open===undefined)open=m.hidden;m.hidden=!open;$('projBtn').setAttribute('aria-expanded',String(open));if(!open)return;
  m.replaceChildren(...(S.meta?.Projects||[]).map(p=>h('button',{type:'button',role:'menuitemradio','aria-checked':String(p.ID===S.pid),onclick:()=>{toggleMenu(false);switchProject(p.ID)}},
    h('span',{class:'grow',text:p.Name}),h('small',{text:N(p.Counts.Services)}))),
    (S.meta?.Projects||[]).length?h('hr'):null,h('button',{type:'button',role:'menuitem',onclick:()=>{toggleMenu(false);newProject()}},icon('plus'),T('Yeni proje')));
  m.querySelector('button')?.focus();
}
$('projBtn').addEventListener('click',()=>toggleMenu());
document.addEventListener('click',e=>{if(!$('projMenu').hidden&&!e.target.closest('.switchbox'))toggleMenu(false)});

/* Sürükle bırak */
let dragDepth=0;const hasFiles=e=>[...(e.dataTransfer?.types||[])].includes('Files');
addEventListener('dragenter',e=>{if(hasFiles(e)){dragDepth++;$('drop').textContent=S.view==='api'||S.view==='findings'?T('Analiz için dosyaları bırak'):T('CSV dosyasını içe aktarmak için bırak');$('drop').hidden=false;e.preventDefault()}});
addEventListener('dragover',e=>{if(hasFiles(e))e.preventDefault()});
addEventListener('dragleave',()=>{if(dragDepth&&!--dragDepth)$('drop').hidden=true});
addEventListener('drop',e=>{if(!hasFiles(e))return;e.preventDefault();dragDepth=0;$('drop').hidden=true;if(document.querySelector('dialog[open]'))return;
  const files=[...e.dataTransfer.files];if(S.view==='api'||S.view==='findings'||!/\.csv$/i.test(files[0].name))analyzeFiles(files);else importCSV(files[0])});

/* Komut paleti */
let pItems=[],pIndex=0;
function commands(){
  const p=project(),c=[[T('Yeni proje'),newProject],[T('CSV içe aktar'),()=>$('csvFile').click()],[T('Dili değiştir: English'),()=>setLang(LANG==='tr'?'en':'tr')],[T('Temayı değiştir'),()=>$('themeBtn').click()],[T('Hakkında'),()=>openSplash(true)]];
  c.unshift(...NAV.map(k=>[T('Git: {0}',V[k].title()),()=>go(k)]));
  if(p){
    if(p.Roots.length)c.push([T('Taramayı başlat'),()=>runScan()],[T('Yalnız DNS\'i yeniden sorgula'),()=>runScan(['dnsx'])],[T('Yalnız HTTP servislerini yeniden gözle'),()=>runScan(['httpx'])]);
    c.push([T('Yalnız 403 yanıtlarını göster'),()=>{S.f.svc={...blankSvc(),cls:'403'};go('services',true)}],[T('Durumu değişen servisleri göster'),()=>{S.f.svc={...blankSvc(),changed:true};go('services',true)}],
      [T('JS veya OpenAPI dosyası yükle'),()=>$('srcFile').click()],[T('Boş CSV şablonunu indir'),()=>download('gozlem-sablonu.csv',TEMPLATE)])}
  for(const x of S.meta?.Projects||[])if(x.ID!==S.pid)c.push([T('Projeye geç: {0}',x.Name),()=>switchProject(x.ID)]);
  return c;
}
function openPalette(){if($('modal').open||$('splash').open)return;$('pInput').value='';fillPalette();$('palette').showModal();$('pInput').focus()}
function fillPalette(){
  const q=$('pInput').value.trim().toLowerCase(),list=$('pList');pItems=[];list.replaceChildren();
  const add=(node,run)=>{const i=pItems.length;node.id='p'+i;node.setAttribute('role','option');node.addEventListener('click',()=>runPalette(i));node.addEventListener('mousemove',()=>{if(pIndex!==i){pIndex=i;markPalette()}});pItems.push(run);list.append(node)};
  const group=t=>list.append(h('li',{class:'group',role:'presentation',text:t}));
  if(q&&S.data){
    const svcs=S.data.Services.filter(r=>r.lc.includes(q)).slice(0,6),hosts=S.data.Hosts.filter(x=>x.lc.includes(q)).slice(0,5);
    if(svcs.length){group(T('Servisler'));for(const r of svcs)add(h('li',null,schemeTag(r),h('span',{class:'grow mono',text:r.host+(r.custom?':'+r.port:'')}),h('small',null,code(r.Status))),()=>{go('services');V.services.detail(r)})}
    if(hosts.length){group(T('Hostlar'));for(const x of hosts)add(h('li',null,h('span',{class:'grow mono',text:x.Name}),h('small',{text:x.DNS?CC('dns.'+x.dns):T('Sorgulanmadı')})),()=>{go('hosts');V.hosts.detail(x)})}
  }
  const cmds=commands().filter(c=>c[0].toLocaleLowerCase(loc()).includes(q));
  if(cmds.length){group(T('Komutlar'));for(const c of cmds)add(h('li',null,h('span',{class:'grow',text:c[0]})),c[1])}
  if(!pItems.length)group(T('Eşleşen kayıt veya komut yok.'));
  pIndex=0;markPalette();
}
function markPalette(){pItems.forEach((_,i)=>$('p'+i).setAttribute('aria-selected',String(i===pIndex)));const cur=$('p'+pIndex);if(cur){cur.scrollIntoView({block:'nearest'});$('pInput').setAttribute('aria-activedescendant',cur.id)}}
function runPalette(i){const run=pItems[i];if(!run)return;$('palette').close();run()}
$('seek').addEventListener('click',openPalette);$('pInput').addEventListener('input',fillPalette);
$('pInput').addEventListener('keydown',e=>{
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(pItems.length){pIndex=(pIndex+(e.key==='ArrowDown'?1:-1)+pItems.length)%pItems.length;markPalette()}}
  else if(e.key==='Enter'){e.preventDefault();runPalette(pIndex)}});
for(const d of [$('palette'),$('modal')])d.addEventListener('click',e=>{if(e.target===d)d.close()});

/* Karşılama penceresi */
function paintSplash(){
  const link=(href,text,primary)=>h('a',{class:'btn'+(primary?' primary':''),href,target:'_blank',rel:'noopener noreferrer'},h('span',{text}));
  const never=h('input',{type:'checkbox',checked:!!store.get('nosplash',false),onchange:e=>store.set('nosplash',e.target.checked)});
  $('splashBody').replaceChildren(
    h('div',{class:'splash-pick'},
      h('div',{class:'chips',role:'group','aria-label':'Dil / Language'},[['tr','Türkçe'],['en','English']].map(([k,n])=>h('button',{class:'chip',type:'button','aria-pressed':String(LANG===k),lang:k,onclick:()=>{if(LANG!==k){setLang(k);$('enterBtn').focus()}}},n))),
      h('div',{class:'chips',role:'group','aria-label':T('Tema')},THEMES.map(k=>h('button',{class:'chip',type:'button','aria-pressed':String(theme()===k),'data-theme-pick':k,onclick:()=>{setTheme(k);paintSplash();$('enterBtn').focus()}},h('i',{class:'swatch'}),themeName(k))))),
    h('p',{class:'tagline','data-text':T('Karanlıkta ne varsa bulur.'),text:T('Karanlıkta ne varsa bulur.')}),
    h('p',{class:'lead',text:T('KageFinder\'ı kullandığın için teşekkürler.')}),
    h('p',{text:T('Bu aracı açık kaynak olarak geliştiriyoruz. Yalnızca test etme iznin olan sistemlerde kullan.')+' '+T('Soruların veya önerilerin için GitHub üzerinden ya da e-postayla bize ulaşabilirsin.')}),
    h('div',{class:'links'},BRAND.github?link(BRAND.github,T('GitHub\'da aç'),true):null,link('mailto:'+BRAND.email,BRAND.email)),
    h('div',{class:'others'},h('span',{text:T('Diğer projelerimiz')}),BRAND.sites.map(s=>h('a',{href:'https://'+s,target:'_blank',rel:'noopener noreferrer',text:s}))),
    h('div',{class:'enter'},h('label',null,never,' ',T('Bir daha gösterme')),h('button',{class:'btn primary big',type:'button',id:'enterBtn',onclick:()=>$('splash').close()},h('span',{text:T('Panele gir')}))));
}
function openSplash(force){
  let seen=false;try{seen=sessionStorage.getItem('kf.splash')==='1'}catch{}
  if(!force&&(seen||store.get('nosplash',false)))return;
  try{sessionStorage.setItem('kf.splash','1')}catch{}
  paintSplash();$('splash').showModal();$('enterBtn').focus();
}
$('aboutBtn').append(icon('info'));$('aboutBtn').addEventListener('click',()=>openSplash(true));

addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();$('palette').open?$('palette').close():openPalette();return}
  if(document.querySelector('dialog[open]'))return;
  if(e.key==='Escape'){if(!$('projMenu').hidden)toggleMenu(false);else closeDrawer();return}
  const typing=/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName||'');
  if(typing||e.ctrlKey||e.metaKey||e.altKey)return;
  if(e.key==='/'){const s=$('view').querySelector('.search input');if(s){e.preventDefault();s.focus();s.select()}}
});

/* ---- Başlangıç ---- */
S.view=V[location.hash.slice(2)]?location.hash.slice(2):'overview';
refresh();poll();openSplash(false);
setInterval(()=>{if(!document.hidden&&S.meta&&mounted===S.view+LANG&&(S.view==='overview'||S.view==='jobs')&&!document.querySelector('dialog[open]')&&!$('view').contains(document.activeElement))V[S.view].update()},5000);
