const state={rows:[],machineCode:''};
const enc=new TextEncoder();
const dec=new TextDecoder();

async function sha256(bytes){
  return new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
}

function concat(...arrays){
  const len=arrays.reduce((a,b)=>a+b.length,0);
  const out=new Uint8Array(len);
  let offset=0;
  for(const arr of arrays){
    out.set(arr,offset);
    offset+=arr.length;
  }
  return out;
}

function b64ToBytes(text){
  return Uint8Array.from(atob(text),c=>c.charCodeAt(0));
}

function eq(a,b){
  if(a.length!==b.length) return false;
  for(let i=0;i<a.length;i++){
    if(a[i]!==b[i]) return false;
  }
  return true;
}

function xorBytes(a,b){
  const out=new Uint8Array(a.length);
  for(let i=0;i<a.length;i++) out[i]=a[i]^b[i];
  return out;
}

async function deriveKeys(password,salt){
  const base=await crypto.subtle.importKey('raw',enc.encode(password),{name:'PBKDF2'},false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:200000,hash:'SHA-256'},base,512);
  const raw=new Uint8Array(bits);
  return {secret:raw.slice(0,32),auth:raw.slice(32)};
}

async function keystream(secret,nonce,length){
  const chunks=[];
  let size=0;
  let counter=0;
  while(size<length){
    const ctr=new Uint8Array(4);
    new DataView(ctr.buffer).setUint32(0,counter);
    const block=await sha256(concat(secret,nonce,ctr));
    chunks.push(block);
    size+=block.length;
    counter++;
  }
  return concat(...chunks).slice(0,length);
}

async function hmacSha256(keyBytes,data){
  const key=await crypto.subtle.importKey('raw',keyBytes,{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC',key,data));
}

async function machineCode(){
  const raw=enc.encode([navigator.userAgent,navigator.language,screen.width+'x'+screen.height].join('|'));
  const digest=await sha256(raw);
  return Array.from(digest.slice(0,8)).map(v=>v.toString(16).padStart(2,'0')).join('').toUpperCase();
}

function csvParse(text){
  const rows=[];
  let row=[],cell='',quote=false;
  for(let i=0;i<text.length;i++){
    const ch=text[i];
    const next=text[i+1];
    if(quote){
      if(ch=='"' && next=='"'){
        cell+='"';
        i++;
      }else if(ch=='"'){
        quote=false;
      }else{
        cell+=ch;
      }
    }else{
      if(ch=='"'){
        quote=true;
      }else if(ch==','){
        row.push(cell);
        cell='';
      }else if(ch=='\n'){
        row.push(cell);
        rows.push(row);
        row=[];
        cell='';
      }else if(ch!='\r'){
        cell+=ch;
      }
    }
  }
  if(cell.length || row.length){
    row.push(cell);
    rows.push(row);
  }
  const headers=rows.shift()||[];
  return rows.filter(r=>r.length).map(r=>Object.fromEntries(headers.map((h,i)=>[h,r[i]||''])));
}

function toNumber(value){
  const n=parseFloat(value||0);
  return Number.isFinite(n)?n:0;
}

function updateSummary(){
  const all=state.rows.length;
  const pending=state.rows.filter(r=>r['结果']==='待结算').length;
  const win=state.rows.filter(r=>r['结果']==='命中').length;
  const stake=state.rows.reduce((s,r)=>s+toNumber(r['本金']),0);
  const profit=state.rows.reduce((s,r)=>s+toNumber(r['盈亏']),0);
  const roi=stake>0?(profit/stake*100).toFixed(2)+'%':'0.00%';
  const cards=[
    ['总投注',all],
    ['待结算',pending],
    ['命中',win],
    ['本金',stake.toFixed(2)],
    ['净盈利',profit.toFixed(2)],
    ['ROI',roi],
  ];
  document.getElementById('cards').innerHTML=cards.map(c=>`<div class="card"><div class="label">${c[0]}</div><div class="value">${c[1]}</div></div>`).join('');
}

function renderRows(){
  const filter=document.getElementById('filterSelect').value;
  const rows=state.rows.filter(r=>filter==='全部'||(r['结果']||'')===filter);
  document.getElementById('rows').innerHTML=rows.map(r=>`<tr><td>${r['开赛时间']||''}</td><td>${r['主队']||''} vs ${r['客队']||''}</td><td>${r['市场']||''} ${r['方向']||''} ${r['盘口']||''}</td><td>${r['赔率']||''}</td><td>${r['结果']||''}</td><td>${r['盈亏']||''}</td></tr>`).join('');
}

async function importFile(){
  const file=document.getElementById('fileInput').files[0];
  const password=document.getElementById('passwordInput').value;
  if(!file || !password){
    alert('请选择附件并输入密码');
    return;
  }
  const rawText=dec.decode(new Uint8Array(await file.arrayBuffer()));
  const blob=JSON.parse(rawText);
  const salt=b64ToBytes(blob.salt);
  const nonce=b64ToBytes(blob.nonce);
  const cipher=b64ToBytes(blob.ciphertext);
  const signature=b64ToBytes(blob.signature);
  const keys=await deriveKeys(password,salt);
  const expected=await hmacSha256(keys.auth,concat(salt,nonce,cipher));
  if(!eq(signature,expected)){
    alert('密码错误或附件损坏');
    return;
  }
  const plain=xorBytes(cipher,await keystream(keys.secret,nonce,cipher.length));
  const payload=JSON.parse(dec.decode(plain));
  if(payload.machine_code && payload.machine_code!==state.machineCode){
    alert('该附件未授权当前机器');
    return;
  }
  if(Array.isArray(payload)){
    state.rows=payload;
  }else if(payload.kind==='ecsv'){
    state.rows=csvParse(payload.csv_text||'');
  }else if(Array.isArray(payload.rows)){
    state.rows=payload.rows.map(r=>({
      '开赛时间':r.kickoff_cst||'',
      '主队':r.home_team_cn||'',
      '客队':r.away_team_cn||'',
      '市场':r.market_cn||'',
      '方向':r.selection_cn||'',
      '盘口':r.bet_line_text||'',
      '赔率':r.bet_odds ?? '',
      '结果':r.result_status||'',
      '盈亏':r.profit ?? '',
      '本金':r.stake_amount ?? '',
    }));
  }else{
    alert('附件格式不支持');
    return;
  }
  updateSummary();
  renderRows();
  alert('附件已成功导入');
}

function copyMachineCode(){
  navigator.clipboard.writeText(state.machineCode);
  alert('机器码已复制');
}

async function init(){
  state.machineCode=await machineCode();
  document.getElementById('machineCode').textContent='本机机器码：'+state.machineCode;
  updateSummary();
  renderRows();
}

init();
