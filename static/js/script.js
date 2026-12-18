const $=id=>document.getElementById(id),esc=s=>s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const msg=$('msg');msg.oninput=()=>$('cnt').textContent=msg.value.length+'/3000';
document.querySelectorAll('[data-s]').forEach(b=>b.onclick=()=>{msg.value=b.dataset.s;msg.oninput()});
const cv=$('bg'),cx=cv.getContext('2d');let P=[];function rs(){cv.width=innerWidth;cv.height=innerHeight;P=[...Array(70)].map(()=>({x:Math.random()*cv.width,y:Math.random()*cv.height,vx:Math.random()-.5,vy:Math.random()-.5}))}
rs();onresize=rs;(function d(){cx.clearRect(0,0,cv.width,cv.height);P.forEach((p,i)=>{p.x=(p.x+p.vx+cv.width)%cv.width;p.y=(p.y+p.vy+cv.height)%cv.height;cx.fillStyle='#a855f7';cx.fillRect(p.x,p.y,2,2);
for(let j=i+1;j<P.length;j++){const q=P[j],D=Math.hypot(p.x-q.x,p.y-q.y);if(D<130){cx.strokeStyle=`rgba(56,189,248,${.25-D/520})`;cx.beginPath();cx.moveTo(p.x,p.y);cx.lineTo(q.x,q.y);cx.stroke()}}});requestAnimationFrame(d)})();
const io=new IntersectionObserver(e=>e.forEach(x=>x.isIntersecting&&x.target.classList.add('in')),{threshold:.1});document.querySelectorAll('.reveal').forEach(e=>io.observe(e));
const STEPS=['Cleaning & tokenizing text...','Building TF-IDF feature vectors...','Running Logistic Regression...','Checking links, OTP & payment patterns...','Calculating risk score...'];
$('scanBtn').onclick=async()=>{
  const text=msg.value.trim();$('err').textContent='';if(text.length<5){$('err').textContent='Please paste a message first.';return}
  const btn=$('scanBtn');btn.disabled=true;$('scanbox').classList.add('scanning');$('result').classList.add('hidden');document.body.className='';
  let i=0;$('steps').textContent=STEPS[0];const iv=setInterval(()=>$('steps').textContent=STEPS[++i%STEPS.length],450);
  try{const [r]=await Promise.all([fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:text})}).then(async x=>{const j=await x.json();if(!x.ok)throw j.error;return j}),new Promise(r=>setTimeout(r,2300))]);show(r,text);loadHist()}
  catch(e){$('err').textContent=e||'Server error. Is Flask running?'}
  clearInterval(iv);$('steps').textContent='';$('scanbox').classList.remove('scanning');btn.disabled=false};
function show(r,txt){
  const cls={SCAM:'scam',SAFE:'safe',SUSPICIOUS:'sus'}[r.verdict],R=$('result');R.className='card '+cls;document.body.className=cls;
  $('verdict').textContent={SCAM:'🚨 SCAM DETECTED',SAFE:'✅ MESSAGE LOOKS SAFE',SUSPICIOUS:'⚠️ SUSPICIOUS MESSAGE'}[r.verdict];
  $('vsub').textContent={SCAM:'High risk. Do not click, reply or share any details.',SAFE:'No significant scam indicators found.',SUSPICIOUS:'Some warning signs found. Be careful and verify the sender.'}[r.verdict];
  $('cats').innerHTML=r.categories.map(c=>`<span>${esc(c)}</span>`).join('');$('mlp').textContent=r.ml;
  const ck=[['🔗 Suspicious link',r.checks.link],['🔑 OTP / PIN request',r.checks.otp],['💸 Payment / prize',r.checks.payment],['⏰ Urgency',r.checks.urgency]];
  $('checks').innerHTML=ck.map(([n,f],k)=>`<div class="${f?'bad':'ok'}" style="animation-delay:${k*.15}s">${n}<br><b>${f?'DETECTED':'Clear'}</b></div>`).join('');
  const hs=[...new Set(r.highlights.map(h=>h.text))].sort((a,b)=>b.length-a.length),T={};r.highlights.forEach(h=>T[h.text.toLowerCase()]=h.type);
  const rx=hs.length?new RegExp('('+hs.map(s=>s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('|')+')','gi'):null;
  $('hl').innerHTML=rx?txt.split(rx).map(p=>T[p.toLowerCase()]?`<mark class="${T[p.toLowerCase()]}">${esc(p)}</mark>`:esc(p)).join(''):esc(txt);
  $('warns').innerHTML=r.warnings.length?r.warnings.map((w,k)=>`<li style="animation-delay:${k*.1}s"><b>${esc(w.title)}</b> - <em>"${esc(w.evidence)}"</em><br>${esc(w.advice)}</li>`).join(''):'<li>No warning signs detected.</li>';
  $('recs').innerHTML=r.recommendations.map((x,k)=>`<li style="animation-delay:${k*.1}s">${esc(x)}</li>`).join('');
  R.classList.remove('hidden');R.scrollIntoView({behavior:'smooth',block:'center'});
  const ring=$('ring');ring.style.strokeDashoffset=339.3;setTimeout(()=>ring.style.strokeDashoffset=339.3*(1-r.score/100),50);
  let n=0;$('num').textContent=0;const t=setInterval(()=>{n=Math.min(r.score,n+Math.ceil(r.score/40)||1);$('num').textContent=n;if(n>=r.score)clearInterval(t)},35)}
async function loadHist(){const d=await (await fetch('/api/history')).json();$('sTotal').textContent=d.stats.total;$('sScam').textContent=d.stats.scam;$('sSafe').textContent=d.stats.safe;
  $('hist').innerHTML=d.history.length?d.history.map((h,k)=>`<li style="animation-delay:${k*.07}s" data-m="${esc(h.message)}"><b class="bd ${h.verdict}">${h.score}/100</b><span>${esc(h.message)}</span><small>${h.verdict}</small></li>`).join(''):'<li>No scans yet. Scan your first message!</li>';
  document.querySelectorAll('#hist li[data-m]').forEach(l=>l.onclick=()=>{msg.value=l.dataset.m;msg.oninput();scrollTo({top:$('scan').offsetTop-80,behavior:'smooth'})})}
$('clr').onclick=async()=>{await fetch('/api/history',{method:'DELETE'});loadHist()};
fetch('/api/model').then(r=>r.json()).then(m=>{$('mA').textContent=(m.accuracy*100).toFixed(1)+'%';$('mP').textContent=(m.precision*100).toFixed(1)+'%';$('mR').textContent=(m.recall*100).toFixed(1)+'%';$('mF').textContent=(m.f1*100).toFixed(1)+'%'});
loadHist();
