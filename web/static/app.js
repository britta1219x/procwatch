const badge={execve:'exec',openat:'open',connect:'net'};
const risk={high:'high',medium:'medium',low:'low'};
const zh={high:'高危',medium:'中危',low:'低危'};
function time(value){return new Date(value).toLocaleTimeString('zh-CN',{hour12:false})}
function escapeHtml(value){return String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function load(){const res=await fetch('/api/events');if(!res.ok)return;const items=await res.json();document.querySelector('#rows').innerHTML=items.map(e=>`<tr><td>${escapeHtml(time(e.happened_at))}</td><td><span class="tag ${badge[e.event_type]||'low'}">${escapeHtml(e.event_type)}</span></td><td>${escapeHtml(e.pid)} / ${escapeHtml(e.ppid)}</td><td>${escapeHtml(e.username||'-')} (UID ${escapeHtml(e.uid??'-')})</td><td>${escapeHtml(e.process_name||'-')}</td><td>${escapeHtml(e.target||'-')}</td><td><span class="tag ${risk[e.risk_level]||'low'}">${escapeHtml(zh[e.risk_level]||'未知')}</span></td></tr>`).join('');document.querySelector('#updated').textContent='· 更新于 '+new Date().toLocaleTimeString('zh-CN',{hour12:false})}
document.querySelector('#refresh').onclick=load;load();setInterval(load,5000);
