const badge={execve:'exec',openat:'open',connect:'net'};
const risk={high:'high',medium:'medium',low:'low'};
const zh={high:'高危',medium:'中危',low:'低危'};
const el=id=>document.getElementById(id);
const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const time=value=>new Date(value).toLocaleString('zh-CN',{hour12:false});
let applied=null,result=null,busy=false,exportBusy=false,exportAllowed=false;

function filters() {
  const params=new URLSearchParams();
  ['type','risk','q','host_id','source','pid','uid','page_size'].forEach(id=>{
    const value=el(id).value.trim(); if(value) params.set(id,value);
  });
  ['start','end'].forEach(id=>{
    if(el(id).value) {
      const stamp=new Date(el(id).value);
      if(!Number.isFinite(stamp.getTime())) throw new Error('请输入有效时间。');
      params.set(id,stamp.toISOString());
    }
  });
  if(params.has('start') && params.has('end') && params.get('start')>params.get('end')) throw new Error('开始时间不能晚于结束时间。');
  return params;
}
function controls() {
  el('search').disabled=busy||exportBusy;
  el('reset').disabled=busy||exportBusy;
  el('prev').disabled=busy||exportBusy||!result||result.page<=1;
  el('next').disabled=busy||exportBusy||!result||result.page>=result.pages;
  el('export').disabled=busy||exportBusy||!exportAllowed||!result||result.total===0||result.total>result.export_limit;
}
function render() {
  el('count').textContent=`共 ${result.total} 条 · 本页 ${result.items.length} 条`;
  el('page').textContent=`第 ${result.page} / ${result.pages} 页`;
  el('snapshot').textContent=`当前查询固定至事件编号 #${result.snapshot_id}。新事件需重新点击“查询”；翻页与导出使用已应用的条件。`;
  const names={host_id:'主机',source:'来源',type:'类型',risk:'风险',pid:'PID',uid:'UID',q:'关键词',start:'开始',end:'结束'};
  const selected=[...applied].filter(([key])=>key in names).map(([key,value])=>`${names[key]}：${key==='start'||key==='end'?time(value):value}`);
  el('applied').textContent='已应用筛选：'+(selected.join(' · ')||'全部事件');
  el('export-note').textContent=(!exportAllowed?'导出需要本机管理员账号。':result.total>result.export_limit?`超过 ${result.export_limit} 条导出上限，请缩小范围。`:'导出全部匹配结果（不只是本页），文件可能含敏感审计信息，请妥善保存。')+' 关键词与 13 列 CSV 仅含原始字段，不包含事后快照；快照可在页面和审计 JSON API 查看。';
  el('rows').innerHTML=result.items.map(e=>`<tr><td>#${e.id}<br>${escape(time(e.happened_at))}</td>
    <td>${escape(e.host_id||'未标注主机')}<br><small>${escape(e.source||'未知')}</small></td>
    <td><span class="tag ${badge[e.event_type]||'status'}">${escape(e.event_type)}</span></td>
    <td>${escape(e.pid)} / ${escape(e.ppid??'-')}</td><td>${escape(e.username||'-')} (UID ${escape(e.uid??'-')})</td>
    <td>${escape(e.process_name||'-')}<br><small>${escape(e.path_evidence||e.command_path||'')}</small></td><td>${escape(e.target||'-')}</td>
    <td><span class="tag ${risk[e.risk_level]||'status'}">${escape(zh[e.risk_level]||e.risk_level)}</span></td></tr>`).join('')||'<tr><td colspan="8">未查询到匹配的审计事件</td></tr>';
}
async function load(page=1,newQuery=false) {
  if(busy||exportBusy) return;
  let params;
  try {params=newQuery?filters():new URLSearchParams(applied);} catch(error) {el('message').textContent=error.message; return;}
  params.set('page',String(page)); busy=true; controls();
  el('message').textContent='正在查询…';
  try {
    const response=await fetch('/api/audit/events?'+params,{cache:'no-store'});
    const value=await response.json();
    if(!response.ok) throw new Error(value.error||'查询失败');
    result=value; params.set('snapshot_id',String(result.snapshot_id)); applied=params;
    render(); el('message').textContent='查询完成。';
  } catch(error) {el('message').textContent=error.message+' 上次成功结果（如有）仍保留。';}
  finally {busy=false; controls();}
}
el('filter-form').onsubmit=event=>{event.preventDefault();load(1,true);};
el('reset').onclick=()=>{el('filter-form').reset();load(1,true);};
el('prev').onclick=()=>load(result.page-1);
el('next').onclick=()=>load(result.page+1);
el('export').onclick=async()=>{
  if(!applied||busy||exportBusy||!exportAllowed) return;
  exportBusy=true; controls(); el('message').textContent='正在准备导出全部匹配结果…';
  try {
    // 先核验同一写入水位的范围，再使用原生附件下载，兼容 Safari/IAB。
    const response=await fetch('/api/audit/events?'+applied,{cache:'no-store'});
    if(!response.ok) {const value=await response.json();throw new Error(value.error||'导出失败');}
    const check=await response.json();
    if(check.total>check.export_limit) throw new Error(`匹配 ${check.total} 条，超过 ${check.export_limit} 条导出上限，请缩小范围。`);
    const link=document.createElement('a');link.href='/api/audit/export.csv?'+applied;
    link.download='procwatch-audit.csv';
    document.body.appendChild(link);link.click();link.remove();
    el('message').textContent=`已发起 ${check.total} 条 CSV 记录的下载；请在浏览器下载列表核对文件。原始数据未修改。`;
  } catch(error) {el('message').textContent=error.message;}
  finally {exportBusy=false;controls();}
};
async function init() {
  controls();
  try {
    const response=await fetch('/api/audit/options',{cache:'no-store'});
    const value=await response.json();
    if(!response.ok) throw new Error(value.error||'筛选选项读取失败');
    el('host_id').innerHTML='<option value="">全部主机</option>'+value.hosts.map(v=>`<option value="${escape(v)}">${escape(v)}</option>`).join('');
    el('source').innerHTML='<option value="">全部来源</option>'+value.sources.map(v=>`<option value="${escape(v)}">${escape(v)}</option>`).join('');
    exportAllowed=value.export_allowed;
  } catch(error) {el('message').textContent=error.message;}
  await load(1,true);
}
init();
