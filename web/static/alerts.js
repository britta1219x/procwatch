const risk = { high: 'high', medium: 'medium', low: 'low' };
const zh = { high: '高危', medium: '中危', low: '低危' };
const status = { active: '告警中', resolved: '已恢复', unhandled: '待处理', acknowledged: '已确认', handled: '已处理', false_positive: '误报' };
const sources = {resource: '资源', security: '安全', application: '应用 / 业务'};
function time(value) { return new Date(value).toLocaleTimeString('zh-CN', { hour12: false }); }
function escapeHtml(value) { return String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
const detailPanel = document.createElement('section');
detailPanel.className = 'panel';
detailPanel.hidden = true;
detailPanel.style.marginBottom = '18px';
const recordsPanel = document.querySelector('#rows').closest('.panel');
recordsPanel.before(detailPanel);
let selectedAlertId = null;

async function showDetail(id, scroll = true) {
  const response = await fetch(`/api/resource-alerts/${id}`, { cache: 'no-store' });
  if (!response.ok) return;
  const alert = await response.json();
  if (!scroll && selectedAlertId !== id) return;
  selectedAlertId = id;
  const evidence = alert.evidence || {};
  const processes = evidence.top_processes || [];
  const correlation = alert.correlation || {};
  const events = correlation.events || [];
  detailPanel.hidden = false;
  detailPanel.innerHTML = `<div class="title"><span>${escapeHtml(alert.rule_name)} · 进程定位</span><button id="close-detail">关闭</button></div>
    <p>${escapeHtml(alert.analysis)}</p>
    <p class="subtitle">峰值 ${alert.peak_value == null ? '未记录' : Number(alert.peak_value).toFixed(1) + '%'} · 快照时间 ${escapeHtml(evidence.collected_at || '历史告警未保存快照')} · 状态 ${escapeHtml(status[alert.status] || alert.status)}</p>
    <table><thead><tr><th>进程 / PID</th><th>CPU（单核）</th><th>启动命令</th><th>父进程 / PPID</th></tr></thead><tbody>${processes.map(p => `<tr><td>${escapeHtml(p.name)} / ${escapeHtml(p.pid)}</td><td>${Number(p.cpu_percent || 0).toFixed(1)}%</td><td style="max-width:420px;overflow-wrap:anywhere">${escapeHtml(p.command_line || '旧版 Agent 未采集命令')}<br><small>${escapeHtml(p.executable || '')}</small></td><td>${escapeHtml(p.parent_name || '未采集')} / ${escapeHtml(p.ppid)}<br><small>${escapeHtml(p.parent_command || '')}</small></td></tr>`).join('') || '<tr><td colspan="4">此告警没有进程快照；更新 Agent 后重新触发 CPU 告警即可采集。</td></tr>'}</tbody></table>`;
  const behaviorSection = document.createElement('div');
  behaviorSection.innerHTML = `<div class="title" style="margin-top:24px">关联行为与排查线索</div>
    ${(correlation.findings || []).map(f => `<p>${escapeHtml(f)}</p>`).join('')}
    <p class="subtitle">${correlation.window_start ? '关联窗口 ' + escapeHtml(new Date(correlation.window_start).toLocaleString('zh-CN', {hour12:false})) + ' ～ ' + escapeHtml(new Date(correlation.window_end).toLocaleString('zh-CN', {hour12:false})) : ''}</p>
    <table><thead><tr><th>时间</th><th>关联关系</th><th>事件</th><th>进程 / PID</th><th>目标</th></tr></thead><tbody>${events.map(e => `<tr><td>${escapeHtml(time(e.happened_at))}</td><td>${escapeHtml(e.relation)}</td><td>${escapeHtml(e.event_type)}</td><td>${escapeHtml(e.process_name)} / ${escapeHtml(e.pid)}</td><td style="max-width:420px;overflow-wrap:anywhere">${escapeHtml(e.target)}</td></tr>`).join('') || '<tr><td colspan="5">没有匹配的 eBPF 事件；现有进程快照仍可用于排查。</td></tr>'}</tbody></table>
    <p class="subtitle" style="margin-top:14px">${escapeHtml(correlation.note || '更新后台服务后可查看事件关联。')}${correlation.total > 50 ? ' 当前展示最早的 50 条事件。' : ''}</p>`;
  detailPanel.appendChild(behaviorSection);
  const diagnosis = alert.diagnosis;
  if (diagnosis) {
    const adviceSection = document.createElement('section');
    adviceSection.className = 'hint';
    adviceSection.style.cssText = 'margin-top:20px;margin-bottom:0;line-height:1.7';
    adviceSection.innerHTML = `<div class="title"><span>规则分析 · 原因线索与排查建议</span><span class="tag ${alert.status==='resolved'?'enabled':'status'}">${escapeHtml(diagnosis.state)}</span></div>
      <p><b>${escapeHtml(diagnosis.conclusion)}</b></p>
      <p>${escapeHtml(diagnosis.basis)}</p>
      ${(diagnosis.evidence || []).map(e=>`<p style="margin:6px 0">· ${escapeHtml(e)}</p>`).join('')}
      <div class="title" style="margin-top:18px">建议步骤 · 命令需在 Rocky 手动执行</div>
      ${(diagnosis.steps || []).map((step,index)=>`<div style="border-top:1px solid #263854;padding:12px 0"><b>${index+1}. ${escapeHtml(step.title)}</b> <span class="tag status">${escapeHtml(step.kind)}</span><p style="margin:6px 0">${escapeHtml(step.purpose)}</p>${step.command?`<pre style="white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1220;padding:12px;border-radius:6px;margin:8px 0;color:#e6edf7">${escapeHtml(step.command)}</pre>`:''}</div>`).join('')}
      <small>${escapeHtml(diagnosis.method)}</small>`;
    detailPanel.appendChild(adviceSection);
  }
  const aiSection = document.createElement('section');
  aiSection.className = 'hint';
  aiSection.style.cssText = 'margin-top:20px;margin-bottom:0;line-height:1.7';
  // 主面板每 5 秒重绘；保留 AI 区域、展开预览和进行中的手动请求。
  ProcWatchAI.mount(id, aiSection);
  detailPanel.appendChild(aiSection);
  document.querySelector('#close-detail').onclick = () => { selectedAlertId = null; detailPanel.hidden = true; };
  if (scroll) detailPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
document.querySelector('#rows').addEventListener('click', event => {
  const button = event.target.closest('[data-resource-id]');
  if (button) showDetail(button.dataset.resourceId);
});
async function load() {
  const res = await fetch('/api/alerts', { cache: 'no-store' });
  const items = await res.json();
  document.querySelector('#rows').innerHTML = items.map(a => `<tr><td>${escapeHtml(time(a.created_at))}${a.alert_source==='security' && a.occurrence_count>1?`<br><small>最近 ${escapeHtml(time(a.last_seen_at))}</small>`:''}</td><td><span class="tag ${risk[a.severity]}">${zh[a.severity]}</span></td><td>${sources[a.alert_source] || '未知'}</td><td>${escapeHtml(a.rule_name)}</td><td>${escapeHtml(a.detail)}${a.alert_source==='security'?`<br><small>合并 ${Number(a.occurrence_count)} 条原始告警</small>`:''}</td><td>${escapeHtml(a.host_id || '-')} · ${escapeHtml(a.target)}</td><td><span class="tag ${['resolved','handled'].includes(a.status) ? 'enabled' : 'status'}">${status[a.status] || a.status}</span></td><td>${a.alert_source==='security'?`<button data-group-id="${String(a.alert_id).replace(/^security-group-/,'')}">处理 / 查看</button>`:'自动恢复'}</td></tr>`).join('') || '<tr><td colspan="8">暂无告警</td></tr>';
  document.querySelector('#updated').textContent = '· 更新于 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
  items.forEach((alert, index) => {
    if (alert.alert_source === 'application') {
      const link = document.createElement('a');
      link.href = 'business.html';
      link.textContent = '查看业务';
      link.style.cssText = 'color:#7dd3fc;margin-left:8px';
      document.querySelector('#rows').children[index].children[3].appendChild(link);
      return;
    }
    if (alert.alert_source !== 'resource') return;
    const id = String(alert.alert_id).replace(/^resource-/, '');
    if (!/^\d+$/.test(id)) return;
    const button = document.createElement('button');
    button.textContent = '查看原因';
    button.dataset.resourceId = id;
    button.style.marginLeft = '8px';
    document.querySelector('#rows').children[index].children[3].appendChild(button);
  });
  if (selectedAlertId) await showDetail(selectedAlertId, false);
}
document.querySelector('#refresh').onclick = load;
document.querySelector('#rows').addEventListener('click',event=>{
  const button=event.target.closest('[data-group-id]');
  if (button && /^\d+$/.test(button.dataset.groupId)) ProcWatchHandling.open(button.dataset.groupId);
});
document.addEventListener('procwatch-alert-changed',load);
load();
setInterval(load, 5000);
