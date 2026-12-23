const labels = { execve: '进程创建（execve）', openat: '文件访问（openat）', connect: '网络连接（connect）' };
const zh = { high: '高危', medium: '中危', low: '低危' };
function escapeHtml(value){return String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function load() {
  const response=await fetch('/api/summary');if(!response.ok)return;const summary = await response.json();
  document.querySelector('#events').textContent = summary.event_total;
  document.querySelector('#high').textContent = summary.high_alerts;
  document.querySelector('#rules').textContent = summary.active_rules;
  document.querySelector('#hosts').textContent = summary.online_hosts;
  document.querySelector('#types').innerHTML = Object.entries(summary.types).map(([type, count]) => `<div><span>${escapeHtml(labels[type] || type)}</span><b>${escapeHtml(count)} 条</b></div>`).join('') || '<div>暂无事件</div>';
  document.querySelector('#alerts').innerHTML = summary.recent_alerts.map(alert => `<div><span class="tag ${Object.prototype.hasOwnProperty.call(zh,alert.severity)?alert.severity:'low'}">${escapeHtml(zh[alert.severity]||'未知')}</span><p><b>${escapeHtml(alert.title)}</b><br><small>${escapeHtml(alert.detail)}</small></p></div>`).join('') || '<div>暂无告警</div>';
}
load();
