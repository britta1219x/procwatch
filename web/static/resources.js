const thresholds = { cpu_percent: 85, memory_percent: 90, disk_percent: 85 };
let latestHistory = [];

function percent(value) { return Number(value || 0).toFixed(1) + '%'; }
function bytes(value) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let number = Number(value || 0), unit = 0;
  while (number >= 1024 && unit < units.length - 1) { number /= 1024; unit++; }
  return number.toFixed(unit ? 1 : 0) + ' ' + units[unit];
}
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
}
function setMetric(metricId, cardId, value, threshold) {
  const number = Number(value || 0);
  document.querySelector(`#${metricId}`).textContent = percent(number);
  document.querySelector(`#${cardId}`).classList.toggle('warning', number >= threshold);
}
function drawTrend(items) {
  latestHistory = items;
  const canvas = document.querySelector('#trend');
  const width = Math.max(canvas.parentElement.clientWidth - 40, 320);
  const height = 220;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;
  const ctx = canvas.getContext('2d');
  ctx.scale(ratio, ratio);

  const padding = { left: 40, right: 14, top: 14, bottom: 28 };
  const chartWidth = width - padding.left - padding.right;
  const chartHeight = height - padding.top - padding.bottom;
  ctx.font = '11px system-ui, sans-serif';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (const value of [0, 25, 50, 75, 100]) {
    const y = padding.top + chartHeight * (1 - value / 100);
    ctx.strokeStyle = 'rgba(148, 163, 184, .18)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padding.left, y);
    ctx.lineTo(width - padding.right, y);
    ctx.stroke();
    ctx.fillStyle = '#7890ad';
    ctx.fillText(`${value}%`, padding.left - 7, y);
  }

  if (!items.length) {
    ctx.textAlign = 'center';
    ctx.fillStyle = '#7890ad';
    ctx.fillText('等待历史指标上报', padding.left + chartWidth / 2, padding.top + chartHeight / 2);
    return;
  }

  const series = [
    ['cpu_percent', '#38bdf8'],
    ['memory_percent', '#a78bfa'],
    ['disk_percent', '#f59e0b']
  ];
  for (const [key, color] of series) {
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.beginPath();
    items.forEach((item, index) => {
      const x = padding.left + (items.length === 1 ? chartWidth : chartWidth * index / (items.length - 1));
      const value = Math.max(0, Math.min(100, Number(item[key] || 0)));
      const y = padding.top + chartHeight * (1 - value / 100);
      if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  }

  ctx.fillStyle = '#7890ad';
  ctx.textBaseline = 'top';
  const first = new Date(items[0].collected_at);
  const last = new Date(items[items.length - 1].collected_at);
  ctx.textAlign = 'left';
  ctx.fillText(first.toLocaleTimeString('zh-CN', {hour12:false}), padding.left, height - 20);
  ctx.textAlign = 'right';
  ctx.fillText(last.toLocaleTimeString('zh-CN', {hour12:false}), width - padding.right, height - 20);
}
async function load() {
  try {
    const response = await fetch('/api/metrics/latest');
    if (!response.ok) throw new Error('尚未收到指标');
    const item = await response.json();
    const lastSeen = new Date(item.collected_at);
    const online = Date.now() - lastSeen.getTime() < 90000;
    document.querySelector('#agent-label').textContent = online ? 'Agent 在线' : 'Agent 离线';
    document.querySelector('#agent-dot').classList.toggle('offline', !online);
    document.querySelector('#agent-host').textContent = item.hostname;
    document.querySelector('#host-info').textContent = `${item.hostname} · ${item.ip_address || '-'} · ${item.os_name || '-'} · 内核 ${item.kernel_version || '-'}`;
    setMetric('cpu', 'cpu-card', item.cpu_percent, thresholds.cpu_percent);
    setMetric('memory', 'memory-card', item.memory_percent, thresholds.memory_percent);
    setMetric('disk', 'disk-card', item.disk_percent, thresholds.disk_percent);
    document.querySelector('#load').textContent = Number(item.load1 || 0).toFixed(2);
    document.querySelector('#process-count').textContent = `进程数 ${item.process_count}`;
    document.querySelector('#details').innerHTML = `<div><span>最近采集</span><b>${new Date(item.collected_at).toLocaleString('zh-CN', {hour12:false})}</b></div><div><span>资源上报通道</span><b>${escapeHtml(item.last_metrics_transport==='https'?'HTTPS · 已加密':item.last_metrics_transport==='http'?'HTTP · 尚未加密':'未记录')}</b></div><div><span>最近事件批次通道</span><b>${escapeHtml(item.last_events_transport==='https'?'HTTPS · 已加密':item.last_events_transport==='http'?'HTTP · 尚未加密':'未记录')}</b></div><div><span>网络累计接收</span><b>${bytes(item.net_rx_bytes)}</b></div><div><span>网络累计发送</span><b>${bytes(item.net_tx_bytes)}</b></div><div><span>Agent 版本</span><b>${escapeHtml(item.agent_version || '-')}</b></div>`;
    document.querySelector('#processes').innerHTML = (item.top_processes || []).map(process => `<tr><td>${escapeHtml(process.pid)}</td><td>${escapeHtml(process.ppid)}</td><td>${escapeHtml(process.name)}</td><td>${escapeHtml(process.uid)}</td><td>${percent(process.cpu_percent)}</td></tr>`).join('') || '<tr><td colspan="5">采样期间没有明显 CPU 活动</td></tr>';
    await loadCollector(item.host_id);

    const historyResponse = await fetch(`/api/metrics/history?host_id=${encodeURIComponent(item.host_id)}&limit=60`);
    if (historyResponse.ok) {
      const history = await historyResponse.json();
      drawTrend(history.slice().reverse());
    }
  } catch (error) {
    document.querySelector('#host-info').textContent = '尚未收到 Rocky Agent 指标，请先启动虚拟机 Agent';
    document.querySelector('#agent-label').textContent = 'Agent 离线';
    document.querySelector('#agent-dot').classList.add('offline');
    drawTrend([]);
    document.querySelector('#collector-state').textContent='连接失败 · 状态未知';
    document.querySelector('#collector-summary').textContent='无法更新状态，不能据此判定采集正常。';
    document.querySelector('#collector-counters').textContent='';
    document.querySelector('#collector-detail').textContent='';
  }
}
async function loadCollector(hostId) {
  const state=document.querySelector('#collector-state');
  const summary=document.querySelector('#collector-summary');
  const counters=document.querySelector('#collector-counters');
  const detail=document.querySelector('#collector-detail');
  try {
    const response=await fetch('/api/collector/status?host_id='+encodeURIComponent(hostId),{cache:'no-store'});
    const value=await response.json();
    if(!response.ok) {
      if(response.status===404) {
        state.textContent='等待新版 Bridge';summary.textContent='该主机尚未上报采集状态，请更新 Rocky 的 eBPF Bridge。';
        counters.textContent='';detail.textContent='';return;
      }
      throw new Error('状态读取失败');
    }
    const historicalLoss=value.dropped_capacity>0||value.invalid_lines>0;
    state.textContent=value.stale?'心跳过期 · 状态未知':value.state==='degraded'?'存在待发送或发送/进程异常':historicalLoss?'心跳正常 · 有累计丢弃/无效行':'心跳正常 · 无积压';
    state.classList.toggle('warning',value.stale||value.state==='degraded'||historicalLoss);
    const states={starting:'启动中',running:'进程运行',exited:'已退出',stdout_closed:'输出管道已关闭'};
    summary.textContent=`心跳通道：${value.transport==='https'?'HTTPS · 已加密':value.transport==='http'?'HTTP · 尚未加密':'未记录'}；execve：${states[value.probes.procwatch_execve]}；openat：${states[value.probes.procwatch_openat]}。${value.stale?'以下是过期的最后一次状态，不代表当前正常。':''}`;
    counters.innerHTML=[['待发送事件',value.pending],['本地队列数据',bytes(value.pending_bytes)],
      ['累计读到有效事件',value.received_total],['累计后台确认事件',value.acknowledged_total],
      ['累计发送失败（次）',value.failed_attempts],['累计容量丢弃（条）',value.dropped_capacity],
      ['累计无效输出（行）',value.invalid_lines],['内核漏采（条）','未知']].map(([name,number])=>`<div><span>${name}</span><b>${escapeHtml(number)}</b></div>`).join('');
    const date=stamp=>stamp?new Date(stamp).toLocaleString('zh-CN',{hour12:false}):'暂无';
    detail.textContent=`Bridge ${value.bridge_version} · 后台接收心跳 ${date(value.received_at)} · 最后确认 ${date(value.last_success_at)} · 最早积压 ${date(value.oldest_pending_at)} · 队列上限 ${value.max_events} 条 / ${bytes(value.max_bytes)}（逻辑数据） · 计数起点 ${date(value.created_at)}${value.last_error?' · 最近发送错误 '+value.last_error:''}`;
  } catch(error) {
    state.textContent='读取失败 · 状态未知';summary.textContent='采集状态无法更新，不能据此判定正常。';
    counters.textContent='';detail.textContent='';
  }
}
document.querySelector('#refresh').onclick = load;
window.addEventListener('resize', () => drawTrend(latestHistory));
load();
setInterval(load, 5000);
