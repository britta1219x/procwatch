const escapeHtml = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const labels = {active:'告警中',resolved:'已恢复'};
let history = [];
function draw(items) {
  history = items;
  const canvas = document.querySelector('#latency-trend');
  const width = Math.max(canvas.parentElement.clientWidth - 40, 300), height = 220;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio; canvas.height = height * ratio;
  canvas.style.width = width + 'px';
  const ctx = canvas.getContext('2d'); ctx.scale(ratio, ratio);
  const values = items.map(i => i.up && Number.isFinite(i.p95_ms) ? i.p95_ms : null);
  const max = Math.max(1000, ...values.filter(v => v !== null)) * 1.1;
  const x = index => 60 + index * (width - 80) / Math.max(items.length - 1, 1);
  const y = value => 180 - value * 160 / max;
  ctx.font = '11px system-ui'; ctx.fillStyle = '#8fa0b8'; ctx.textAlign = 'right';
  for (let i = 0; i <= 4; i++) {
    const value = max * i / 4;
    ctx.fillText(Math.round(value) + ' ms', 54, y(value) + 3);
    ctx.strokeStyle = '#263854'; ctx.beginPath(); ctx.moveTo(60, y(value)); ctx.lineTo(width - 20, y(value)); ctx.stroke();
  }
  ctx.setLineDash([5,4]); ctx.strokeStyle = '#f59e0b'; ctx.beginPath(); ctx.moveTo(60,y(500)); ctx.lineTo(width-20,y(500)); ctx.stroke(); ctx.setLineDash([]);
  ctx.strokeStyle = '#38bdf8'; ctx.lineWidth = 2; ctx.beginPath();
  let connected = false;
  values.forEach((v,i) => {
    if (v === null) { connected = false; return; }
    if (!connected) ctx.moveTo(x(i),y(v)); else ctx.lineTo(x(i),y(v));
    connected = true;
  }); ctx.stroke();
  if (!values.some(v => v !== null)) { ctx.textAlign='center'; ctx.fillText('等待登录请求样本', width/2,100); }
  if (items.length) {
    ctx.textAlign='left'; ctx.fillText(new Date(items[0].collected_at).toLocaleTimeString('zh-CN',{hour12:false}),60,205);
    ctx.textAlign='right'; ctx.fillText(new Date(items[items.length-1].collected_at).toLocaleTimeString('zh-CN',{hour12:false}),width-20,205);
  }
}
function metric(id, value, suffix, card, warning) {
  document.querySelector('#'+id).textContent = value == null ? '—' : Number(value).toFixed(1) + suffix;
  if (card) document.querySelector('#'+card).classList.toggle('warning', warning);
}
async function load() {
  try {
    const res = await fetch('/api/application/latest', {cache:'no-store'});
    if (!res.ok) throw new Error('no data');
    const data = await res.json(), m = data.metrics;
    const up = m.up && !data.stale;
    document.querySelector('#app-state').textContent = data.stale ? '采集已中断' : up ? '服务在线' : '服务不可用';
    document.querySelector('#app-dot').classList.toggle('offline', !up);
    document.querySelector('#service-info').textContent = `${data.hostname} · ${data.service_name} · 最近采集 ${new Date(data.collected_at).toLocaleString('zh-CN',{hour12:false})}`;
    metric('qps', up ? m.qps : null, '');
    metric('latency', up ? m.p95_ms : null, ' ms','latency-card',up && m.request_count >= 5 && m.p95_ms >= 500);
    metric('errors', up ? m.error_rate : null, '%','error-card',up && m.request_count >= 5 && m.error_rate >= 5);
    metric('success', up ? m.login_success_rate : null, '%','success-card',up && m.request_count >= 5 && m.login_success_rate < 95);
    const counts = [['窗口内登录尝试',m.login_attempts],['登录成功',m.login_successes],['账号密码错误',m.auth_failures],['服务错误（5xx）',m.server_errors]];
    document.querySelector('#counts').innerHTML = counts.map(([label,value])=>`<div><span>${label}</span><b>${up ? escapeHtml(value ?? '—') : '—'}</b></div>`).join('');
    const host = data.host_cpu;
    const cpuFresh = host && Date.now() - new Date(host.collected_at).getTime() < 20000;
    document.querySelector('#context').innerHTML = `<div><span>登录服务 PID</span><b>${up ? escapeHtml(m.service_pid) : '—'}</b></div><div><span>同主机当前 CPU</span><b>${cpuFresh ? Number(host.cpu_percent).toFixed(1)+'%' : '无近期数据'}</b></div><div><span>演示故障注入</span><b>${up ? m.fault_active ? '已启用（到期自动结束）' : '未启用' : '无法获取'}</b></div>`;
    document.querySelector('#explanation').textContent = !up ? '登录服务不可用或采集中断，请先检查服务状态。' : !m.request_count ? '没有登录请求，当前不能评估耗时与业务成功率。' : m.p95_ms >= 500 ? '登录接口响应变慢。请结合 CPU 告警中的服务 PID、进程快照和执行事件排查；同时升高不等于已证明因果。' : '登录接口当前响应正常。业务成功率下降时，请区分账号密码错误与服务错误。';
    document.querySelector('#app-alerts').innerHTML = data.alerts.map(a=>`<tr><td>${escapeHtml(new Date(a.created_at).toLocaleTimeString('zh-CN',{hour12:false}))}</td><td>${escapeHtml(a.rule_name)}</td><td>${escapeHtml(a.detail)}</td><td><span class="tag ${a.status==='resolved'?'enabled':'status'}">${labels[a.status] || escapeHtml(a.status)}</span></td></tr>`).join('') || '<tr><td colspan="4">暂无应用与业务告警</td></tr>';
    draw(data.history);
  } catch (error) {
    document.querySelector('#service-info').textContent = '尚未收到应用指标，请部署 Rocky 登录演示服务并更新 Agent。';
    document.querySelector('#app-state').textContent = '等待采集';
    document.querySelector('#app-dot').classList.add('offline');
    metric('qps',null,''); metric('latency',null,' ms','latency-card',false);
    metric('errors',null,'%','error-card',false); metric('success',null,'%','success-card',false);
    draw([]);
  }
}
document.querySelector('#refresh').onclick=load;
window.addEventListener('resize',()=>draw(history));
load(); setInterval(load,5000);
