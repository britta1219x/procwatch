/* 安全告警组的人工处理；独立对话框避免列表轮询清空备注。 */
const ProcWatchHandling = (() => {
  const labels = {unhandled:'待处理',acknowledged:'已确认',handled:'已处理',false_positive:'误报'};
  const escape = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const date = value => new Date(value).toLocaleString('zh-CN',{hour12:false});
  const dialog = document.createElement('dialog');
  dialog.className = 'handling-dialog';
  dialog.innerHTML = `<div class="title"><span>安全告警 · 处理与记录</span><button data-close>关闭</button></div>
    <p data-message role="status"></p><div data-info></div>
    <form data-form><div class="handling-fields"><label>处理操作<select data-status></select></label>
    <label>处理原因（必填，最多 1000 字）<textarea data-note rows="3" maxlength="1000" required placeholder="记录核验依据或处理措施，不要填写密码或密钥"></textarea></label></div>
    <p class="subtitle">操作作用于整个告警组，仅改变处理状态，不停止进程、不修改检测规则。误报标记不会屏蔽未来事件。</p>
    <button type="submit" data-submit>提交处理记录</button> <button type="button" data-reload>更新详情</button></form>
    <div data-history></div><div class="title" style="margin-top:20px">原始事件 · 保留所有记录</div><div class="handling-table" data-members></div>
    <p><button data-prev>上一页</button> <span data-page></span> <button data-next>下一页</button></p>`;
  document.body.appendChild(dialog);
  const get = selector => dialog.querySelector(selector);
  let groupId = null, current = null, token = null, busy = false, offset = 0, loadSerial = 0;
  get('[data-close]').onclick = () => dialog.close();
  get('[data-reload]').onclick = () => refresh();
  get('[data-prev]').onclick = () => { offset=Math.max(0,offset-100); refresh(); };
  get('[data-next]').onclick = () => { offset+=100; refresh(); };
  function render() {
    const a=current;
    get('[data-info]').innerHTML = `<p><b>${escape(a.rule_name)}</b> · ${escape(a.host_id || '未标注主机')} · <span class="tag status">${labels[a.status]}</span></p>
      <p>${escape(a.detail)}</p><p>合并 ${a.occurrence_count} 条原始告警 · 首次 ${escape(date(a.first_seen_at))} · 最近 ${escape(date(a.last_seen_at))} · 版本 ${a.version}</p>
      <p class="subtitle">${escape(a.grouping_note)}</p>`;
    const actions = a.status === 'unhandled' ? ['acknowledged','handled','false_positive'] : a.status === 'acknowledged' ? ['handled','false_positive','unhandled'] : ['unhandled'];
    get('[data-status]').innerHTML = actions.map(s=>`<option value="${s}">${s==='unhandled'?'重新打开为待处理':labels[s]}</option>`).join('');
    get('[data-submit]').disabled = busy || !token;
    get('[data-prev]').disabled=busy || offset===0;
    get('[data-next]').disabled=busy || !a.has_more;
    get('[data-page]').textContent = `${offset+1}～${offset+a.members.length} / ${a.occurrence_count}`;
    get('[data-members]').innerHTML = `<table><thead><tr><th>事件编号 / 时间</th><th>PID / UID</th><th>程序 / 路径证据</th><th>目标</th><th>来源</th></tr></thead><tbody>${a.members.map(e=>`<tr><td>#${e.event_id}<br>${escape(date(e.happened_at))}</td><td>${e.pid} / ${e.uid}</td><td style="max-width:360px;overflow-wrap:anywhere">${escape(e.process_name)}<br><small>${escape(e.path_evidence||'旧版未记录路径证据')}</small></td><td>${escape(e.target)}</td><td>${escape(e.source)}</td></tr>`).join('')}</tbody></table>`;
    get('[data-history]').innerHTML = `<div class="title" style="margin-top:20px">操作记录</div>${a.history.map(h=>`<div style="border-top:1px solid #263854;padding:12px 0"><b>${labels[h.previous_status]} → ${labels[h.new_status]}</b> · ${escape(date(h.created_at))}<p style="white-space:pre-wrap">${escape(h.note)}</p><small>${escape(h.actor)} · 版本 ${h.version}${h.kind==='new_occurrence'?' · 新事件自动重新待处理':''}</small></div>`).join('') || '<p class="subtitle">暂无人工处理记录。</p>'}`;
  }
  async function refresh() {
    const serial=++loadSerial;
    get('[data-submit]').disabled=true;
    try {
      const response=await fetch(`/api/security-alert-groups/${groupId}?offset=${offset}`,{cache:'no-store'});
      const value=await response.json();
      if (serial!==loadSerial) return;
      if (!response.ok) throw new Error(value.error || '读取失败');
      current=value;
      render();
    } catch(error) {
      current=null;
      get('[data-message]').textContent=error.message;
    }
  }
  get('[data-form]').onsubmit = async event => {
    event.preventDefault();
    if (busy || !current || !token) return;
    const note=get('[data-note]').value.trim();
    if (!note) {get('[data-message]').textContent='请填写核验依据或处理原因。'; return;}
    busy=true;
    get('[data-submit]').disabled=true;
    get('[data-message]').textContent='正在保存处理记录…';
    try {
      const response=await fetch(`/api/security-alert-groups/${groupId}/action`,{
        method:'POST',headers:{'Content-Type':'application/json','X-ProcWatch-Action-CSRF':token},
        body:JSON.stringify({status:get('[data-status]').value,note,expected_version:current.version})});
      const value=await response.json();
      if (!response.ok) {
        if (response.status===409) await refresh();
        throw new Error(value.error || '保存失败');
      }
      current=value; offset=0;
      get('[data-note]').value='';
      get('[data-message]').textContent='处理记录已保存；原始事件仍然保留。';
      document.dispatchEvent(new CustomEvent('procwatch-alert-changed'));
    } catch(error) { get('[data-message]').textContent=error.message; }
    finally { busy=false; if (current) render(); }
  };
  return {async open(id) {
    if (busy) return;
    groupId=String(id); offset=0; current=null; token=null;
    get('[data-note]').value=''; get('[data-message]').textContent='读取告警组…';
    get('[data-submit]').disabled=true;
    get('[data-info]').textContent=''; get('[data-history]').textContent=''; get('[data-members]').textContent='';
    if (!dialog.open) dialog.showModal();
    try {
      const response=await fetch('/api/alert-actions/status',{cache:'no-store'});
      const auth=await response.json();
      token=auth.csrf_token;
      get('[data-message]').textContent=token?'请查看原始事件，再选择操作并填写原因。':'当前为只读账号；处理告警需要本机管理员登录。';
      await refresh();
    } catch(error) {get('[data-message]').textContent=error.message;}
  }};
})();
