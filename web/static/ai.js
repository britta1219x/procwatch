/* AI 面板独立于轮询重绘；不自动调用模型，不提供命令执行入口。 */
const ProcWatchAI = (() => {
  const panels = new Map();
  const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  function resultHTML(saved) {
    if (!saved || saved.source !== 'ai') return '';
    const r = saved.result;
    const confidence = {low:'低', medium:'中', high:'高'};
    const list = items => (items || []).map(v => `<li>${escape(v)}</li>`).join('');
    return `<div style="border-top:1px solid #263854;margin-top:16px;padding-top:12px">
      <p><b>模型输出 · 待人工核验</b> · ${escape(saved.model)} · ${escape(saved.created_at)}</p>
      <p>${escape(r.summary)}</p>
      ${(r.hypotheses || []).map(h => `<p><b>原因假设：</b>${escape(h.cause)}<br>模型自评置信：${confidence[h.confidence]}（不是校准概率） · 证据 ${escape(h.evidence_ids.join(', '))}<br>核验方式：${escape(h.verification)}</p>`).join('')}
      <b>只读排查建议</b><ul>${list(r.checks)}</ul>
      <b>修复方案草案 · 不会自动执行</b><ul>${list(r.repair_proposals)}</ul>
      <b>证据限制</b><ul>${list(r.limitations)}</ul>
      <p class="subtitle">仅针对所确认的证据版本；历史模型输出不是当前状态，也不是已确认根因。所有建议均需人工核验。</p></div>`;
  }
  function create(id) {
    const node = document.createElement('div');
    node.innerHTML = `<div class="title">AI 辅助诊断 <span class="tag status" data-ai-state>检查配置中</span></div>
      <p data-ai-message>正在读取后台配置状态，不会调用模型。</p>
      <p class="subtitle">规则分析不依赖 AI。模型仅接收下面展示的有限证据，不含日志原文、完整命令行和用户信息；短程序名仍需你核对。</p>
      <details><summary style="cursor:pointer;color:#7dd3fc">查看将发送的证据（无需接口）</summary><pre data-ai-evidence style="max-height:350px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1220;padding:12px;border-radius:6px">读取中…</pre></details>
      <p class="subtitle" data-ai-config>以后在 Mac 后台 ai_config.json 填写接口、模型及密钥并启用；不要在聊天中发送密钥。</p>
      <label style="display:block;margin:14px 0"><input type="checkbox" data-ai-consent> 我已检查证据，允许发送到配置的模型服务（可能产生费用）。</label>
      <button data-ai-generate disabled>AI 未配置</button><p data-ai-error style="color:#fca5a5" role="status"></p><div data-ai-result></div>`;
    const state = {id, node, data:null, busy:false, updated:0, refreshing:false};
    const get = selector => node.querySelector(selector);
    state.get = get;
    get('[data-ai-consent]').onchange = () => updateButton(state);
    get('[data-ai-generate]').onclick = () => generate(state);
    return state;
  }
  function updateButton(state) {
    const ready = state.data?.ai?.configured && state.data?.ai?.csrf_token;
    const button = state.get('[data-ai-generate]');
    state.get('[data-ai-consent]').disabled = state.busy || !ready;
    button.disabled = state.busy || !ready || !state.get('[data-ai-consent]').checked;
    button.textContent = state.busy ? '分析中…' : !ready ? (state.data?.ai?.configured ? '仅限 Mac 本机页面调用' : 'AI 未配置') : state.data.saved ? '查看已有分析（不重复调用）' : '发送证据并生成 AI 分析';
  }
  async function refresh(state, force=false) {
    if (state.busy || state.refreshing || (!force && Date.now() - state.updated < 10000)) return;
    state.refreshing = true;
    try {
      const response = await fetch(`/api/resource-alerts/${state.id}/ai-evidence`, {cache:'no-store'});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || '证据读取失败');
      const changed = state.data && state.data.evidence_hash !== data.evidence_hash;
      if (changed) {
        state.get('[data-ai-consent]').checked = false;
        state.get('[data-ai-error]').textContent = '证据或告警状态已更新，请重新检查并确认。';
      }
      state.data = data;
      state.updated = Date.now();
      state.get('[data-ai-state]').textContent = data.ai.configured ? '已配置 · 手动调用' : '待配置';
      state.get('[data-ai-message]').textContent = data.ai.message;
      state.get('[data-ai-evidence]').textContent = JSON.stringify(data.evidence, null, 2);
      state.get('[data-ai-result]').innerHTML = resultHTML(data.saved);
    } catch (error) {
      state.get('[data-ai-state]').textContent = '不可用';
      state.get('[data-ai-error]').textContent = error.message;
      state.data = null;
    } finally {
      state.refreshing = false;
      updateButton(state);
    }
  }
  async function generate(state) {
    if (state.busy || !state.data?.ai?.configured || !state.get('[data-ai-consent]').checked) return;
    if (state.data.saved) {
      state.get('[data-ai-result]').innerHTML = resultHTML(state.data.saved);
      state.get('[data-ai-result]').scrollIntoView({behavior:'smooth',block:'nearest'});
      return;
    }
    state.busy = true;
    state.get('[data-ai-error]').textContent = '';
    updateButton(state);
    try {
      const response = await fetch(`/api/resource-alerts/${state.id}/ai-diagnose`, {
        method:'POST', headers:{'Content-Type':'application/json','X-ProcWatch-AI-CSRF':state.data.ai.csrf_token},
        body:JSON.stringify({consent:true,evidence_hash:state.data.evidence_hash})
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || '模型请求失败');
      state.data.saved = result;
      state.get('[data-ai-result]').innerHTML = resultHTML(result);
    } catch (error) {
      state.get('[data-ai-error]').textContent = error.message + ' 现有规则分析不受影响。';
      state.get('[data-ai-consent]').checked = false;
    } finally {
      state.busy = false;
      updateButton(state);
    }
  }
  return {mount(id, section) {
    id = String(id);
    if (!panels.has(id)) panels.set(id, create(id));
    const state = panels.get(id);
    section.appendChild(state.node);
    refresh(state);
  }};
})();
