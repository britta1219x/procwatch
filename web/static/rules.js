const zh = {high:'高危',medium:'中危',low:'低危'};
const $ = selector => document.querySelector(selector);
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let csrf=null,allowed=false,selected=null,previewResult=null,busy=false;
function fingerprint(value) {
  return JSON.stringify({enabled:value.enabled,exact_targets:[...(value.config.exact_targets||[])].sort(),directory_prefixes:(value.config.directory_prefixes||[]).map(v=>v.replace(/\/+$/,'')+'/').sort()});
}
async function request(path,payload) {
  const response=await fetch(path,{cache:'no-store',...(payload===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-ProcWatch-Rule-CSRF':csrf||''},body:JSON.stringify(payload)})});
  const value=await response.json();
  if(!response.ok)throw new Error(value.error||'请求失败');
  return value;
}
function controls() {
  $('#preview-rule').disabled=busy||!allowed||!selected;
  const changed=previewResult&&fingerprint(previewResult.candidate)!==fingerprint(previewResult.rule);
  $('#save-rule').disabled=busy||!allowed||!changed||!$('#confirm-change').checked||!$('#change-note').value.trim();
  for(const id of ['rule-enabled','exact-targets','directory-prefixes','change-note','confirm-change'])$('#'+id).disabled=busy||!allowed;
}
function invalidate() {
  previewResult=null;$('#preview-panel').hidden=true;$('#confirm-change').checked=false;
  $('#editor-status').textContent='草案已修改，需重新预览；尚未保存。';controls();
}
function draft() {
  const lines=id=>$('#'+id).value.split('\n').map(v=>v.trim()).filter(Boolean);
  return {enabled:$('#rule-enabled').checked,config:selected.rule_key==='sensitive_file'?{exact_targets:lines('exact-targets'),directory_prefixes:lines('directory-prefixes')}:{}};
}
function history(value) {
  $('#rule-history').innerHTML=value.history.map(item=>`<article><b>版本 ${Number(item.version)} · ${escapeHtml(new Date(item.created_at).toLocaleString('zh-CN',{hour12:false}))}</b><p>${escapeHtml(item.note)}</p><small>${escapeHtml(item.actor)} · 预览事件水位 ${Number(item.preview_snapshot_id)}</small><details><summary>查看配置前后</summary><pre>变更前 ${escapeHtml(JSON.stringify(JSON.parse(item.previous_json),null,2))}\n变更后 ${escapeHtml(JSON.stringify(JSON.parse(item.new_json),null,2))}</pre></details></article>`).join('')||'<p class="subtitle">暂无人工规则变更；默认配置未改变。</p>';
  if(value.history_total>50)$('#rule-history').insertAdjacentHTML('beforeend',`<p class="subtitle">共 ${Number(value.history_total)} 条，当前展示最近 50 条；后台记录全部保留。</p>`);
}
async function openRule(id) {
  if(busy)return;
  try {
    const value=await request('/api/rules/'+id);
    selected=value;previewResult=null;
    $('#editor-title').textContent=value.name+' · 配置与预览';
    $('#editor-info').textContent='当前版本 '+value.version+'；只读预览最近最多 10000 条已接收事件，不能证明未采集行为或正常业务意图。';
    $('#rule-enabled').checked=value.enabled;
    $('#file-options').hidden=value.rule_key!=='sensitive_file';
    $('#exact-targets').value=(value.config.exact_targets||[]).join('\n');
    $('#directory-prefixes').value=(value.config.directory_prefixes||[]).join('\n');
    $('#change-note').value='';$('#confirm-change').checked=false;
    $('#preview-panel').hidden=true;$('#editor-status').textContent='当前配置已载入；未修改规则。';
    history(value);$('#editor').hidden=false;controls();
    $('#editor').scrollIntoView({block:'start',behavior:'smooth'});
  } catch(error) {$('#page-status').textContent=error.message;}
}
async function preview() {
  if(busy||!selected)return;
  busy=true;controls();previewResult=null;
  $('#editor-status').textContent='正在只读预览，不生成或处理任何告警…';
  try {
    const value=await request('/api/rules/'+selected.id+'/preview',draft());
    previewResult=value;$('#preview-panel').hidden=false;
    $('#preview-summary').textContent=`事件水位 ${value.snapshot_id} · 读取 ${value.sampled} / ${value.total_events} 条原始事件${value.truncated?'（仅最近 10000 条，不代表全部）':''} · 当前命中 ${value.current_matches} · 草案命中 ${value.candidate_matches} · 新增 ${value.added} · 减少 ${value.removed}。`;
    $('#preview-warning').textContent=!value.candidate.enabled?'草案将停用整条规则，新接收事件不再按此规则生成告警。':value.removed?'草案会减少当前样本的检测覆盖；请逐项核验被移除目标，不应为减少告警数而缩小范围。':'预览仅显示规则匹配，不判断是否攻击或误报。';
    $('#patterns').innerHTML=value.patterns.map(p=>`<tr><td>${escapeHtml(p.host_id||'未记录')}<br><small>${escapeHtml(p.source||'未记录')}</small></td><td>${escapeHtml(p.process_name)}<br>UID ${escapeHtml(p.uid)}</td><td>${escapeHtml(p.path_evidence||'未采集完整路径，不能核验程序身份')}</td><td>${escapeHtml(p.target)}</td><td>${Number(p.old_matches)} / ${Number(p.new_matches)}</td><td>#${Number(p.example_event_id)}<br><a href="audit.html">审计查询</a></td></tr>`).join('')||'<tr><td colspan="6">样本中未命中；不代表规则正确或此行为不存在。</td></tr>';
    $('#preview-note').textContent=value.note+` 当前展示 ${value.patterns.length} / ${value.pattern_total} 类模式；模式统计不是一次操作或同一进程。预览凭证 5 分钟有效，后台重启需重新预览。`;
    $('#editor-status').textContent='预览完成，尚未保存。若配置未变化，可只查看证据，无需提交。';
  } catch(error) {$('#preview-panel').hidden=true;$('#editor-status').textContent=error.message;}
  finally {busy=false;controls();}
}
async function save() {
  if(busy||!selected||!previewResult||$('#save-rule').disabled)return;
  busy=true;controls();
  try {
    const value=await request('/api/rules/'+selected.id+'/change',{candidate:previewResult.candidate,expected_version:previewResult.rule.version,preview_token:previewResult.preview_token,note:$('#change-note').value,confirmed:$('#confirm-change').checked});
    selected=value;previewResult=null;$('#preview-panel').hidden=true;$('#confirm-change').checked=false;
    $('#change-note').value='';history(value);
    $('#editor-info').textContent='当前版本 '+value.version+'；变更仅作用于后续首次评价的事件，历史告警保持不变。';
    $('#editor-status').textContent='变更已保存，原因和配置前后已记录。';
    await load();
  } catch(error) {previewResult=null;$('#confirm-change').checked=false;$('#editor-status').textContent=error.message+'；请重新载入/预览后再提交。';}
  finally {busy=false;controls();}
}
async function load() {
  try {
    const [rules,status]=await Promise.all([request('/api/rules'),request('/api/rule-actions/status')]);
    allowed=status.allowed;csrf=status.csrf_token;
    $('#page-status').textContent=allowed?'管理员可预览与变更；配置修改须人工复核并记录账号。':'当前为只读账号；预览或变更需要本机管理员登录。';
    $('#rows').innerHTML=rules.map(rule=>`<tr><td>${escapeHtml(rule.name)}<br><small>版本 ${Number(rule.version)}</small></td><td>${escapeHtml(rule.description)}</td><td><span class="tag ${escapeHtml(rule.severity)}">${zh[rule.severity]||'未知'}</span></td><td><span class="tag ${rule.enabled?'enabled':'disabled'}">${rule.enabled?'已启用':'已停用'}</span></td><td><button data-id="${Number(rule.id)}">${allowed?'配置 / 预览':'查看配置'}</button></td></tr>`).join('');
    controls();
  } catch(error) {$('#page-status').textContent='读取失败：'+error.message;allowed=false;csrf=null;controls();}
}
$('#rows').addEventListener('click',event=>{const button=event.target.closest('button[data-id]');if(button)openRule(button.dataset.id);});
for(const id of ['rule-enabled','exact-targets','directory-prefixes'])$('#'+id).addEventListener('input',invalidate);
for(const id of ['confirm-change','change-note'])$('#'+id).addEventListener('input',controls);
$('#preview-rule').onclick=preview;$('#save-rule').onclick=save;
$('#close-editor').onclick=()=>{if(!busy){$('#editor').hidden=true;selected=null;previewResult=null;}};
$('#refresh').onclick=load;
load();
