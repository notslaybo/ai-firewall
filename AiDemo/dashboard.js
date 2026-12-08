const $ = id => document.getElementById(id);
let state, busy = false, rendered = '';
let page = 0, alertView = 'current', session = null;
const pageSize = 5;
const selections = new Map();
const requests = new Map();
function node(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function centralTime(value) { return new Intl.DateTimeFormat('en-US', {timeZone:'America/Chicago', year:'numeric', month:'short', day:'numeric', hour:'numeric', minute:'2-digit', second:'2-digit', timeZoneName:'short'}).format(new Date(value)); }
function scopeText(s) { return `${s.destination_ip}:${s.destination_port} / ${s.protocol}`; }
function button(text, cls, action) { const b = node('button', text, cls); b.onclick = action; return b; }
function message(text, kind = 'success') { $('message').textContent = text; $('message').className = kind; }
function scoreBar(score, cutoff) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 240 34'); svg.setAttribute('class', 'score-bar');
  svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', `Anomaly score ${score.toFixed(4)}, cutoff ${cutoff.toFixed(4)}. Not attack probability.`);
  const maximum = Math.max(1, score, cutoff);
  for (const [tag, attrs] of [['rect', {x:0,y:10,width:240,height:8,rx:4,class:'score-track'}], ['rect', {x:0,y:10,width:Math.max(0,score)/maximum*240,height:8,rx:4,class:'score-fill'}], ['line', {x1:cutoff/maximum*240,x2:cutoff/maximum*240,y1:3,y2:25,class:'score-cutoff'}]]) {
    const shape = document.createElementNS(svg.namespaceURI, tag);
    Object.entries(attrs).forEach(([key,value]) => shape.setAttribute(key, value)); svg.append(shape);
  }
  return svg;
}
const featureNames = {flows:'Flows',bytes:'Bytes',packets:'Packets',mean_duration_ms:'Mean flow duration (ms)',unique_destinations:'Unique destinations',unique_destination_ports:'Unique destination ports'};
function trafficContext(comparisons = {}) {
  const entries = Object.entries(comparisons).filter(([,c]) => ['observed','median','min','max'].every(k => Number.isFinite(c[k])));
  const departures = entries.map(([key,c]) => ({key,...c, departure:Math.max(c.observed-c.max,c.min-c.observed,0)/Math.max(Math.abs(c.median),1)})).filter(c => c.departure > 0).sort((a,b) => b.departure-a.departure);
  const details = node('details', undefined, 'traffic-context');
  details.append(node('summary', 'Traffic context · compare with training'));
  details.append(node('p', departures.length ? 'Largest departures from the benign training range:' : 'These features fall within the benign training ranges; their combination may still be unusual.'));
  for (const c of departures.slice(0,2)) details.append(node('p', `${featureNames[c.key] || c.key}: ${c.observed.toLocaleString()} observed; training range ${c.min.toLocaleString()}–${c.max.toLocaleString()} (median ${c.median.toLocaleString()}).`, 'feature-departure'));
  if (!entries.length) details.append(node('p', 'Training comparison unavailable for this alert.'));
  const list = node('dl');
  for (const [key,c] of entries) { list.append(node('dt',featureNames[key] || key),node('dd',`${c.observed.toLocaleString()} observed / ${c.median.toLocaleString()} training median`)); }
  details.append(list,node('p','Ranked by distance outside the training range relative to its median. Context only—not feature attribution or proof of an attack.', 'muted'));
  return details;
}
function changePage(delta) { if (busy) return; page += delta; render(); }
$('previous').onclick = () => changePage(-1);
$('next').onclick = () => changePage(1);
for (const view of ['current','past','all']) $('view-'+view).onclick = () => { alertView = view; page = 0; render(); };
for (const id of ['alert-search','alert-status']) $(id).addEventListener('input', () => { page = 0; render(); });
function statusOf(alert) { return state.rules.find(r => r.alert_id === alert.id)?.state || 'pending'; }
function visibleAlerts() {
  const query = $('alert-search').value.trim().toLowerCase(), status = $('alert-status').value;
  return state.alerts.filter(a => {
    const current = ['pending','active','proposed'].includes(statusOf(a));
    if (alertView === 'current' && !current || alertView === 'past' && current) return false;
    if (status !== 'all' && statusOf(a) !== status) return false;
    return !query || [a.id,a.source_ip,a.window_start,...a.scopes.map(scopeText)].join(' ').toLowerCase().includes(query);
  }).sort((a,b) => new Date(b.window_start)-new Date(a.window_start) || a.id.localeCompare(b.id));
}

async function decide(action, alert, scopeIndex = 0, ruleId) {
  const actor = $('actor').value.trim();
  if (!actor) { message('Enter a reviewer name before deciding.', 'error'); $('actor').focus(); return; }
  busy = true;
  document.querySelectorAll('button').forEach(b => b.disabled = true);
  const key = `${alert}:${action}`;
  if (!requests.has(key)) requests.set(key, crypto.randomUUID());
  try {
    const response = await fetch('/api/decision', {method:'POST', headers:{'Content-Type':'application/json','X-Demo-Token':state.token}, body:JSON.stringify({action, actor, alert_id:alert, scope_index:scopeIndex, duration:Number($('duration').value), request_id:ruleId || requests.get(key)})});
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'Decision failed');
    const confirmations = {active:`Simulated rule activated for ${Number($('duration').value)} seconds. See Active simulated rules below.`, reversed:'Simulated rule reversed. The undo is recorded in Decision history.', rejected:'Alert rejected. No simulated block was activated.'};
    message(confirmations[data.state] || `Recorded: ${data.state}. All rules are simulated.`);
    rendered = '';
  } catch (error) { message(error.message, 'error'); }
  finally { busy = false; document.querySelectorAll('button').forEach(b => b.disabled = false); await refresh(); }
}
function render() {
  const decided = new Set(state.rules.map(r => r.alert_id));
  $('pending').textContent = state.alerts.filter(a => !decided.has(a.id)).length;
  $('active').textContent = state.rules.filter(r => r.state === 'active').length;
  $('windows').textContent = state.report.test.windows;
  const metrics = state.report.isolation_forest;
  $('accuracy').textContent = `${(metrics.precision*100).toFixed(0)}% / ${(metrics.recall*100).toFixed(0)}%`;
  const filtered = visibleAlerts();
  for (const view of ['current','past','all']) $('view-'+view).setAttribute('aria-pressed',String(alertView === view));
  $('archive-note').textContent = ({current:'Current: alerts needing review and active simulated rules.',past:'Past: rejected alerts and rules that were reversed or expired.',all:'All retained alerts, including current and past decisions.'})[alertView] + (state.persistent ? ' History is saved on this Mac.' : ' Temporary session: history will not survive a restart.');
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  page = Math.max(0, Math.min(page, pages-1));
  $('page-info').textContent = filtered.length ? `Showing ${page*pageSize+1}–${Math.min((page+1)*pageSize,filtered.length)} of ${filtered.length} matching alerts · Page ${page+1} of ${pages}` : 'No matching alerts';
  $('previous').disabled = busy || page === 0;
  $('next').disabled = busy || page >= pages-1;
  const fingerprint = JSON.stringify([state.alerts, state.rules, state.audit, page, alertView, $('alert-search').value, $('alert-status').value]);
  if (rendered !== fingerprint) {
    rendered = fingerprint;
    $('alerts').replaceChildren();
    for (const alert of filtered.slice(page*pageSize,(page+1)*pageSize)) {
      const row = node('tr'), source = node('td', alert.source_ip);
      source.append(node('small', centralTime(alert.window_start)),node('small',`Alert ${alert.id}`));
      const evidence = node('td');
      const above = alert.anomaly_score > alert.threshold;
      const margin = alert.threshold > 0
        ? (alert.anomaly_score - alert.threshold) / alert.threshold * 100 : null;
      evidence.append(node('strong', above ? 'Review needed' : 'Within cutoff', 'detection-label'));
      if (margin !== null) {
        const distance = Math.abs(margin);
        const display = distance > 0 && distance < 0.1 ? '<0.1' : distance.toFixed(1);
        evidence.append(node('div', `${display}% ${above ? 'above' : 'below'} alert cutoff`, 'detection-margin'));
      }
      evidence.append(node('small', `Model score ${alert.anomaly_score.toFixed(4)} / cutoff ${alert.threshold.toFixed(4)}`));
      evidence.append(scoreBar(alert.anomaly_score,alert.threshold),node('small','Filled bar: score · vertical marker: cutoff'));
      evidence.append(node('small', `${alert.flows} flows · ${alert.unique_destinations} unique destinations · ${alert.unique_destination_ports} unique destination ports`));
      evidence.append(trafficContext(alert.baseline_comparison));
      const destination = node('td'), select = node('select');
      select.setAttribute('aria-label', `Destination scope for ${alert.source_ip} ${centralTime(alert.window_start)}`);
      alert.scopes.forEach((s, i) => { const option = node('option', scopeText(s)); option.value = i; select.append(option); });
      select.value = selections.get(alert.id) || '0';
      select.onchange = () => selections.set(alert.id, select.value);
      destination.append(select);
      const decision = node('td');
      const rule = state.rules.find(r => r.alert_id === alert.id);
      if (rule) { decision.append(node('span', rule.state, 'state state-'+rule.state)); select.disabled = true; }
      else {
        decision.append(button('Approve', 'approve', () => decide('approve', alert.id, Number(select.value))), button('Reject', '', () => decide('reject', alert.id, Number(select.value))));
      }
      row.append(source, evidence, destination, decision); $('alerts').append(row);
    }
    if (!filtered.length) { const row = node('tr'), cell = node('td','No alerts match this view. Try All alerts or clear the filters.','empty'); cell.colSpan = 4; row.append(cell); $('alerts').append(row); }
    $('rules').replaceChildren();
    for (const rule of state.rules.filter(r => r.state === 'active')) {
      const s = JSON.parse(rule.scope), card = node('div', undefined, 'rule'), detail = node('div');
      detail.append(node('p', `${s.source_ip} → ${scopeText(s)}`), node('p', `Approved by ${rule.actor} · expires ${centralTime(rule.expires*1000)}`, 'muted'));
      const countdown = node('span', '', 'countdown'); countdown.dataset.expires = rule.expires; detail.append(countdown);
      card.append(detail, button('Undo block', '', () => decide('undo', rule.alert_id, 0, rule.id))); $('rules').append(card);
    }
    if (!$('rules').children.length) $('rules').append(node('p', 'No active simulated blocks. Approve an alert to demonstrate a temporary rule.', 'empty'));
    $('audit').replaceChildren();
    for (const event of state.audit) {
      const row = node('tr');
      row.append(node('td', centralTime(event.time)), node('td', event.action), node('td', event.object_id), node('td', event.detail)); $('audit').append(row);
    }
  }
  document.querySelectorAll('.countdown').forEach(e => e.textContent = `${Math.max(0, Math.ceil(Number(e.dataset.expires) - state.now))} seconds remaining`);
}
async function refresh() {
  if (busy || !session?.username) return;
  try {
    const response = await fetch('/api/state');
    if (response.status === 401) { await loadSession(); return; }
    if (!response.ok) throw Error('Dashboard unavailable');
    const next = await response.json();
    const expired = next.rules.filter(r => r.state === 'expired' && state?.rules.some(old => old.id === r.id && old.state === 'active'));
    state = next;
    if (expired.length) message(`${expired.length === 1 ? 'Simulated rule expired' : `${expired.length} simulated rules expired`} automatically. See Decision history below.`);
    render(); $('connection').textContent = 'Connected · refreshes every second';
  } catch (error) { $('connection').textContent = 'Disconnected · check the Terminal server'; }
}
async function accountRequest(path, body) {
  const response = await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Demo-Token':session.token},body:JSON.stringify(body)});
  const data = await response.json();
  if (!response.ok) throw Error(data.error || 'Request failed');
  return data;
}
async function loadAccounts() {
  if (session?.role !== 'admin') return;
  const response = await fetch('/api/accounts');
  if (!response.ok) throw Error('Could not load accounts.');
  const data = await response.json();
  $('accounts-list').replaceChildren(...data.accounts.map(a => node('span',`${a.username} · ${a.role === 'admin' ? 'Administrator' : 'Reviewer'}`,'account-chip')));
}
async function loadSession() {
  const response = await fetch('/api/session');
  if (!response.ok) throw Error('Could not connect to the local server.');
  session = await response.json();
  $('dashboard').hidden = !session.username;
  $('auth-screen').hidden = !!session.username;
  $('auth-title').textContent = session.setup_required ? 'Create your administrator' : 'Welcome back';
  $('auth-intro').textContent = session.setup_required ? 'Set up this installation. Use a unique username and a password of at least 12 characters. This account stays on this Mac.' : 'Sign in to access current alerts and saved history.';
  $('login-submit').textContent = session.setup_required ? 'Create administrator' : 'Sign in';
  $('confirm-label').hidden = !session.setup_required;
  $('login-confirm').required = session.setup_required;
  $('login-password').minLength = session.setup_required ? 12 : 1;
  $('login-password').autocomplete = session.setup_required ? 'new-password' : 'current-password';
  $('account-management').hidden = session.role !== 'admin';
  if (session.username) {
    $('signed-in').textContent = `${session.username} · ${session.role === 'admin' ? 'Administrator' : 'Reviewer'}`;
    $('actor').value = session.username;
    rendered = ''; await refresh(); await loadAccounts();
  } else {
    state = null; rendered = ''; selections.clear(); requests.clear();
    for (const id of ['alerts','rules','audit','accounts-list']) $(id).replaceChildren();
    $('actor').value = ''; $('signed-in').textContent = '';
    $('account-form').reset(); $('account-message').textContent = '';
  }
}
$('auth-form').onsubmit = async event => {
  event.preventDefault(); $('auth-error').textContent = '';
  if (session.setup_required && $('login-password').value !== $('login-confirm').value) { $('auth-error').textContent = 'Passwords do not match.'; return; }
  $('login-submit').disabled = true;
  try {
    await accountRequest(session.setup_required ? '/api/setup' : '/api/login',{username:$('login-user').value.trim(),password:$('login-password').value});
    $('auth-form').reset(); await loadSession();
  } catch(error) { $('auth-error').textContent = error.message; }
  finally { $('login-submit').disabled = false; }
};
$('sign-out').onclick = async () => {
  try { await accountRequest('/api/logout',{}); await loadSession(); }
  catch(error) { message(error.message,'error'); }
};
$('account-form').onsubmit = async event => {
  event.preventDefault();
  if ($('new-password').value !== $('new-confirm').value) { $('account-message').textContent = 'Passwords do not match.'; return; }
  const submit = $('account-form').querySelector('button'); submit.disabled = true;
  try {
    const username = $('new-user').value.trim();
    await accountRequest('/api/accounts',{username,password:$('new-password').value,role:$('new-role').value});
    $('account-form').reset(); await loadAccounts(); $('account-message').textContent = `Account created for ${username}. They can now sign in on this installation.`;
  } catch(error) { $('account-message').textContent = error.message; }
  finally { submit.disabled = false; }
};
loadSession().catch(error => { $('auth-error').textContent = error.message; });
setInterval(refresh, 1000);
