const $ = id => document.getElementById(id);
let state, busy = false, rendered = '';
const selections = new Map();
const requests = new Map();
function node(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function time(value) { return new Date(value * 1000).toISOString().replace('T', ' ').slice(0, 19); }
function centralTime(value) { return new Intl.DateTimeFormat('en-US', {timeZone:'America/Chicago', year:'numeric', month:'short', day:'numeric', hour:'numeric', minute:'2-digit', second:'2-digit', timeZoneName:'short'}).format(new Date(value)); }
function scopeText(s) { return `${s.destination_ip}:${s.destination_port} / ${s.protocol}`; }
function button(text, cls, action) { const b = node('button', text, cls); b.onclick = action; return b; }
async function decide(action, alert, scopeIndex = 0, ruleId) {
  const actor = $('actor').value.trim();
  if (!actor) { $('message').textContent = 'Enter a reviewer name before deciding.'; $('actor').focus(); return; }
  busy = true;
  document.querySelectorAll('button').forEach(b => b.disabled = true);
  const key = `${alert}:${action}`;
  if (!requests.has(key)) requests.set(key, crypto.randomUUID());
  try {
    const response = await fetch('/api/decision', {method:'POST', headers:{'Content-Type':'application/json','X-Demo-Token':state.token}, body:JSON.stringify({action, actor, alert_id:alert, scope_index:scopeIndex, duration:Number($('duration').value), request_id:ruleId || requests.get(key)})});
    const data = await response.json();
    if (!response.ok) throw Error(data.error || 'Decision failed');
    $('message').textContent = `Recorded: ${data.state}. All rules are simulated.`;
    rendered = '';
  } catch (error) { $('message').textContent = error.message; }
  finally { busy = false; document.querySelectorAll('button').forEach(b => b.disabled = false); await refresh(); }
}
function render() {
  const decided = new Set(state.rules.map(r => r.alert_id));
  $('pending').textContent = state.alerts.filter(a => !decided.has(a.id)).length;
  $('active').textContent = state.rules.filter(r => r.state === 'active').length;
  $('windows').textContent = state.report.test.windows;
  const metrics = state.report.isolation_forest;
  $('accuracy').textContent = `${(metrics.precision*100).toFixed(0)}% / ${(metrics.recall*100).toFixed(0)}%`;
  const fingerprint = JSON.stringify([state.alerts, state.rules, state.audit]);
  if (rendered !== fingerprint) {
    rendered = fingerprint;
    $('alerts').replaceChildren();
    for (const alert of state.alerts) {
      const row = node('tr'), source = node('td', alert.source_ip);
      source.append(node('small', centralTime(alert.window_start)));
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
      evidence.append(node('small', `${alert.flows} flows · ${alert.unique_destinations} destinations · ${alert.unique_destination_ports} ports`));
      const destination = node('td'), select = node('select');
      select.setAttribute('aria-label', `Destination scope for ${alert.source_ip} ${centralTime(alert.window_start)}`);
      alert.scopes.forEach((s, i) => { const option = node('option', scopeText(s)); option.value = i; select.append(option); });
      select.value = selections.get(alert.id) || '0';
      select.onchange = () => selections.set(alert.id, select.value);
      destination.append(select);
      const decision = node('td');
      const rule = state.rules.find(r => r.alert_id === alert.id);
      if (rule) { decision.append(node('span', rule.state, 'state')); select.disabled = true; }
      else {
        decision.append(button('Approve', 'approve', () => decide('approve', alert.id, Number(select.value))), button('Reject', '', () => decide('reject', alert.id, Number(select.value))));
      }
      row.append(source, evidence, destination, decision); $('alerts').append(row);
    }
    $('rules').replaceChildren();
    for (const rule of state.rules.filter(r => r.state === 'active')) {
      const s = JSON.parse(rule.scope), card = node('div', undefined, 'rule'), detail = node('div');
      detail.append(node('p', `${s.source_ip} → ${scopeText(s)}`), node('p', `Approved by ${rule.actor} · expires ${time(rule.expires)} UTC`, 'muted'));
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
  if (busy) return;
  try {
    const response = await fetch('/api/state');
    if (!response.ok) throw Error('Dashboard unavailable');
    state = await response.json(); render(); $('connection').textContent = 'Connected · refreshes every second';
  } catch (error) { $('connection').textContent = 'Disconnected · check the Terminal server'; }
}
refresh(); setInterval(refresh, 1000);
