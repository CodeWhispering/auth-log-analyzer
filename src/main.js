import '@fontsource/nunito-sans/400.css';
import '@fontsource/nunito-sans/700.css';
import '@fontsource/nunito-sans/800.css';
import '@fontsource/noto-sans-mono/400.css';
import '@fontsource/noto-sans-mono/600.css';
import './style.css';
import { $, $$, h, fill, toast } from './dom.js';
import { analyzeFiles } from './engine.js';
import { toMarkdown, ipsToCsv, blocklist, SEVERITY_LABEL } from './report.js';

const SEV_ICON = { critico: '!!', alto: '!', medio: '•', info: 'i' };
const KIND_LABEL = { publico: 'público', local: 'rede local', proibido: 'especial' };
const SVG = 'http://www.w3.org/2000/svg';
const s = (tag, attrs = {}, ...kids) => {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, v);
  n.append(...kids);
  return n;
};
const num = (n) => n.toLocaleString('pt-BR');
const when = (t, opts = { dateStyle: 'short', timeStyle: 'medium' }) => (t ? new Date(t).toLocaleString('pt-BR', opts) : '—');

let result = null;
let sevFilter = new Set(['critico', 'alto', 'medio', 'info']);

function options() {
  const v = (id) => $(id).value.trim();
  const n = (id, d) => (Number.isFinite(Number(v(id))) && v(id) !== '' ? Number(v(id)) : d);
  return {
    year: v('#opt-year') ? Number(v('#opt-year')) : null,
    bruteForce: n('#opt-brute', 10),
    windowMin: n('#opt-window', 10),
    spraying: n('#opt-spray', 5),
    successAfter: n('#opt-after', 5),
    workHours: [n('#opt-h0', 7), n('#opt-h1', 20)],
  };
}

let lastFiles = null;
async function run(files) {
  if (!files.length) return;
  lastFiles = files;
  document.body.dataset.state = 'lendo';
  $('#progress').hidden = false;
  $('#progress-bar').style.width = '0%';
  $('#progress-text').textContent = `Lendo ${files.length > 1 ? `${files.length} arquivos` : files[0].name}…`;
  try {
    result = await analyzeFiles(files, options(), (p) => {
      $('#progress-bar').style.width = `${Math.round(p.fraction * 100)}%`;
      $('#progress-text').textContent = `Lendo ${p.file}… ${Math.round(p.fraction * 100)}%`;
    });
    render();
  } catch (err) {
    document.body.dataset.state = 'erro';
    toast(err.message);
  } finally {
    $('#progress').hidden = true;
  }
}

// ───────────────────────────────────────── render
function render() {
  const r = result;
  document.body.dataset.state = 'pronto';
  $('#results').hidden = false;
  document.body.dataset.worst = r.worst ?? 'nenhum';

  fill(
    $('#files-info'),
    r.files.map((f) =>
      h('span', { class: `file${f.error ? ' file--err' : ''}` }, h('b', {}, f.name), f.error ? ` — ${f.error}` : ` · ${f.format === 'windows-xml' ? 'eventos do Windows' : 'syslog'} · ${num(f.recognized)} de ${num(f.lines)} ${f.format === 'windows-xml' ? 'eventos' : 'linhas'} relevantes`),
    ),
  );
  if (!r.records) {
    fill($('#tiles'), h('p', { class: 'empty' }, 'Nenhum evento de autenticação encontrado nesses arquivos.'));
  } else {
    const t = r.totals;
    const tile = (label, value, sub, tone) => h('div', { class: `tile${tone ? ` tile--${tone}` : ''}` }, h('span', { class: 'tile__label' }, label), h('strong', { class: 'tile__value' }, value), sub ? h('span', { class: 'tile__sub' }, sub) : null);
    const counts = r.alerts.reduce((a, x) => ((a[x.severity] = (a[x.severity] ?? 0) + 1), a), {});
    fill(
      $('#tiles'),
      tile('Falhas de login', num(t.falhas), `${num(t.usuariosInvalidos)} com usuário inexistente`),
      tile('Logins com sucesso', num(t.sucessos), `${new Set(r.successes.map((x) => x.user)).size} usuário(s)`),
      tile('IPs de origem', num(r.ips.length), `${r.ips.filter((i) => i.kind === 'publico').length} público(s) · ${r.ips.filter((i) => i.block).length} para bloquear`),
      tile('Alertas', num(r.alerts.length), ['critico', 'alto', 'medio'].filter((k) => counts[k]).map((k) => `${counts[k]} ${SEVERITY_LABEL[k].toLowerCase()}`).join(' · ') || 'nenhum grave', r.worst === 'critico' ? 'crit' : r.worst === 'alto' ? 'alto' : null),
      tile('Período', when(r.period.first, { dateStyle: 'short', timeStyle: 'short' }), `até ${when(r.period.last, { dateStyle: 'short', timeStyle: 'short' })}`, 'period'),
    );
  }
  renderSevFilter();
  renderAlerts();
  renderChart();
  renderIps();
  renderUsers();
  renderSuccesses();
  const sudo = r.sudo;
  $('#sudo-block').hidden = !sudo.length;
  fill($('#sudo'), h('thead', {}, h('tr', {}, h('th', {}, 'Quando'), h('th', {}, 'Quem'), h('th', {}, 'Como'), h('th', {}, 'Comando'))), h('tbody', {}, sudo.map((x) => h('tr', {}, h('td', { class: 'mono nowrap' }, when(x.time)), h('td', {}, x.user), h('td', {}, x.target ?? 'root'), h('td', { class: 'mono cmd' }, x.command ?? '')))));
}

function renderSevFilter() {
  const counts = result.alerts.reduce((a, x) => ((a[x.severity] = (a[x.severity] ?? 0) + 1), a), {});
  fill(
    $('#sev-filter'),
    ['critico', 'alto', 'medio', 'info'].map((k) =>
      h(
        'button',
        {
          type: 'button',
          class: `sev-btn sev--${k}`,
          'aria-pressed': String(sevFilter.has(k)),
          disabled: !counts[k],
          onclick: () => {
            sevFilter.has(k) ? sevFilter.delete(k) : sevFilter.add(k);
            renderSevFilter();
            renderAlerts();
          },
        },
        h('span', { class: 'sev-ico', 'aria-hidden': 'true' }, SEV_ICON[k]),
        `${SEVERITY_LABEL[k]} ${counts[k] ?? 0}`,
      ),
    ),
  );
}

function renderAlerts() {
  const list = result.alerts.filter((a) => sevFilter.has(a.severity));
  if (!result.alerts.length) return fill($('#alerts'), h('li', { class: 'alert alert--none' }, 'Nada suspeito com os limites atuais.'));
  fill(
    $('#alerts'),
    list.map((a) =>
      h(
        'li',
        { class: `alert sev--${a.severity}`, dataset: { id: a.id } },
        h('span', { class: 'alert__sev' }, h('span', { class: 'sev-ico', 'aria-hidden': 'true' }, SEV_ICON[a.severity]), SEVERITY_LABEL[a.severity]),
        h('div', {}, h('p', { class: 'alert__title' }, a.title), h('p', { class: 'alert__detail' }, a.detail)),
        a.ip && result.ips.find((i) => i.ip === a.ip)?.block ? h('button', { type: 'button', class: 'btn btn--sm', onclick: () => copy(result.ips.find((i) => i.ip === a.ip).block[$('#fw').value], 'Comando de bloqueio copiado.') }, 'Copiar bloqueio') : null,
      ),
    ),
  );
}

// ───────────────────────────────────────── gráfico: falhas × sucessos por hora/dia
function niceMax(v) {
  if (v <= 5) return 5;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 2.5, 5, 10].map((m) => m * p).find((m) => m >= v);
}
function renderChart() {
  const { unit, points } = result.timeline;
  const series = [
    { key: 'falhas', label: 'Falhas', cls: 'f' },
    { key: 'sucessos', label: 'Sucessos', cls: 's' },
  ];
  fill($('#legend'), series.map((x) => h('span', { class: 'legend__item' }, h('i', { class: `sw sw--${x.cls}` }), x.label)));
  if (!points.length) return fill($('#chart'), h('p', { class: 'empty' }, 'Sem eventos para mostrar.'));
  const W = 960;
  const H = 260;
  const m = { t: 12, r: 8, b: 30, l: 44 };
  const iw = W - m.l - m.r;
  const ih = H - m.t - m.b;
  const max = niceMax(Math.max(1, ...points.map((p) => Math.max(p.falhas, p.sucessos))));
  const band = iw / points.length;
  const bw = Math.max(2, Math.min(16, (band - 6) / 2));
  const y = (v) => m.t + ih - (v / max) * ih;
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Falhas e sucessos por ${unit}` });
  for (let i = 0; i <= 4; i++) {
    const v = (max / 4) * i;
    svg.append(s('line', { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), class: i ? 'grid' : 'axis' }), s('text', { x: m.l - 8, y: y(v) + 4, class: 'tick', 'text-anchor': 'end' }, num(Math.round(v))));
  }
  const labelEvery = Math.ceil(points.length / (W / 70));
  const bar = (x, v, cls) => {
    if (!v) return null;
    const top = y(v);
    const hgt = m.t + ih - top;
    const r = Math.min(4, bw / 2, hgt);
    // canto arredondado só em cima (o lado do dado); a base fica reta na linha do zero
    return s('path', { class: `bar bar--${cls}`, d: `M${x},${m.t + ih} V${top + r} Q${x},${top} ${x + r},${top} H${x + bw - r} Q${x + bw},${top} ${x + bw},${top + r} V${m.t + ih} Z` });
  };
  const tip = h('div', { class: 'tip', hidden: true });
  points.forEach((p, i) => {
    const x0 = m.l + i * band + (band - bw * 2 - 2) / 2;
    const g = s('g', { class: 'col' });
    for (const n of [bar(x0, p.falhas, 'f'), bar(x0 + bw + 2, p.sucessos, 's')]) if (n) g.append(n);
    const hit = s('rect', { x: m.l + i * band, y: m.t, width: band, height: ih, class: 'hit' });
    const label = unit === 'hora' ? `${when(p.t, { dateStyle: 'short' })} ${String(new Date(p.t).getHours()).padStart(2, '0')}h` : when(p.t, { dateStyle: 'short' });
    const show = () => {
      g.classList.add('is-on');
      fill(tip, h('b', {}, label), h('span', {}, h('i', { class: 'sw sw--f' }), `Falhas ${num(p.falhas)}`), h('span', {}, h('i', { class: 'sw sw--s' }), `Sucessos ${num(p.sucessos)}`));
      tip.hidden = false;
      const pct = ((m.l + (i + 0.5) * band) / W) * 100;
      tip.style.left = `${pct}%`;
      tip.classList.toggle('tip--left', pct > 70);
    };
    const hide = () => {
      g.classList.remove('is-on');
      tip.hidden = true;
    };
    hit.addEventListener('pointerenter', show);
    hit.addEventListener('pointerleave', hide);
    g.append(hit);
    svg.append(g);
    if (i % labelEvery === 0) svg.append(s('text', { x: m.l + (i + 0.5) * band, y: H - 10, class: 'tick', 'text-anchor': 'middle' }, unit === 'hora' ? `${String(new Date(p.t).getHours()).padStart(2, '0')}h` : when(p.t, { day: '2-digit', month: '2-digit' })));
  });
  fill($('#chart'), svg, tip);
  fill(
    $('#chart-table'),
    h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, h('th', {}, unit === 'hora' ? 'Hora' : 'Dia'), h('th', { class: 'num' }, 'Falhas'), h('th', { class: 'num' }, 'Sucessos'))), h('tbody', {}, points.filter((p) => p.falhas || p.sucessos).map((p) => h('tr', {}, h('td', {}, when(p.t, unit === 'hora' ? { dateStyle: 'short', timeStyle: 'short' } : { dateStyle: 'short' })), h('td', { class: 'num' }, num(p.falhas)), h('td', { class: 'num' }, num(p.sucessos)))))),
  );
}

// ───────────────────────────────────────── tabelas
function renderIps() {
  const fw = $('#fw').value;
  fill(
    $('#ips'),
    h('thead', {}, h('tr', {}, h('th', {}, 'IP'), h('th', { class: 'num' }, 'Falhas'), h('th', { class: 'num' }, 'Sucessos'), h('th', {}, 'Usuários tentados'), h('th', {}, ''))),
    h(
      'tbody',
      {},
      result.ips.slice(0, 100).map((i) =>
        h(
          'tr',
          { class: i.attacker ? 'is-attacker' : '' },
          h('td', {}, h('span', { class: 'mono' }, i.ip), h('small', { class: `kind kind--${i.kind}` }, KIND_LABEL[i.kind] ?? '')),
          h('td', { class: 'num' }, num(i.failures)),
          h('td', { class: `num${i.successes && i.attacker ? ' warn' : ''}` }, num(i.successes)),
          h('td', { class: 'users-cell' }, i.topUsers.map((u) => `${u.user} (${u.count})`).join(', ') + (i.users > i.topUsers.length ? ` +${i.users - i.topUsers.length}` : '')),
          h('td', {}, i.block ? h('button', { type: 'button', class: 'btn btn--sm', title: i.block[fw], onclick: () => copy(i.block[$('#fw').value], 'Comando de bloqueio copiado.') }, 'Copiar bloqueio') : null),
        ),
      ),
    ),
  );
}
function renderUsers() {
  fill(
    $('#users'),
    h('thead', {}, h('tr', {}, h('th', {}, 'Usuário'), h('th', { class: 'num' }, 'Falhas'), h('th', { class: 'num' }, 'Sucessos'), h('th', { class: 'num' }, 'IPs'))),
    h('tbody', {}, result.users.slice(0, 100).map((u) => h('tr', {}, h('td', {}, h('span', { class: 'mono' }, u.user), u.invalid && !u.successes ? h('small', { class: 'kind' }, 'não existe') : null), h('td', { class: 'num' }, num(u.failures)), h('td', { class: 'num' }, num(u.successes)), h('td', { class: 'num' }, num(u.ips))))),
  );
}
function renderSuccesses() {
  const flagged = new Set(result.alerts.filter((a) => a.id === 'sucesso-apos-falhas').map((a) => `${a.ip}|${a.user}|${a.time}`));
  const rows = result.successes.slice(-300).reverse();
  if (!rows.length) return fill($('#successes'), h('tbody', {}, h('tr', {}, h('td', { class: 'empty' }, 'Nenhum login bem-sucedido no período.'))));
  fill(
    $('#successes'),
    h('thead', {}, h('tr', {}, h('th', {}, 'Quando'), h('th', {}, 'Usuário'), h('th', {}, 'De'), h('th', {}, 'Como'), h('th', {}, 'Máquina'))),
    h('tbody', {}, rows.map((x) => h('tr', { class: flagged.has(`${x.ip}|${x.user}|${x.time}`) ? 'is-flagged' : '' }, h('td', { class: 'mono nowrap' }, when(x.time)), h('td', {}, x.user), h('td', { class: 'mono' }, x.ip ?? 'local'), h('td', {}, x.method ?? ''), h('td', {}, x.host ?? '')))),
  );
}

// ───────────────────────────────────────── exportar
function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function copy(text, msg) {
  try {
    await navigator.clipboard.writeText(text);
    toast(msg);
  } catch {
    toast('Não deu para copiar; selecione o texto manualmente.');
  }
}
$('#exp-md').addEventListener('click', () => download('analise-logs.md', toMarkdown(result), 'text/markdown;charset=utf-8'));
$('#exp-csv').addEventListener('click', () => download('ips.csv', ipsToCsv(result), 'text/csv;charset=utf-8'));
$('#exp-json').addEventListener('click', () => download('analise-logs.json', JSON.stringify(result, null, 2), 'application/json'));
$('#exp-block').addEventListener('click', () => {
  const text = blocklist(result, $('#fw').value);
  text ? copy(text, `${text.split('\n').length} comando(s) copiados.`) : toast('Nenhum IP público marcado como atacante.');
});
$('#fw').addEventListener('change', () => result && (renderIps(), renderAlerts()));

// ───────────────────────────────────────── entrada
$('#files').addEventListener('change', (e) => run([...e.target.files]));
const drop = $('#drop');
for (const ev of ['dragenter', 'dragover']) drop.addEventListener(ev, (e) => (e.preventDefault(), drop.classList.add('is-over')));
for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, () => drop.classList.remove('is-over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  run([...e.dataTransfer.files]);
});
$$('[data-example]').forEach((b) =>
  b.addEventListener('click', async () => {
    const name = b.dataset.example;
    try {
      const res = await fetch(`${import.meta.env?.BASE_URL ?? '/'}exemplos/${name}`);
      if (!res.ok) throw new Error(`Exemplo indisponível (${res.status}).`);
      const text = await res.text();
      run([new File([text], name, { type: 'text/plain' })]);
    } catch (err) {
      toast(err.message);
    }
  }),
);
$('#paste-go').addEventListener('click', () => {
  const text = $('#paste').value;
  if (!text.trim()) return toast('Cole algumas linhas primeiro.');
  run([new File([text], 'texto colado', { type: 'text/plain' })]);
});
// mudar um ajuste reanalisa os mesmos arquivos
$$('.opts input').forEach((i) => i.addEventListener('change', () => lastFiles && run(lastFiles)));
