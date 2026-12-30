// Exportações: relatório em texto/Markdown, CSV dos IPs e lista de bloqueio.
export const SEVERITY_LABEL = { critico: 'Crítico', alto: 'Alto', medio: 'Médio', info: 'Informativo' };
const fmt = (t) => (t ? new Date(t).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'medium' }) : '—');

export function toMarkdown(r) {
  const out = ['# Análise de logs de autenticação', '', `Período: ${fmt(r.period.first)} a ${fmt(r.period.last)}`, `Arquivos: ${r.files.map((f) => f.name).join(', ')}`, '', '## Resumo', ''];
  const t = r.totals;
  out.push(`- Falhas de login: ${t.falhas} (${t.usuariosInvalidos} com usuário inexistente)`, `- Logins bem-sucedidos: ${t.sucessos}`, `- IPs diferentes: ${r.ips.length}`);
  if (t.sudo || t.sudoFalhas) out.push(`- sudo: ${t.sudo} comando(s), ${t.sudoFalhas} senha(s) errada(s)`);
  if (t.bloqueios) out.push(`- Contas bloqueadas (Windows): ${t.bloqueios}`);
  out.push('', '## Alertas', '');
  if (!r.alerts.length) out.push('Nenhum alerta.');
  for (const a of r.alerts) out.push(`- **[${SEVERITY_LABEL[a.severity]}] ${a.title}** — ${a.detail}`);
  const block = r.ips.filter((i) => i.block);
  if (block.length) {
    out.push('', '## Bloqueio sugerido', '', '```sh', ...block.map((i) => i.block.ufw), '```');
  }
  out.push('', '## IPs com mais falhas', '', '| IP | Tipo | Falhas | Sucessos | Usuários |', '|---|---|---:|---:|---:|');
  for (const i of r.ips.slice(0, 20)) out.push(`| ${i.ip} | ${i.kind ?? '—'} | ${i.failures} | ${i.successes} | ${i.users} |`);
  return `${out.join('\n')}\n`;
}

const csvCell = (v) => {
  const s = String(v ?? '');
  return /[",;\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
export function ipsToCsv(r) {
  const rows = [['ip', 'tipo', 'falhas', 'usuarios_inexistentes', 'sucessos', 'usuarios_tentados', 'primeiro', 'ultimo', 'atacante']];
  for (const i of r.ips) rows.push([i.ip, i.kind ?? '', i.failures, i.invalid, i.successes, i.users, i.first ? new Date(i.first).toISOString() : '', i.last ? new Date(i.last).toISOString() : '', i.attacker ? 'sim' : 'nao']);
  return `${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;
}

export function blocklist(r, kind = 'ufw') {
  return r.ips.filter((i) => i.block).map((i) => i.block[kind]).join('\n');
}
