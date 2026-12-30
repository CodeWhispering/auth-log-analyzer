#!/usr/bin/env node
// Analisador de logs de autenticação — linha de comando.
//   analisar-logs /var/log/auth.log*          (aceita .gz)
//   journalctl -u ssh --no-pager | analisar-logs -
//   analisar-logs seguranca.xml --json > relatorio.json
// Sai com código 1 quando há alerta crítico ou alto (útil em cron/CI).
import { createReadStream, statSync } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { parseArgs } from 'node:util';
import { createParser } from '../shared/parse.js';
import { analyze } from '../shared/detect.js';
import { toMarkdown, blocklist, SEVERITY_LABEL } from '../src/report.js';

const HELP = `Uso: analisar-logs [opções] <arquivo…|->

Lê auth.log/secure do Linux (sshd, sudo, su), saída do journalctl ou o XML de eventos
do Windows (wevtutil qe Security /f:xml) e aponta ataques e logins suspeitos.

Opções:
  --ano <AAAA>        ano das datas do syslog (padrão: automático)
  --limite <n>        falhas de um IP para contar força bruta (padrão 10)
  --janela <min>      janela da força bruta em minutos (padrão 10)
  --spraying <n>      usuários diferentes por IP para spraying (padrão 5)
  --apos <n>          falhas antes de um sucesso para alerta crítico (padrão 5)
  --bloqueio <tipo>   imprime só os comandos de bloqueio: ufw, iptables ou windows
  --markdown          relatório em Markdown
  --json              resultado completo em JSON
  -h, --help          esta ajuda

Código de saída: 0 sem alertas graves · 1 com alerta crítico/alto · 2 erro de uso/leitura.`;

let args;
try {
  args = parseArgs({
    allowPositionals: true,
    options: {
      ano: { type: 'string' },
      limite: { type: 'string' },
      janela: { type: 'string' },
      spraying: { type: 'string' },
      apos: { type: 'string' },
      bloqueio: { type: 'string' },
      markdown: { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
} catch (err) {
  console.error(`${err.message}\n\n${HELP}`);
  process.exit(2);
}
const { values: o, positionals: files } = args;
if (o.help || !files.length) {
  console.log(HELP);
  process.exit(o.help ? 0 : 2);
}
const int = (v, name, min = 1) => {
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min) {
    console.error(`--${name} precisa ser um número inteiro ≥ ${min}.`);
    process.exit(2);
  }
  return n;
};
if (o.bloqueio && !['ufw', 'iptables', 'windows'].includes(o.bloqueio)) {
  console.error('--bloqueio aceita ufw, iptables ou windows.');
  process.exit(2);
}
const options = Object.fromEntries(
  Object.entries({ year: int(o.ano, 'ano', 1970), bruteForce: int(o.limite, 'limite', 2), windowMin: int(o.janela, 'janela'), spraying: int(o.spraying, 'spraying', 2), successAfter: int(o.apos, 'apos') }).filter(([, v]) => v !== undefined),
);

const records = [];
const perFile = [];
for (const file of files) {
  const parser = createParser({ year: options.year ?? null, onRecords: (r) => records.push(...r) });
  try {
    if (file !== '-') statSync(file);
    let stream = file === '-' ? process.stdin : createReadStream(file);
    if (/\.gz$/i.test(file)) stream = stream.pipe(createGunzip());
    stream.setEncoding('utf8');
    for await (const chunk of stream) parser.push(chunk);
    perFile.push({ name: file, ...parser.end() });
  } catch (err) {
    const msg = err.code === 'ENOENT' ? 'arquivo não encontrado' : err.code === 'EACCES' ? 'sem permissão (tente com sudo)' : err.message;
    console.error(`${file}: ${msg}`);
    perFile.push({ name: file, error: msg });
  }
}
if (perFile.every((f) => f.error)) process.exit(2);

const r = { ...analyze(records, options), files: perFile, records: records.length };
const grave = r.alerts.some((a) => a.severity === 'critico' || a.severity === 'alto');

if (o.json) console.log(JSON.stringify(r, null, 2));
else if (o.markdown) process.stdout.write(toMarkdown(r));
else if (o.bloqueio) {
  const text = blocklist(r, o.bloqueio);
  if (text) console.log(text);
} else {
  const tty = process.stdout.isTTY && !process.env.NO_COLOR;
  const c = (code, t) => (tty ? `\x1b[${code}m${t}\x1b[0m` : t);
  const SEV_COLOR = { critico: '1;31', alto: '31', medio: '33', info: '2' };
  const when = (t) => (t ? new Date(t).toLocaleString('pt-BR') : '—');
  for (const f of perFile) if (!f.error) console.log(c('2', `${f.name}: ${f.recognized}/${f.lines} ${f.format === 'windows-xml' ? 'eventos' : 'linhas'} relevantes`));
  const t = r.totals;
  console.log(`\nPeríodo ${when(r.period.first)} → ${when(r.period.last)}`);
  console.log(`Falhas ${t.falhas} (${t.usuariosInvalidos} usuário inexistente) · Sucessos ${t.sucessos} · IPs ${r.ips.length}${t.sudoFalhas ? ` · sudo com senha errada ${t.sudoFalhas}` : ''}${t.bloqueios ? ` · contas bloqueadas ${t.bloqueios}` : ''}\n`);
  if (!r.alerts.length) console.log('Nenhum alerta.');
  for (const a of r.alerts) console.log(`${c(SEV_COLOR[a.severity], `[${SEVERITY_LABEL[a.severity]}]`.padEnd(14))} ${c('1', a.title)}\n${' '.repeat(15)}${a.detail}`);
  const top = r.ips.filter((i) => i.failures).slice(0, 10);
  if (top.length) {
    console.log(`\n${c('1', 'IPs com mais falhas')}`);
    for (const i of top) console.log(`  ${i.ip.padEnd(40)} ${String(i.failures).padStart(6)} falhas  ${String(i.successes).padStart(3)} sucessos  ${i.users} usuário(s)${i.attacker ? c('31', '  atacante') : ''}`);
  }
  const block = blocklist(r, process.platform === 'win32' ? 'windows' : 'ufw');
  if (block) console.log(`\n${c('1', 'Para bloquear')} (confira antes):\n${block}`);
}
process.exit(grave ? 1 : 0);
