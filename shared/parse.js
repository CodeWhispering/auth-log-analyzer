// Leitura dos logs: transforma cada linha (Linux) ou evento (Windows) num registro comum.
//   { time: ms, kind, user, ip, port?, method?, invalidUser?, count, host?, source, line }
// kind: 'falha' | 'sucesso' | 'usuario-invalido' | 'sudo' | 'sudo-falha' | 'su' | 'su-falha' | 'bloqueio' | 'privilegio'

const MONTHS = { jan: 0, feb: 1, fev: 1, mar: 2, apr: 3, abr: 3, may: 4, mai: 4, jun: 5, jul: 6, aug: 7, ago: 7, sep: 8, set: 8, oct: 9, out: 9, nov: 10, dec: 11, dez: 11 };

/**
 * Lê o carimbo de data de uma linha de syslog. O formato clássico ("Dec 10 03:14:15") não tem
 * ano: usa o informado e, se o mês voltar (dezembro → janeiro), passa para o ano seguinte.
 */
export function createClock(year = null, now = Date.now()) {
  // sem ano informado: o ano atual — ou o anterior, se a primeira data cair no futuro
  const auto = year === null || year === undefined;
  let current = auto ? new Date(now).getFullYear() : year;
  let lastMonth = null;
  return (line) => {
    let m = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$/.exec(line);
    if (m) {
      const t = Date.parse(m[1].replace(' ', 'T'));
      if (!Number.isNaN(t)) return { time: t, host: m[2], rest: m[3] };
    }
    m = /^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$/.exec(line);
    if (!m) return null;
    const month = MONTHS[m[1].toLowerCase()];
    if (month === undefined) return null;
    if (lastMonth === null && auto && new Date(current, month, Number(m[2])).getTime() > now + 86_400_000) current -= 1;
    if (lastMonth !== null && month < lastMonth - 6) current += 1; // virou o ano
    lastMonth = month;
    // sem fuso no log: horário local de quem analisa (o mesmo do servidor, na maioria dos casos)
    return { time: new Date(current, month, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5])).getTime(), host: m[6], rest: m[7] };
  };
}

const SSH_RULES = [
  [/^Failed (password|publickey|keyboard-interactive\/pam|none) for (invalid user )?(.*?) from (\S+) port (\d+)/, (m) => ({ kind: 'falha', method: m[1], invalidUser: Boolean(m[2]), user: m[3], ip: m[4], port: Number(m[5]) })],
  [/^Accepted (password|publickey|keyboard-interactive\/pam|gssapi-with-mic|hostbased) for (\S+) from (\S+) port (\d+)/, (m) => ({ kind: 'sucesso', method: m[1], user: m[2], ip: m[3], port: Number(m[4]) })],
  [/^Invalid user (.*?) from (\S+)(?: port (\d+))?\s*$/, (m) => ({ kind: 'usuario-invalido', user: m[1] || '(vazio)', ip: m[2], port: m[3] ? Number(m[3]) : null })],
];

/** Interpreta uma linha de auth.log / secure / journalctl. Devolve uma lista (uma linha pode valer N eventos). */
export function parseSyslogLine(line, clock) {
  const head = clock(line);
  if (!head) return [];
  let { rest } = head;
  const proc = /^([\w./-]+)(?:\[\d+\])?:\s*(.*)$/.exec(rest);
  if (!proc) return [];
  const program = proc[1].split('/').pop();
  rest = proc[2];
  let count = 1;
  const repeated = /^message repeated (\d+) times: \[\s*(.*?)\s*\]$/.exec(rest);
  if (repeated) {
    count = Number(repeated[1]);
    rest = repeated[2];
  }
  const base = { time: head.time, host: head.host, source: 'linux', line, count };
  if (program === 'sshd') {
    for (const [re, build] of SSH_RULES) {
      const m = re.exec(rest);
      if (m) return [{ ...base, ...build(m) }];
    }
    return [];
  }
  if (program === 'sudo') {
    let m = /^\s*(\S+) : (?:(\d+) incorrect password attempts? ; )?TTY=(\S+) ; PWD=(.*?) ; USER=(\S+) ; COMMAND=(.*)$/.exec(rest);
    if (m) {
      if (m[2]) return [{ ...base, kind: 'sudo-falha', user: m[1], target: m[5], count: Number(m[2]), command: m[6] }];
      return [{ ...base, kind: 'sudo', user: m[1], target: m[5], command: m[6], tty: m[3] }];
    }
    m = /pam_unix\(sudo:auth\): authentication failure;.*\buser=(\S+)/.exec(rest);
    if (m) return []; // a falha é contada pela linha "incorrect password attempts" (evita contar duas vezes)
    return [];
  }
  if (program === 'su') {
    let m = /^\(to (\S+)\) (\S+) on (\S+)/.exec(rest);
    if (m) return [{ ...base, kind: 'su', user: m[2], target: m[1] }];
    m = /^FAILED SU \(to (\S+)\) (\S+) on (\S+)/.exec(rest);
    if (m) return [{ ...base, kind: 'su-falha', user: m[2], target: m[1] }];
  }
  return [];
}

// ───────────────────────────────────────── Windows (XML do wevtutil / Get-WinEvent .ToXml())
export const WIN_FAILURE_REASONS = {
  '0xc000006a': 'senha errada',
  '0xc0000064': 'usuário não existe',
  '0xc0000234': 'conta bloqueada',
  '0xc0000072': 'conta desativada',
  '0xc000006f': 'fora do horário permitido',
  '0xc0000070': 'estação não permitida',
  '0xc0000071': 'senha vencida',
  '0xc0000193': 'conta vencida',
  '0xc0000224': 'precisa trocar a senha',
  '0xc000015b': 'tipo de logon não permitido',
};
export const LOGON_TYPES = { 2: 'no teclado', 3: 'pela rede', 4: 'tarefa agendada', 5: 'serviço', 7: 'desbloqueio da tela', 8: 'rede (senha em texto)', 9: 'credenciais novas', 10: 'Área de Trabalho Remota', 11: 'credencial guardada' };

const xmlData = (xml, name) => {
  const m = new RegExp(`<Data Name=['"]${name}['"]\\s*>([^<]*)</Data>`).exec(xml) ?? new RegExp(`<Data Name=['"]${name}['"]\\s*/>`).exec(xml);
  return m && m[1] !== undefined ? decodeXml(m[1]).trim() : '';
};
const decodeXml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
const clean = (v) => (!v || v === '-' ? null : v);

/** Um <Event> do Windows → registros. */
export function parseWindowsEvent(xml) {
  const id = Number(/<EventID[^>]*>(\d+)<\/EventID>/.exec(xml)?.[1]);
  const when = /<TimeCreated SystemTime=['"]([^'"]+)['"]/.exec(xml)?.[1];
  const time = when ? Date.parse(when) : NaN;
  if (!id || Number.isNaN(time)) return [];
  const host = /<Computer>([^<]*)<\/Computer>/.exec(xml)?.[1] ?? null;
  const user = clean(xmlData(xml, 'TargetUserName'));
  const domain = clean(xmlData(xml, 'TargetDomainName'));
  const ip = clean(xmlData(xml, 'IpAddress'));
  const logonType = Number(xmlData(xml, 'LogonType')) || null;
  const base = { time, host, source: 'windows', eventId: id, line: xml.replace(/\s+/g, ' ').slice(0, 400), count: 1 };
  switch (id) {
    case 4624: {
      // logons de sistema (SYSTEM, contas de máquina terminadas em $) e serviços não interessam
      if (!user || /\$$/.test(user) || ['SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'ANONYMOUS LOGON', 'DWM-1', 'UMFD-0', 'UMFD-1'].includes(user.toUpperCase()) || [5, 0].includes(logonType)) return [];
      return [{ ...base, kind: 'sucesso', user, domain, ip, logonType, method: LOGON_TYPES[logonType] ?? `tipo ${logonType}` }];
    }
    case 4625: {
      const status = (xmlData(xml, 'SubStatus') || xmlData(xml, 'Status')).toLowerCase();
      const reason = WIN_FAILURE_REASONS[status] ?? (status ? `código ${status}` : null);
      return [{ ...base, kind: status === '0xc0000064' ? 'usuario-invalido' : 'falha', user: user ?? '(vazio)', domain, ip, logonType, method: LOGON_TYPES[logonType] ?? null, reason, invalidUser: status === '0xc0000064' }];
    }
    case 4740:
      return [{ ...base, kind: 'bloqueio', user, ip: null, caller: clean(xmlData(xml, 'TargetDomainName')) }];
    case 4672: {
      const subject = clean(xmlData(xml, 'SubjectUserName'));
      if (!subject || /\$$/.test(subject) || subject.toUpperCase() === 'SYSTEM') return [];
      return [{ ...base, kind: 'privilegio', user: subject }];
    }
    default:
      return [];
  }
}

/** Detecta o formato pelo começo do conteúdo. */
export function detectFormat(sample) {
  if (/<Event[\s>]/.test(sample) && /<EventID/.test(sample)) return 'windows-xml';
  if (/^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})/m.test(sample)) return 'syslog';
  return null;
}

/**
 * Lê o log em pedaços (texto). `push(chunk)` aceita qualquer corte; `end()` processa o resto.
 * Funciona igual no navegador (File.stream) e no Node (fs.createReadStream).
 */
export function createParser({ year, onRecords }) {
  let format = null;
  let buffer = '';
  let clock = createClock(year);
  const stats = { lines: 0, recognized: 0, format: null };
  const flushSyslog = (final) => {
    const parts = buffer.split(/\r?\n/);
    buffer = final ? '' : parts.pop();
    const out = [];
    for (const line of parts) {
      if (!line) continue;
      stats.lines += 1;
      const recs = parseSyslogLine(line, clock);
      if (recs.length) stats.recognized += 1;
      out.push(...recs);
    }
    if (out.length) onRecords(out);
  };
  const flushXml = (final) => {
    const out = [];
    let idx;
    while ((idx = buffer.indexOf('</Event>')) >= 0) {
      // a abertura é <Event ...> ou <Event> (não <EventID>/<EventData>)
      const open = /<Event[\s>]/.exec(buffer);
      const start = open && open.index < idx ? open.index : 0;
      const xml = buffer.slice(start, idx + 8);
      buffer = buffer.slice(idx + 8);
      stats.lines += 1;
      const recs = parseWindowsEvent(xml);
      if (recs.length) stats.recognized += 1;
      out.push(...recs);
    }
    if (final) buffer = '';
    if (out.length) onRecords(out);
  };
  return {
    stats,
    push(chunk) {
      buffer += chunk;
      if (!format) {
        if (buffer.length < 512 && !/\n[\s\S]*\n/.test(buffer)) return;
        format = detectFormat(buffer.slice(0, 4096));
        stats.format = format;
        if (!format) throw new Error('Formato não reconhecido. Use o auth.log/secure do Linux, a saída do journalctl ou o XML de eventos do Windows (wevtutil … /f:xml).');
      }
      if (format === 'syslog') flushSyslog(false);
      else flushXml(false);
    },
    end() {
      if (!format && buffer.trim()) {
        format = detectFormat(buffer);
        stats.format = format;
        if (!format) throw new Error('Formato não reconhecido. Use o auth.log/secure do Linux, a saída do journalctl ou o XML de eventos do Windows (wevtutil … /f:xml).');
      }
      if (format === 'syslog') flushSyslog(true);
      else if (format) flushXml(true);
      return stats;
    },
    /** Arquivos diferentes (auth.log, auth.log.1…) reiniciam a virada de ano. */
    resetClock(y = year) {
      clock = createClock(y);
    },
  };
}
