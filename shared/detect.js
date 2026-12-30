// Detecção: a partir dos registros de autenticação, monta o resumo, a linha do tempo, os
// rankings de IPs e usuários e os alertas (força bruta, spraying, sucesso depois de falhas…).
import { classify } from './scope.js';

export const DEFAULTS = {
  bruteForce: 10, // falhas de um IP dentro da janela
  windowMin: 10,
  spraying: 5, // usuários diferentes tentados pelo mesmo IP
  distributed: 5, // IPs diferentes atacando o mesmo usuário
  successAfter: 5, // falhas do mesmo IP antes de um login que deu certo
  successWindowMin: 60,
  workHours: [7, 20], // logins bem-sucedidos fora disso (ou no fim de semana) são apontados
};
export const SEVERITY_ORDER = { critico: 0, alto: 1, medio: 2, info: 3 };

const ipKind = (ip) => {
  if (!ip) return null;
  try {
    return classify(ip).kind;
  } catch {
    return null;
  }
};
const fmt = (t) => new Date(t).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'medium' });
const isFailure = (k) => k === 'falha' || k === 'usuario-invalido';

/** Maior número de falhas dentro de qualquer janela de `windowMs` (lista ordenada). */
function peak(times, windowMs) {
  let best = 0;
  let bestStart = times[0];
  let j = 0;
  for (let i = 0; i < times.length; i++) {
    while (times[i] - times[j] > windowMs) j++;
    if (i - j + 1 > best) {
      best = i - j + 1;
      bestStart = times[j];
    }
  }
  return { count: best, start: bestStart };
}

/** Comandos para bloquear um IP (Linux e Windows). */
export function blockCommands(ip) {
  return {
    ufw: `sudo ufw deny from ${ip}`,
    iptables: `sudo iptables -I INPUT -s ${ip} -j DROP`,
    windows: `New-NetFirewallRule -DisplayName "Bloqueio ${ip}" -Direction Inbound -RemoteAddress ${ip} -Action Block`,
  };
}

export function analyze(records, options = {}) {
  const o = { ...DEFAULTS, ...options };
  // O sshd escreve "Invalid user X from IP port P" ao conectar e "Failed password for invalid
  // user X from IP port P" a cada tentativa: a primeira só conta se não vier a segunda
  // (conexões que caem antes de tentar a senha).
  const failedConn = new Set(records.filter((r) => r.kind === 'falha' && r.invalidUser && r.port).map((r) => `${r.ip}|${r.port}`));
  const recs = records.filter((r) => !(r.kind === 'usuario-invalido' && r.port && failedConn.has(`${r.ip}|${r.port}`))).sort((a, b) => a.time - b.time);
  const ips = new Map();
  const users = new Map();
  const ipEntry = (ip) => {
    if (!ips.has(ip)) ips.set(ip, { ip, kind: ipKind(ip), failures: 0, invalid: 0, successes: 0, users: new Map(), failTimes: [], first: null, last: null });
    return ips.get(ip);
  };
  const userEntry = (u) => {
    if (!users.has(u)) users.set(u, { user: u, failures: 0, successes: 0, invalid: false, ips: new Set(), successIps: new Set() });
    return users.get(u);
  };
  const totals = { falhas: 0, sucessos: 0, usuariosInvalidos: 0, sudo: 0, sudoFalhas: 0, su: 0, suFalhas: 0, bloqueios: 0, privilegios: 0 };
  const successes = [];
  const sudo = [];
  const alerts = [];
  const add = (a) => alerts.push(a);

  for (const r of recs) {
    const n = r.count ?? 1;
    if (isFailure(r.kind)) {
      totals.falhas += n;
      if (r.kind === 'usuario-invalido' || r.invalidUser) totals.usuariosInvalidos += n;
      if (r.ip) {
        const e = ipEntry(r.ip);
        e.failures += n;
        if (r.kind === 'usuario-invalido' || r.invalidUser) e.invalid += n;
        e.users.set(r.user, (e.users.get(r.user) ?? 0) + n);
        for (let k = 0; k < n; k++) e.failTimes.push(r.time);
        e.first ??= r.time;
        e.last = r.time;
      }
      const u = userEntry(r.user);
      u.failures += n;
      if (r.kind === 'usuario-invalido' || r.invalidUser) u.invalid = true;
      if (r.ip) u.ips.add(r.ip);
    } else if (r.kind === 'sucesso') {
      totals.sucessos += n;
      successes.push(r);
      if (r.ip) {
        const e = ipEntry(r.ip);
        e.successes += n;
        e.first ??= r.time;
        e.last = r.time;
      }
      const u = userEntry(r.user);
      u.successes += n;
      if (r.ip) u.successIps.add(r.ip);
    } else if (r.kind === 'sudo') {
      totals.sudo += n;
      sudo.push(r);
    } else if (r.kind === 'sudo-falha') totals.sudoFalhas += n;
    else if (r.kind === 'su') totals.su += n;
    else if (r.kind === 'su-falha') totals.suFalhas += n;
    else if (r.kind === 'bloqueio') totals.bloqueios += n;
    else if (r.kind === 'privilegio') totals.privilegios += n;
  }

  // ── por IP: força bruta e spraying
  const windowMs = o.windowMin * 60_000;
  for (const e of ips.values()) {
    if (e.failTimes.length >= o.bruteForce) {
      const p = peak(e.failTimes, windowMs);
      if (p.count >= o.bruteForce) {
        add({ id: 'forca-bruta', severity: 'alto', ip: e.ip, time: p.start, count: e.failures, title: `Força bruta de ${e.ip}`, detail: `${p.count} falhas em ${o.windowMin} min (pico a partir de ${fmt(p.start)}); ${e.failures} no total contra ${e.users.size} usuário(s).` });
      }
    }
    if (e.users.size >= o.spraying) {
      const top = [...e.users.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([u]) => u);
      const list = `${top.join(', ')}${e.users.size > top.length ? '…' : ''}`;
      const realUsers = [...e.users.keys()].filter((u) => !users.get(u)?.invalid);
      // Se quase todos os nomes nem existem, é um robô varrendo nomes comuns; se acerta contas
      // reais, é spraying (poucas senhas em muitas contas), bem mais perigoso.
      if (realUsers.length >= 2) add({ id: 'spraying', severity: 'alto', ip: e.ip, time: e.first, count: e.users.size, title: `Password spraying de ${e.ip}`, detail: `Testou ${e.users.size} contas, ${realUsers.length} delas existentes (${realUsers.slice(0, 5).join(', ')}): poucas senhas em muitas contas para fugir do bloqueio por conta. Tentadas: ${list}${list.endsWith('…') ? '' : '.'}` });
      else add({ id: 'varredura-usuarios', severity: 'medio', ip: e.ip, time: e.first, count: e.users.size, title: `${e.ip} varreu ${e.users.size} nomes de usuário`, detail: `A maioria nem existe (${list}) — robô testando nomes comuns. Não chegou a contas reais, mas vale bloquear.` });
    }
  }

  // ── por usuário: ataque distribuído
  for (const u of users.values()) {
    if (u.ips.size >= o.distributed && u.failures >= o.distributed * 2) add({ id: 'distribuido', severity: u.successes ? 'alto' : 'medio', user: u.user, count: u.ips.size, title: `"${u.user}" atacado de ${u.ips.size} IPs`, detail: `${u.failures} falhas vindas de ${u.ips.size} endereços diferentes — ataque distribuído (botnet), que passa por baixo do limite por IP.${u.successes ? ' A conta teve login bem-sucedido no período.' : ''}` });
  }

  // ── sucesso depois de falhas (o mais grave: pode ser a senha descoberta)
  const successWindow = o.successWindowMin * 60_000;
  const flagged = new Set();
  for (const s of successes) {
    if (!s.ip) continue;
    const e = ips.get(s.ip);
    const before = e.failTimes.filter((t) => t <= s.time && t >= s.time - successWindow).length;
    if (before >= o.successAfter && !flagged.has(`${s.ip}|${s.user}`)) {
      flagged.add(`${s.ip}|${s.user}`);
      add({ id: 'sucesso-apos-falhas', severity: 'critico', ip: s.ip, user: s.user, time: s.time, count: before, title: `Login de "${s.user}" depois de ${before} falhas de ${s.ip}`, detail: `Em ${fmt(s.time)}, ${s.method ? `por ${s.method}, ` : ''}o mesmo endereço que vinha errando a senha conseguiu entrar. Trate como possível invasão: troque a senha, veja o que foi feito na conta e bloqueie o IP.` });
    }
  }

  // ── logins sensíveis
  for (const s of successes) {
    const pub = ipKind(s.ip) === 'publico';
    if (s.source === 'linux' && s.user === 'root') add({ id: 'root', severity: pub ? 'alto' : 'medio', ip: s.ip, user: 'root', time: s.time, title: `Login direto como root${s.ip ? ` de ${s.ip}` : ''}`, detail: `Em ${fmt(s.time)}, por ${s.method}. O recomendado é PermitRootLogin no no sshd_config e usar sudo.` });
    if (s.source === 'linux' && s.method === 'password' && pub) add({ id: 'senha-publica', severity: 'medio', ip: s.ip, user: s.user, time: s.time, title: `"${s.user}" entrou por senha de um IP público`, detail: `${s.ip} em ${fmt(s.time)}. Com chave (PasswordAuthentication no), força bruta deixa de funcionar.` });
    if (s.source === 'windows' && s.logonType === 10 && pub) add({ id: 'rdp-publico', severity: /^(administrador|administrator|admin)$/i.test(s.user) ? 'alto' : 'medio', ip: s.ip, user: s.user, time: s.time, title: `Área de Trabalho Remota de IP público: ${s.user}`, detail: `${s.ip} em ${fmt(s.time)}. RDP aberto para a internet é a porta de entrada mais comum de ransomware; use VPN.` });
    const d = new Date(s.time);
    const outOfHours = d.getHours() < o.workHours[0] || d.getHours() >= o.workHours[1] || [0, 6].includes(d.getDay());
    if (outOfHours && s.user !== 'root') add({ id: 'fora-do-horario', severity: 'info', ip: s.ip, user: s.user, time: s.time, title: `Login fora do horário: ${s.user}`, detail: `${fmt(s.time)}${s.ip ? ` de ${s.ip}` : ''}${[0, 6].includes(d.getDay()) ? ' (fim de semana)' : ''}. Confira se foi a própria pessoa.` });
  }
  if (totals.sudoFalhas) {
    const byUser = new Map();
    for (const r of recs.filter((x) => x.kind === 'sudo-falha')) byUser.set(r.user, (byUser.get(r.user) ?? 0) + (r.count ?? 1));
    for (const [u, n] of byUser) add({ id: 'sudo-falha', severity: n >= 3 ? 'medio' : 'info', user: u, count: n, title: `${n} senha(s) erradas no sudo por ${u}`, detail: 'Pode ser só esquecimento — ou alguém com acesso a essa conta tentando virar administrador.' });
  }
  if (totals.suFalhas) add({ id: 'su-falha', severity: 'medio', count: totals.suFalhas, title: `${totals.suFalhas} tentativa(s) de su que falharam`, detail: 'Tentativas de trocar de usuário (geralmente para root) com a senha errada.' });
  if (totals.bloqueios) {
    const locked = [...new Set(recs.filter((x) => x.kind === 'bloqueio').map((x) => x.user))];
    add({ id: 'bloqueio', severity: 'medio', count: totals.bloqueios, title: `${totals.bloqueios} bloqueio(s) de conta no Windows`, detail: `Contas bloqueadas por excesso de senhas erradas: ${locked.join(', ')}.` });
  }
  const invalidUsers = [...users.values()].filter((u) => u.invalid).sort((a, b) => b.failures - a.failures);
  if (invalidUsers.length) add({ id: 'usuarios-inexistentes', severity: 'info', count: invalidUsers.length, title: `${invalidUsers.length} nome(s) de usuário que não existem`, detail: `Os mais tentados: ${invalidUsers.slice(0, 8).map((u) => `${u.user} (${u.failures})`).join(', ')}. É o dicionário que os robôs varrem na internet.` });

  alerts.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || (b.count ?? 0) - (a.count ?? 0) || (a.time ?? 0) - (b.time ?? 0));

  // ── linha do tempo (por hora até 3 dias; depois, por dia)
  const first = recs[0]?.time ?? null;
  const last = recs.at(-1)?.time ?? null;
  const span = first !== null ? last - first : 0;
  const unit = span <= 3 * 86_400_000 ? 'hora' : 'dia';
  const bucketOf = (t) => {
    const d = new Date(t);
    if (unit === 'hora') d.setMinutes(0, 0, 0);
    else d.setHours(0, 0, 0, 0);
    return d.getTime();
  };
  const buckets = new Map();
  if (first !== null) {
    const step = unit === 'hora' ? 3_600_000 : 86_400_000;
    for (let t = bucketOf(first); t <= bucketOf(last); t = unit === 'hora' ? t + step : new Date(new Date(t).setDate(new Date(t).getDate() + 1)).getTime()) buckets.set(t, { t, falhas: 0, sucessos: 0 });
  }
  for (const r of recs) {
    const b = buckets.get(bucketOf(r.time));
    if (!b) continue;
    if (isFailure(r.kind)) b.falhas += r.count ?? 1;
    else if (r.kind === 'sucesso') b.sucessos += r.count ?? 1;
  }

  const ATTACK_IDS = ['forca-bruta', 'spraying', 'varredura-usuarios', 'sucesso-apos-falhas'];
  const attackers = new Set(alerts.filter((a) => a.ip && ATTACK_IDS.includes(a.id)).map((a) => a.ip));
  const ipList = [...ips.values()]
    .map((e) => ({ ip: e.ip, kind: e.kind, failures: e.failures, invalid: e.invalid, successes: e.successes, users: e.users.size, topUsers: [...e.users.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([u, n]) => ({ user: u, count: n })), first: e.first, last: e.last, attacker: attackers.has(e.ip), block: attackers.has(e.ip) && e.kind === 'publico' ? blockCommands(e.ip) : null }))
    .sort((a, b) => b.failures - a.failures || b.successes - a.successes);
  const userList = [...users.values()].map((u) => ({ user: u.user, failures: u.failures, successes: u.successes, invalid: u.invalid, ips: u.ips.size })).sort((a, b) => b.failures - a.failures);

  return {
    period: { first, last },
    totals,
    alerts,
    timeline: { unit, points: [...buckets.values()] },
    ips: ipList,
    users: userList,
    successes: successes.map((s) => ({ time: s.time, user: s.user, ip: s.ip, method: s.method, source: s.source, host: s.host })),
    sudo: sudo.slice(-200).map((s) => ({ time: s.time, user: s.user, target: s.target, command: s.command })),
    options: o,
    worst: alerts[0]?.severity ?? null,
  };
}
