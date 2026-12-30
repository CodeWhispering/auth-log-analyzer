// Gera os logs de exemplo de public/exemplos (e usados nos testes). São SINTÉTICOS, feitos para
// mostrar o que o analisador detecta; os IPs são das faixas reservadas para documentação
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC 5737) e os nomes são fictícios.
//
//   auth.log            servidor Linux num dia comum: logins normais, robôs testando usuários,
//                       uma força bruta que acerta a senha, spraying, root, sudo com senha errada
//   seguranca-windows.xml  eventos 4624/4625/4740/4672 de um servidor Windows com RDP aberto
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const out = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public', 'exemplos');

// Gerador pseudoaleatório com semente: o arquivo sai igual toda vez
function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

const MONTH = 'Dec';
const DAY = 9;
const pad = (n) => String(n).padStart(2, '0');
const stamp = (h, m, s) => `${MONTH} ${String(DAY).padStart(2, ' ')} ${pad(h)}:${pad(m)}:${pad(s)}`;

export function makeAuthLog() {
  const r = rng(20261209);
  const lines = [];
  let pid = 4100;
  const sshd = (h, m, s, msg) => lines.push([h * 3600 + m * 60 + s, `${stamp(h, m, s)} srv-app01 sshd[${pid++}]: ${msg}`]);
  const at = (secs) => [Math.floor(secs / 3600), Math.floor((secs % 3600) / 60), secs % 60];

  // logins normais por chave da equipe (rede interna) durante o expediente
  for (const [h, m, user, ip] of [[8, 12, 'ana', '10.0.20.15'], [8, 47, 'deploy', '10.0.20.30'], [9, 3, 'marcos', '10.0.20.22'], [13, 30, 'ana', '10.0.20.15'], [17, 55, 'deploy', '10.0.20.30']]) {
    sshd(h, m, 5, `Accepted publickey for ${user} from ${ip} port ${50000 + Math.floor(r() * 9000)} ssh2: ED25519 SHA256:x${user}`);
  }
  // robôs da internet: usuários que não existem, poucas tentativas cada
  const bots = ['192.0.2.11', '192.0.2.47', '198.51.100.9', '198.51.100.140', '203.0.113.201'];
  const junk = ['admin', 'test', 'oracle', 'ubuntu', 'postgres', 'git', 'user', 'ftpuser', 'pi', 'guest'];
  for (let i = 0; i < 40; i++) {
    const t = Math.floor(r() * 86000);
    const ip = bots[Math.floor(r() * bots.length)];
    const user = junk[Math.floor(r() * junk.length)];
    const [h, m, s] = at(t);
    const port = 30000 + Math.floor(r() * 30000);
    sshd(h, m, s, `Invalid user ${user} from ${ip} port ${port}`);
    sshd(h, m, Math.min(59, s + 1), `Failed password for invalid user ${user} from ${ip} port ${port} ssh2`);
  }
  // força bruta contra "deploy" de 203.0.113.45 entre 02:10 e 02:31 — e a senha é descoberta
  let t = 2 * 3600 + 10 * 60;
  for (let i = 0; i < 64; i++) {
    t += 12 + Math.floor(r() * 10);
    const [h, m, s] = at(t);
    sshd(h, m, s, `Failed password for deploy from 203.0.113.45 port ${40000 + i} ssh2`);
  }
  {
    const [h, m, s] = at(t + 20);
    lines.push([t + 20, `${stamp(h, m, s)} srv-app01 sshd[${pid++}]: message repeated 3 times: [ Failed password for deploy from 203.0.113.45 port 40100 ssh2]`]);
    const [h2, m2, s2] = at(t + 45);
    sshd(h2, m2, s2, 'Accepted password for deploy from 203.0.113.45 port 40101 ssh2');
  }
  // password spraying de 198.51.100.77: poucas senhas em muitas contas, devagar
  const victims = ['ana', 'marcos', 'deploy', 'backup', 'financeiro', 'suporte', 'root'];
  t = 4 * 3600;
  for (let round = 0; round < 2; round++) {
    for (const v of victims) {
      t += 90 + Math.floor(r() * 60);
      const [h, m, s] = at(t);
      sshd(h, m, s, `Failed password for ${v === 'backup' || v === 'financeiro' || v === 'suporte' ? `invalid user ${v}` : v} from 198.51.100.77 port ${41000 + round * 10} ssh2`);
    }
  }
  // root entrando por senha de um IP público às 23h
  sshd(23, 18, 40, 'Accepted password for root from 192.0.2.150 port 55120 ssh2');
  // sudo: comandos normais e 3 senhas erradas
  const sudo = (h, m, s, msg) => lines.push([h * 3600 + m * 60 + s, `${stamp(h, m, s)} srv-app01 sudo: ${msg}`]);
  sudo(9, 10, 2, '     ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx');
  sudo(14, 2, 11, '  marcos : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/marcos ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow');
  sudo(17, 58, 30, '  deploy : TTY=pts/2 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl restart app');
  // ruído que o analisador deve ignorar
  sshd(11, 0, 0, 'Received disconnect from 10.0.20.15 port 51000:11: disconnected by user');
  lines.push([3 * 3600, `${stamp(3, 0, 0)} srv-app01 CRON[999]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)`]);
  return `${lines.sort((a, b) => a[0] - b[0]).map((x) => x[1]).join('\n')}\n`;
}

const winEvent = (id, iso, data) => `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>${id}</EventID><TimeCreated SystemTime='${iso}'/><Computer>SRV-ERP01.empresa.local</Computer></System><EventData>${Object.entries(data)
  .map(([k, v]) => `<Data Name='${k}'>${v}</Data>`)
  .join('')}</EventData></Event>`;

export function makeWindowsXml() {
  const r = rng(424242);
  const ev = [];
  const iso = (h, m, s) => `2026-12-09T${pad(h)}:${pad(m)}:${pad(s)}.000000000Z`;
  // logons normais da equipe (rede local e RDP interno)
  for (const [h, user, ip, type] of [[11, 'carla', '10.1.0.21', '3'], [12, 'joao', '10.1.0.34', '10'], [19, 'carla', '10.1.0.21', '3']]) ev.push(winEvent(4624, iso(h, 5, 0), { TargetUserName: user, TargetDomainName: 'EMPRESA', LogonType: type, IpAddress: ip }));
  // RDP aberto para a internet: força bruta em "administrador" e usuários inventados
  let t = 3 * 3600;
  for (let i = 0; i < 45; i++) {
    t += 8 + Math.floor(r() * 6);
    const user = i % 5 === 0 ? ['admin', 'user1', 'scanner', 'teste'][i % 4] : 'administrador';
    const status = user === 'administrador' ? '0xc000006a' : '0xc0000064';
    ev.push(winEvent(4625, iso(Math.floor(t / 3600), Math.floor((t % 3600) / 60), t % 60), { TargetUserName: user, TargetDomainName: 'SRV-ERP01', Status: '0xc000006d', SubStatus: status, LogonType: '10', IpAddress: '198.51.100.66' }));
  }
  ev.push(winEvent(4740, iso(3, 9, 30), { TargetUserName: 'administrador', TargetDomainName: 'SRV-ERP01' }));
  // ruído: logon de serviço e da conta da máquina (ignorados)
  ev.push(winEvent(4624, iso(6, 0, 0), { TargetUserName: 'SRV-ERP01$', TargetDomainName: 'EMPRESA', LogonType: '3', IpAddress: '-' }));
  ev.push(winEvent(4624, iso(6, 0, 1), { TargetUserName: 'SYSTEM', TargetDomainName: 'NT AUTHORITY', LogonType: '5', IpAddress: '-' }));
  ev.push(winEvent(4672, iso(12, 5, 1), { SubjectUserName: 'joao', SubjectDomainName: 'EMPRESA' }));
  return `${ev.join('\r\n')}\r\n`;
}

if (process.argv[1]?.endsWith('gerar-exemplos.mjs')) {
  await mkdir(out, { recursive: true });
  await writeFile(path.join(out, 'auth.log'), makeAuthLog());
  await writeFile(path.join(out, 'seguranca-windows.xml'), makeWindowsXml());
  console.log('Exemplos gravados em public/exemplos (logs sintéticos, IPs de documentação).');
}
