import { describe, expect, it } from 'vitest';
import { createClock, parseSyslogLine, parseWindowsEvent, detectFormat, createParser } from '../shared/parse.js';
import { makeAuthLog, makeWindowsXml } from '../scripts/gerar-exemplos.mjs';

const clock = () => createClock(2026);
const one = (line) => parseSyslogLine(line, clock())[0];

describe('syslog (sshd, sudo, su)', () => {
  it('falha de senha, usuário inexistente e sucesso por chave', () => {
    expect(one('Dec  9 02:10:12 srv sshd[1]: Failed password for deploy from 203.0.113.45 port 40000 ssh2')).toMatchObject({ kind: 'falha', user: 'deploy', ip: '203.0.113.45', port: 40000, method: 'password', invalidUser: false, host: 'srv' });
    expect(one('Dec  9 02:10:12 srv sshd[1]: Failed password for invalid user admin from 192.0.2.1 port 5 ssh2')).toMatchObject({ kind: 'falha', user: 'admin', invalidUser: true });
    expect(one('Dec  9 02:10:12 srv sshd[1]: Invalid user oracle from 192.0.2.1 port 22')).toMatchObject({ kind: 'usuario-invalido', user: 'oracle', port: 22 });
    expect(one('Dec  9 08:12:05 srv sshd[1]: Accepted publickey for ana from 10.0.20.15 port 50000 ssh2: ED25519 SHA256:x')).toMatchObject({ kind: 'sucesso', user: 'ana', method: 'publickey' });
  });

  it('IPv6 e "message repeated N times" contam certo', () => {
    expect(one('Dec  9 02:10:12 srv sshd[1]: Failed password for root from 2001:db8::7 port 4 ssh2').ip).toBe('2001:db8::7');
    expect(one('Dec  9 02:10:12 srv sshd[1]: message repeated 4 times: [ Failed password for root from 192.0.2.9 port 4 ssh2]')).toMatchObject({ kind: 'falha', count: 4, user: 'root' });
  });

  it('formato ISO do journalctl / rsyslog moderno', () => {
    const r = one('2026-12-09T02:10:12.123456-03:00 srv sshd[1]: Failed password for root from 192.0.2.9 port 4 ssh2');
    expect(r.time).toBe(Date.parse('2026-12-09T05:10:12.123Z'));
    // journalctl -o short-iso usa o fuso sem dois-pontos
    expect(one('2026-12-09T02:10:12-0300 srv sshd[1]: Failed password for root from 192.0.2.9 port 4 ssh2').time).toBe(Date.parse('2026-12-09T05:10:12Z'));
  });

  it('sudo: comando e senhas erradas (sem contar a linha do PAM duas vezes)', () => {
    expect(one('Dec  9 09:10:02 srv sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx')).toMatchObject({ kind: 'sudo', user: 'ana', target: 'root', command: '/usr/bin/systemctl restart nginx' });
    expect(one('Dec  9 14:02:11 srv sudo:   marcos : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/marcos ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow')).toMatchObject({ kind: 'sudo-falha', user: 'marcos', count: 3 });
    expect(parseSyslogLine('Dec  9 14:02:01 srv sudo: pam_unix(sudo:auth): authentication failure; logname=marcos uid=1000 euid=0 tty=/dev/pts/1 ruser=marcos rhost=  user=marcos', clock())).toEqual([]);
  });

  it('su com e sem sucesso; linhas que não interessam são ignoradas', () => {
    expect(one('Dec  9 10:00:00 srv su[9]: (to root) ana on pts/0')).toMatchObject({ kind: 'su', user: 'ana', target: 'root' });
    expect(one('Dec  9 10:00:00 srv su[9]: FAILED SU (to root) ana on pts/0')).toMatchObject({ kind: 'su-falha' });
    expect(parseSyslogLine('Dec  9 10:00:00 srv CRON[9]: pam_unix(cron:session): session opened for user root', clock())).toEqual([]);
    expect(parseSyslogLine('lixo qualquer', clock())).toEqual([]);
  });

  it('virada de ano: dezembro → janeiro passa para o ano seguinte', () => {
    const c = createClock(2025);
    const a = parseSyslogLine('Dec 31 23:59:00 srv sshd[1]: Failed password for root from 192.0.2.9 port 4 ssh2', c)[0];
    const b = parseSyslogLine('Jan  1 00:01:00 srv sshd[1]: Failed password for root from 192.0.2.9 port 4 ssh2', c)[0];
    expect(new Date(a.time).getFullYear()).toBe(2025);
    expect(new Date(b.time).getFullYear()).toBe(2026);
  });

  it('sem ano informado: uma data "no futuro" é do ano anterior', () => {
    const now = new Date(2026, 0, 5).getTime();
    const r = parseSyslogLine('Dec 30 10:00:00 srv sshd[1]: Failed password for root from 192.0.2.9 port 4 ssh2', createClock(null, now))[0];
    expect(new Date(r.time).getFullYear()).toBe(2025);
  });
});

describe('Windows (XML do wevtutil)', () => {
  const ev = (id, data) => `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>${id}</EventID><TimeCreated SystemTime='2026-12-09T03:00:00.000Z'/><Computer>PC</Computer></System><EventData>${Object.entries(data).map(([k, v]) => `<Data Name='${k}'>${v}</Data>`).join('')}</EventData></Event>`;
  it('4625 com o motivo e 4624 com o tipo de logon', () => {
    expect(parseWindowsEvent(ev(4625, { TargetUserName: 'admin', SubStatus: '0xC0000064', LogonType: '10', IpAddress: '198.51.100.66' }))[0]).toMatchObject({ kind: 'usuario-invalido', reason: 'usuário não existe', method: 'Área de Trabalho Remota', invalidUser: true });
    expect(parseWindowsEvent(ev(4625, { TargetUserName: 'carla', SubStatus: '0xc000006a', LogonType: '3', IpAddress: '10.1.0.2' }))[0]).toMatchObject({ kind: 'falha', reason: 'senha errada' });
    expect(parseWindowsEvent(ev(4624, { TargetUserName: 'carla', LogonType: '10', IpAddress: '10.1.0.2' }))[0]).toMatchObject({ kind: 'sucesso', logonType: 10, time: Date.parse('2026-12-09T03:00:00Z') });
  });
  it('ignora contas de sistema/máquina e logons de serviço', () => {
    expect(parseWindowsEvent(ev(4624, { TargetUserName: 'SRV$', LogonType: '3', IpAddress: '-' }))).toEqual([]);
    expect(parseWindowsEvent(ev(4624, { TargetUserName: 'SYSTEM', LogonType: '5' }))).toEqual([]);
    expect(parseWindowsEvent(ev(4624, { TargetUserName: 'svc', LogonType: '5' }))).toEqual([]);
    expect(parseWindowsEvent(ev(4740, { TargetUserName: 'administrador' }))[0]).toMatchObject({ kind: 'bloqueio', user: 'administrador' });
    expect(parseWindowsEvent(ev(4688, { NewProcessName: 'cmd.exe' }))).toEqual([]);
  });
});

describe('leitura em pedaços', () => {
  it('detecta o formato', () => {
    expect(detectFormat(makeAuthLog().slice(0, 2000))).toBe('syslog');
    expect(detectFormat(makeWindowsXml().slice(0, 2000))).toBe('windows-xml');
    expect(detectFormat('{"json": true}')).toBe(null);
  });
  it.each([1, 7, 333, 100000])('cortar em pedaços de %i caracteres dá o mesmo resultado', (size) => {
    for (const text of [makeAuthLog(), makeWindowsXml()]) {
      const out = [];
      const p = createParser({ year: 2026, onRecords: (r) => out.push(...r) });
      for (let i = 0; i < text.length; i += size) p.push(text.slice(i, i + size));
      const stats = p.end();
      expect(stats.recognized).toBeGreaterThan(40);
      expect(out.length).toBe(text.includes('<Event') ? 50 : 169);
    }
  });
  it('formato desconhecido gera erro claro', () => {
    const p = createParser({ year: 2026, onRecords: () => {} });
    expect(() => {
      p.push('isto não é um log\n'.repeat(60));
    }).toThrow(/Formato não reconhecido/);
  });
});
