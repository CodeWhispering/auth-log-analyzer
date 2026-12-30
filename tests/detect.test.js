import { describe, expect, it } from 'vitest';
import { analyze, blockCommands } from '../shared/detect.js';
import { createParser } from '../shared/parse.js';
import { makeAuthLog, makeWindowsXml } from '../scripts/gerar-exemplos.mjs';
import { toMarkdown, ipsToCsv, blocklist } from '../src/report.js';

const T0 = new Date(2026, 11, 9, 2, 0, 0).getTime(); // 09/12/2026 02:00 (horário local)
const rec = (min, kind, user, ip, extra = {}) => ({ time: T0 + min * 60_000, kind, user, ip, source: 'linux', count: 1, method: 'password', ...extra });
const parse = (text) => {
  const out = [];
  const p = createParser({ year: 2026, onRecords: (r) => out.push(...r) });
  p.push(text);
  p.end();
  return out;
};
const ids = (r) => r.alerts.map((a) => a.id);

describe('regras', () => {
  it('força bruta: precisa de N falhas DENTRO da janela', () => {
    const fast = Array.from({ length: 10 }, (_, i) => rec(i * 0.5, 'falha', 'root', '203.0.113.9'));
    expect(ids(analyze(fast))).toContain('forca-bruta');
    const slow = Array.from({ length: 10 }, (_, i) => rec(i * 5, 'falha', 'root', '203.0.113.9')); // 45 min
    expect(ids(analyze(slow))).not.toContain('forca-bruta');
    expect(ids(analyze(slow, { windowMin: 60 }))).toContain('forca-bruta');
  });

  it('sucesso depois de falhas do mesmo IP é crítico; de outro IP não', () => {
    const fails = Array.from({ length: 6 }, (_, i) => rec(i, 'falha', 'deploy', '203.0.113.45'));
    const r = analyze([...fails, rec(7, 'sucesso', 'deploy', '203.0.113.45')]);
    expect(r.alerts[0]).toMatchObject({ id: 'sucesso-apos-falhas', severity: 'critico', ip: '203.0.113.45', user: 'deploy', count: 6 });
    expect(r.worst).toBe('critico');
    expect(ids(analyze([...fails, rec(7, 'sucesso', 'deploy', '10.0.0.5')]))).not.toContain('sucesso-apos-falhas');
    // falhas antigas (fora da janela de 1 h) não contam
    expect(ids(analyze([...fails, rec(200, 'sucesso', 'deploy', '203.0.113.45')]))).not.toContain('sucesso-apos-falhas');
  });

  it('spraying (contas reais) é alto; varredura de nomes inexistentes é médio', () => {
    const real = ['ana', 'bia', 'caio', 'davi', 'eva'].map((u, i) => rec(i, 'falha', u, '198.51.100.77'));
    const r = analyze([...real, ...['ana', 'bia'].map((u, i) => rec(30 + i, 'sucesso', u, '10.0.0.2'))]);
    expect(r.alerts.find((a) => a.id === 'spraying')).toMatchObject({ severity: 'alto', count: 5 });
    const junk = ['admin', 'test', 'oracle', 'pi', 'git'].map((u, i) => rec(i, 'falha', u, '192.0.2.4', { invalidUser: true }));
    expect(analyze(junk).alerts.find((a) => a.ip === '192.0.2.4')).toMatchObject({ id: 'varredura-usuarios', severity: 'medio' });
  });

  it('ataque distribuído contra um usuário', () => {
    const recs = [];
    for (let i = 0; i < 6; i++) for (let k = 0; k < 2; k++) recs.push(rec(i * 3 + k, 'falha', 'financeiro', `198.51.100.${10 + i}`));
    expect(analyze(recs).alerts.find((a) => a.id === 'distribuido')).toMatchObject({ user: 'financeiro', count: 6 });
  });

  it('root por SSH, senha de IP público, RDP público e fora do horário', () => {
    const r = analyze([rec(0, 'sucesso', 'root', '192.0.2.150'), rec(1, 'sucesso', 'ana', '10.0.0.3', { method: 'publickey' }), { ...rec(2, 'sucesso', 'administrador', '198.51.100.3'), source: 'windows', logonType: 10 }]);
    const a = Object.fromEntries(r.alerts.map((x) => [`${x.id}:${x.user}`, x.severity]));
    expect(a['root:root']).toBe('alto');
    expect(a['senha-publica:root']).toBe('medio');
    expect(a['rdp-publico:administrador']).toBe('alto');
    expect(a['fora-do-horario:ana']).toBe('info'); // 02:01
    expect(a['senha-publica:ana']).toBeUndefined(); // chave e rede interna
  });

  it('"Invalid user" + "Failed password for invalid user" da mesma conexão contam uma vez', () => {
    const r = analyze(parse(['Dec  9 02:00:00 srv sshd[1]: Invalid user pi from 192.0.2.4 port 5000', 'Dec  9 02:00:01 srv sshd[1]: Failed password for invalid user pi from 192.0.2.4 port 5000 ssh2', 'Dec  9 02:00:09 srv sshd[2]: Invalid user git from 192.0.2.4 port 5001'].join('\n')));
    expect(r.totals.falhas).toBe(2);
    expect(r.totals.usuariosInvalidos).toBe(2);
  });

  it('linha do tempo por hora (curto) e por dia (longo), com os buracos preenchidos', () => {
    const r = analyze([rec(0, 'falha', 'a', '192.0.2.1'), rec(180, 'sucesso', 'a', '10.0.0.1')]);
    expect(r.timeline.unit).toBe('hora');
    expect(r.timeline.points.map((p) => [p.falhas, p.sucessos])).toEqual([[1, 0], [0, 0], [0, 0], [0, 1]]);
    const long = analyze([rec(0, 'falha', 'a', '192.0.2.1'), rec(60 * 24 * 9, 'falha', 'a', '192.0.2.1')]);
    expect(long.timeline.unit).toBe('dia');
    expect(long.timeline.points).toHaveLength(10);
  });

  it('comando de bloqueio só para IP público atacante', () => {
    expect(blockCommands('203.0.113.45')).toEqual({ ufw: 'sudo ufw deny from 203.0.113.45', iptables: 'sudo iptables -I INPUT -s 203.0.113.45 -j DROP', windows: 'New-NetFirewallRule -DisplayName "Bloqueio 203.0.113.45" -Direction Inbound -RemoteAddress 203.0.113.45 -Action Block' });
    const inside = analyze(Array.from({ length: 12 }, (_, i) => rec(i * 0.2, 'falha', 'root', '10.0.0.66')));
    expect(inside.ips[0]).toMatchObject({ ip: '10.0.0.66', attacker: true, block: null, kind: 'local' });
  });

  it('sem registros não quebra', () => {
    const r = analyze([]);
    expect(r).toMatchObject({ alerts: [], ips: [], worst: null, period: { first: null, last: null } });
  });
});

describe('exemplos completos', () => {
  it('Linux: acha a invasão, a força bruta, o spraying e o root', () => {
    const r = analyze(parse(makeAuthLog()));
    expect(r.totals).toMatchObject({ falhas: 121, sucessos: 7, sudo: 2, sudoFalhas: 3 });
    expect(r.alerts[0]).toMatchObject({ id: 'sucesso-apos-falhas', ip: '203.0.113.45', user: 'deploy' });
    expect(ids(r)).toEqual(expect.arrayContaining(['forca-bruta', 'spraying', 'root', 'varredura-usuarios', 'sudo-falha', 'senha-publica', 'usuarios-inexistentes']));
    expect(r.ips[0]).toMatchObject({ ip: '203.0.113.45', failures: 67, successes: 1, attacker: true });
    // a equipe (rede interna, por chave, no expediente) não gera alerta
    expect(r.alerts.filter((a) => a.ip?.startsWith('10.'))).toEqual([]);
  });
  it('Windows: força bruta no RDP e bloqueio de conta', () => {
    const r = analyze(parse(makeWindowsXml()));
    expect(r.totals).toMatchObject({ falhas: 45, sucessos: 3, bloqueios: 1 });
    expect(ids(r)).toEqual(expect.arrayContaining(['forca-bruta', 'bloqueio']));
    expect(r.ips[0].block.windows).toContain('198.51.100.66');
  });
  it('relatórios: Markdown, CSV e lista de bloqueio', () => {
    const r = { ...analyze(parse(makeAuthLog())), files: [{ name: 'auth.log' }] };
    const md = toMarkdown(r);
    expect(md).toContain('[Crítico] Login de "deploy" depois de 67 falhas de 203.0.113.45');
    expect(md).toContain('sudo ufw deny from 203.0.113.45');
    const csv = ipsToCsv(r).split('\r\n');
    expect(csv[0]).toBe('ip,tipo,falhas,usuarios_inexistentes,sucessos,usuarios_tentados,primeiro,ultimo,atacante');
    expect(csv[1]).toMatch(/^203\.0\.113\.45,publico,67,0,1,1,/);
    expect(blocklist(r, 'iptables').split('\n')).toContain('sudo iptables -I INPUT -s 198.51.100.77 -j DROP');
  });
});
