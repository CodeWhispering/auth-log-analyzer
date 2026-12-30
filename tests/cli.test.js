import { execFile } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { gzipSync } from 'node:zlib';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { makeAuthLog, makeWindowsXml } from '../scripts/gerar-exemplos.mjs';

const bin = path.resolve(__dirname, '../bin/analisar-logs.js');
const run = (args, input) =>
  new Promise((resolve) => {
    const child = execFile(process.execPath, [bin, ...args], { env: { ...process.env, NO_COLOR: '1' } }, (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
    if (input !== undefined) child.stdin.end(input);
  });
let dir;
beforeAll(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'logs-'));
  await writeFile(path.join(dir, 'auth.log'), makeAuthLog());
  await writeFile(path.join(dir, 'auth.log.2.gz'), gzipSync(makeAuthLog()));
  await writeFile(path.join(dir, 'win.xml'), makeWindowsXml());
  await writeFile(path.join(dir, 'calmo.log'), 'Dec  9 09:00:00 srv sshd[1]: Accepted publickey for ana from 10.0.0.2 port 5 ssh2\n');
});
afterAll(() => rm(dir, { recursive: true, force: true }));

describe('linha de comando', () => {
  it('texto legível e código 1 quando há alerta grave', async () => {
    const r = await run([path.join(dir, 'auth.log'), '--ano', '2026']);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('[Crítico]      Login de "deploy" depois de 67 falhas de 203.0.113.45');
    expect(r.stdout).toContain('sudo ufw deny from 203.0.113.45');
  });
  it('lê .gz e stdin, e soma vários arquivos', async () => {
    const r = await run([path.join(dir, 'auth.log.2.gz'), '-', '--json', '--ano', '2026'], makeWindowsXml());
    const j = JSON.parse(r.stdout);
    expect(j.files.map((f) => f.format)).toEqual(['syslog', 'windows-xml']);
    expect(j.totals.falhas).toBe(121 + 45);
  });
  it('--bloqueio só imprime os comandos', async () => {
    const r = await run([path.join(dir, 'win.xml'), '--bloqueio', 'windows']);
    expect(r.stdout.trim()).toBe('New-NetFirewallRule -DisplayName "Bloqueio 198.51.100.66" -Direction Inbound -RemoteAddress 198.51.100.66 -Action Block');
  });
  it('log tranquilo sai com 0; limites mudam o resultado', async () => {
    expect((await run([path.join(dir, 'calmo.log'), '--ano', '2026'])).code).toBe(0);
    const strict = JSON.parse((await run([path.join(dir, 'auth.log'), '--ano', '2026', '--limite', '100', '--spraying', '50', '--json'])).stdout);
    expect(strict.alerts.map((a) => a.id)).not.toContain('forca-bruta');
  });
  it('erros de uso e de leitura saem com 2', async () => {
    expect((await run([])).code).toBe(2);
    expect((await run(['x.log', '--limite', 'abc'])).stderr).toContain('--limite precisa ser um número');
    const missing = await run([path.join(dir, 'nao-existe.log')]);
    expect(missing.code).toBe(2);
    expect(missing.stderr).toContain('arquivo não encontrado');
  });
});
