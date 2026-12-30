// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { makeAuthLog, makeWindowsXml } from '../scripts/gerar-exemplos.mjs';

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const text = (el) => (typeof el === 'string' ? $(el) : el)?.textContent.replace(/\s+/g, ' ').trim();
const until = async (fn, ms = 3000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('tempo esgotado');
};

beforeAll(async () => {
  globalThis.fetch = vi.fn(async (url) => {
    const name = String(url).split('/').pop();
    const body = name === 'auth.log' ? makeAuthLog() : name === 'seguranca-windows.xml' ? makeWindowsXml() : null;
    return body ? { ok: true, status: 200, text: async () => body } : { ok: false, status: 404, text: async () => '' };
  });
  Object.defineProperty(navigator, 'clipboard', { value: { writeText: vi.fn(async () => {}) }, configurable: true });
  document.documentElement.innerHTML = readFileSync(path.resolve(__dirname, '../index.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g, '');
  $('#opt-year').value = '2026';
  await import('../src/main.js');
});

describe('painel', () => {
  it('começa vazio', () => {
    expect(document.body.dataset.state).toBe('vazio');
    expect($('#results').hidden).toBe(true);
  });

  it('exemplo Linux: resumo, alertas em ordem de gravidade, gráfico e tabelas', async () => {
    $('[data-example="auth.log"]').click();
    await until(() => document.body.dataset.state === 'pronto');
    expect(text('#files-info')).toBe('auth.log · syslog · 169 de 171 linhas relevantes');
    expect($$('.tile__value').slice(0, 4).map(text)).toEqual(['121', '7', '11', '14']);
    expect(document.body.dataset.worst).toBe('critico');
    const first = $('#alerts .alert');
    expect(first.dataset.id).toBe('sucesso-apos-falhas');
    expect(text(first.querySelector('.alert__sev'))).toBe('!!Crítico');
    // 24 horas, cada uma com área de hover; legenda com as duas séries
    expect($$('#chart .hit')).toHaveLength(24);
    expect($$('#legend .legend__item').map(text)).toEqual(['Falhas', 'Sucessos']);
    expect($$('#chart-table tbody tr').length).toBeGreaterThan(5);
    const row = $('#ips tbody tr');
    expect(text(row.querySelector('td'))).toBe('203.0.113.45público');
    expect(row.classList.contains('is-attacker')).toBe(true);
    expect($$('#successes tr.is-flagged')).toHaveLength(1);
    expect($('#sudo-block').hidden).toBe(false);
  });

  it('hover no gráfico mostra a dica da hora', () => {
    const hit = $$('#chart .hit')[2];
    hit.dispatchEvent(new Event('pointerenter'));
    expect($('#chart .tip').hidden).toBe(false);
    expect(text('#chart .tip')).toMatch(/02h ?Falhas 69 ?Sucessos 1$/);
    hit.dispatchEvent(new Event('pointerleave'));
    expect($('#chart .tip').hidden).toBe(true);
  });

  it('filtro de gravidade e cópia do bloqueio no formato escolhido', async () => {
    $('.sev-btn.sev--info').click();
    expect($$('#alerts .alert.sev--info')).toHaveLength(0);
    $('.sev-btn.sev--info').click();
    $('#fw').value = 'iptables';
    $('#fw').dispatchEvent(new Event('change'));
    $('#ips tbody tr button').click();
    await until(() => navigator.clipboard.writeText.mock.calls.length);
    expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith('sudo iptables -I INPUT -s 203.0.113.45 -j DROP');
  });

  it('mudar um limite reanalisa os mesmos arquivos', async () => {
    $('#opt-brute').value = '500';
    $('#opt-brute').dispatchEvent(new Event('change'));
    await until(() => !$$('#alerts .alert').some((a) => a.dataset.id === 'forca-bruta'));
    $('#opt-brute').value = '10';
    $('#opt-brute').dispatchEvent(new Event('change'));
    await until(() => $$('#alerts .alert').some((a) => a.dataset.id === 'forca-bruta'));
  });

  it('exemplo Windows e texto colado', async () => {
    $('[data-example="seguranca-windows.xml"]').click();
    await until(() => text('#files-info')?.startsWith('seguranca-windows.xml'));
    expect(text('#files-info')).toContain('eventos do Windows');
    expect($$('#alerts .alert').map((a) => a.dataset.id)).toContain('bloqueio');
    $('#paste').value = 'Dec  9 09:00:00 srv sshd[1]: Accepted publickey for ana from 10.0.0.2 port 5 ssh2';
    $('#paste-go').click();
    await until(() => text('#files-info')?.startsWith('texto colado'));
    expect(text('#alerts')).toBe('Nada suspeito com os limites atuais.');
    expect($('#sudo-block').hidden).toBe(true);
  });

  it('arquivo em formato desconhecido mostra o erro', async () => {
    $('#paste').value = '{"nada": "de log"}';
    $('#paste-go').click();
    await until(() => text('#files-info')?.includes('Formato não reconhecido'));
    expect($('#files-info .file--err')).not.toBeNull();
  });
});
