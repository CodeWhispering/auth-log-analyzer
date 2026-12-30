![Analisador de logs de autenticação](.github/banner.png)

# Analisador de logs de autenticação

[![Testes](https://github.com/CodeWhispering/auth-log-analyzer/actions/workflows/testes.yml/badge.svg)](https://github.com/CodeWhispering/auth-log-analyzer/actions/workflows/testes.yml)

Lê os logs de login de um servidor e mostra o que importa: **força bruta**, **password spraying**, **login que deu certo depois de várias falhas do mesmo IP**, acesso direto como root, Área de Trabalho Remota aberta para a internet, senha errada no `sudo`, contas bloqueadas e logins fora do horário. Também traz o gráfico de tentativas por hora, o ranking de IPs e usuários e o comando para bloquear cada atacante (ufw, iptables ou Firewall do Windows).

Funciona **no navegador**, onde os arquivos são lidos localmente e nada é enviado, e na **linha de comando**, para usar em cron ou CI.

![Painel com o exemplo do servidor Linux](screenshots/desktop.png)

## O que ele lê

| Origem | Arquivo | Eventos usados |
|---|---|---|
| Debian/Ubuntu | `/var/log/auth.log` (e `auth.log.1`, `auth.log.2.gz`…) | `sshd` (senha/chave aceita ou recusada, usuário inexistente, `message repeated N times`), `sudo` (comandos e senhas erradas), `su` |
| RHEL/Rocky/Alma | `/var/log/secure` | os mesmos |
| systemd | `journalctl -u ssh -o short-iso` | os mesmos, com data ISO e fuso |
| Windows | XML do Log de Segurança | 4624 (logon), 4625 (falha, com o motivo), 4740 (conta bloqueada), 4672 (privilégio de administrador) |

O formato é detectado sozinho. Vários arquivos podem ser analisados juntos (o atual e os rotacionados, por exemplo).

### Exportando os eventos do Windows

No PowerShell ou no Prompt **como administrador**:

```bat
wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625 or EventID=4740 or EventID=4672)]]" /f:xml > seguranca.xml
```

Para limitar aos últimos 7 dias, acrescente `and TimeCreated[timediff(@SystemTime) <= 604800000]` dentro de `System[...]`. As falhas (4625) só aparecem se a auditoria de logon estiver ligada (*Diretiva de Segurança Local → Políticas de Auditoria → Auditar eventos de logon → Falha*).

## Regras de detecção

| Alerta | Gravidade | Quando dispara (padrões ajustáveis) |
|---|---|---|
| Login depois de falhas | **Crítico** | login bem-sucedido de um IP que errou a senha 5+ vezes na hora anterior |
| Força bruta | Alto | 10+ falhas do mesmo IP dentro de 10 minutos |
| Password spraying | Alto | um IP tentou 5+ usuários, sendo pelo menos 2 contas que existem |
| Varredura de nomes | Médio | um IP tentou 5+ usuários, quase todos inexistentes (robô) |
| Ataque distribuído | Médio/Alto | um usuário atacado de 5+ IPs diferentes |
| Root via SSH | Alto (IP público) / Médio | login direto como `root` |
| Senha de IP público | Médio | login por senha (e não por chave) vindo da internet |
| RDP público | Alto (administrador) / Médio | logon tipo 10 (Área de Trabalho Remota) de IP público |
| `sudo`/`su` com senha errada | Médio | senha errada ao tentar virar administrador |
| Conta bloqueada | Médio | evento 4740 do Windows |
| Fora do horário | Informativo | login antes das 7h, depois das 20h ou no fim de semana |

Alguns detalhes:

- O `sshd` grava `Invalid user X … port P` ao conectar e `Failed password for invalid user X … port P` a cada tentativa. A mesma conexão conta **uma vez**.
- O syslog clássico não grava o ano. O analisador usa o ano atual (ou o anterior, se a data cair no futuro) e entende a virada de dezembro para janeiro. Para logs antigos, informe o ano.
- Os IPs são classificados em público, rede local ou especial. Comando de bloqueio só é sugerido para IP **público** que atacou.
- Arquivos grandes são lidos em pedaços dentro de um Web Worker, sem travar a página. Arquivos `.gz` são descompactados no próprio navegador (`DecompressionStream`).

## Linha de comando

```bash
npm install
npm run analisar -- /var/log/auth.log /var/log/auth.log.1    # ou: node bin/analisar-logs.js …
sudo node bin/analisar-logs.js /var/log/auth.log* --markdown > relatorio.md
journalctl -u ssh --since today -o short-iso | node bin/analisar-logs.js -
node bin/analisar-logs.js seguranca.xml --bloqueio windows   # só os comandos New-NetFirewallRule
```

| Opção | Padrão | |
|---|---|---|
| `--ano <AAAA>` | automático | ano das datas do syslog |
| `--limite <n>` / `--janela <min>` | 10 / 10 | força bruta |
| `--spraying <n>` | 5 | usuários por IP |
| `--apos <n>` | 5 | falhas antes de um sucesso para o alerta crítico |
| `--bloqueio ufw\|iptables\|windows` | | imprime só os comandos de bloqueio |
| `--markdown` / `--json` | | relatório em Markdown ou o resultado completo |

O código de saída é **1** quando há alerta crítico ou alto, **0** quando não há e **2** em erro de uso ou de leitura. Por exemplo, para mandar e-mail só quando houver algo grave:

```bash
node bin/analisar-logs.js /var/log/auth.log > /tmp/relatorio.txt || mail -s "Alerta SSH" voce@exemplo.com < /tmp/relatorio.txt
```

> Os comandos de bloqueio são sugestões: confira antes de executar, para não bloquear seu próprio IP ou um serviço legítimo.

## Painel

> **No Windows:** dois cliques em `iniciar.bat` instalam as dependências (só na primeira vez) e abrem o projeto.

```bash
npm run dev       # http://localhost:5173
npm run build     # gera dist/ estático (pode ser aberto em qualquer servidor de arquivos)
```

- Arraste os arquivos, escolha-os, cole texto ou use os exemplos.
- **Ajustes da detecção** mudam os limites e reanalisam na hora.
- Os alertas podem ser filtrados por gravidade, e cada gravidade tem ícone e nome, não só cor.
- O gráfico de falhas × sucessos (por hora, ou por dia em períodos longos) tem dica ao passar o mouse e versão em tabela.
- Exporta relatório `.md`, IPs em CSV, comandos de bloqueio e JSON completo.

| Exemplo Windows | Celular |
|---|---|
| ![Exemplo Windows](screenshots/windows.png) | ![Celular](screenshots/mobile.png) |

## Exemplos

`public/exemplos/auth.log` e `public/exemplos/seguranca-windows.xml` são **logs sintéticos**, gerados por `npm run exemplos` (`scripts/gerar-exemplos.mjs`) para mostrar cada regra funcionando. Os IPs públicos são das faixas reservadas para documentação (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), e os nomes de usuários e máquinas são fictícios.

## Testes

```bash
npm test
```

São 39 testes:

- leitura de cada tipo de linha e evento, virada de ano, leitura em pedaços de qualquer tamanho;
- cada regra com casos que disparam e que não disparam;
- os dois exemplos completos;
- a linha de comando (arquivo `.gz`, stdin, vários arquivos, códigos de saída);
- o painel em jsdom.

## Estrutura

```
shared/parse.js     leitura: syslog (sshd/sudo/su) e XML do Windows, em streaming
shared/detect.js    regras, linha do tempo, ranking e comandos de bloqueio
shared/scope.js     classificação de IP (público / local / especial)
src/engine.js       leitura dos arquivos (Worker + .gz) · src/worker.js
src/report.js       Markdown, CSV e lista de bloqueio
src/main.js         painel
bin/analisar-logs.js  linha de comando
```

## Limitações

- Não lê formatos de outras ferramentas, como o `.evtx` binário (exporte para XML como mostrado acima), logs de nginx/Apache ou de VPN.
- Sem fuso no log, o horário é interpretado como o do computador que analisa.
- Os alertas são indícios. Um IP com muitas falhas pode ser um script legítimo com a senha desatualizada.

## Licença

MIT
