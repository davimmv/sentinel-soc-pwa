# Sentinel SOC — Incident Tracker (PWA)

Progressive Web App (PWA) para monitoramento de ativos, gestão de fila de incidentes de segurança, cálculo de SLA (MTTA/MTTR), deduplicação/correlação e trilha de auditoria, integrado via webhooks ao **Make** e persistido na planilha **Google Sheets** (`SentinelSOC_DB` > aba `Incidentes`).

**Acesso público (GitHub Pages):** `https://davimmv.github.io/sentinel-soc-pwa/`

---

## Arquitetura do Projeto

Aplicação estática modular sem dependência de build local, composta por 5 arquivos na raiz:

* `index.html` — Estrutura das telas (`home`, `list`, `create`, `edit`), filtros, modais e layout dark-mode com Tailwind CSS.
* `config.js` — Define o objeto global `window.MAKE_WEBHOOKS` com os endpoints `list`, `create`, `update` e `delete`.
* `app.js` — Gerencia estado, cache local (`localStorage`), cálculo de SLA/métricas, detecção de duplicidade/correlação, histórico de auditoria e comunicação HTTP com os webhooks do Make.
* `manifest.json` — Metadados do PWA para instalação e execução standalone.
* `sw.js` — Service Worker para cache de ativos estáticos e suporte offline/online.

---

## Integração Make + Google Sheets

A persistência central ocorre na planilha **`SentinelSOC_DB`**, aba **`Incidentes`**, estruturada em 7 colunas (`A:G`):

| Coluna | Tipo / Formato | Uso no Sentinel SOC |
| :--- | :--- | :--- |
| `id` | Texto | Identificador único do incidente (ex.: `INC-1042`) |
| `titulo` | Texto | Título / categoria do incidente ou ameaça |
| `ativo` | Texto | Hostname / IP ou sistema afetado |
| `prioridade` | Texto | `Crítica`, `Alta`, `Média` ou `Baixa` |
| `status` | Texto | `Aberto`, `Em Contenção` ou `Mitigado` |
| `observacao` | Texto | Consolida `IOC`, `Analista` e notas/ações da trilha |
| `atualizado_em` | Data/Hora (`pt-BR`) | Carimbo da última atualização do registro |

### Configuração de `config.js`

```javascript
window.MAKE_WEBHOOKS = {
  list: '[https://hook.us2.make.com/SEU_WEBHOOK_GET](https://hook.us2.make.com/SEU_WEBHOOK_GET)',
  create: '[https://hook.us2.make.com/SEU_WEBHOOK_CREATE](https://hook.us2.make.com/SEU_WEBHOOK_CREATE)',
  update: '[https://hook.us2.make.com/SEU_WEBHOOK_UPDATE](https://hook.us2.make.com/SEU_WEBHOOK_UPDATE)',
  delete: '[https://hook.us2.make.com/SEU_WEBHOOK_DELETE](https://hook.us2.make.com/SEU_WEBHOOK_DELETE)'
};
