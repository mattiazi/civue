# civue

Get CVE fixes by AI for IT

## Descrizione

civue è uno strumento che aiuta i team IT a identificare, spiegare e proporre patch per vulnerabilità (CVE) sfruttando modelli di intelligenza artificiale. Fornisce report sintetici, suggerimenti di mitigazione e riferimenti utili per velocizzare la gestione delle vulnerabilità.

## Architettura

civue segue l'**architettura esagonale (ports & adapters)**: un core di dominio isolato con adattatori
inbound (HTTP, Discord) e outbound (provider CVE, advisor AI). Le direttive complete sono in
[`CLAUDE.md`](./CLAUDE.md). Questo permette di aggiungere nuove funzionalità semplicemente scrivendo un
nuovo adattatore, senza modificare il core.

## Caratteristiche principali

- Endpoint HTTP che, data una o più CVE, restituisce remediation azionabili generate da un'IA.
- Bot Discord (`/fix`) che riusa lo stesso core.
- Remediation calibrate sul destinatario (IT / sviluppatore / DevOps) in base al tipo di vulnerabilità.
- Analisi del contesto CVE recuperato da fonti pubbliche (cve.circl.lu).

## Endpoint HTTP

`POST /remediations`

```bash
curl -s -X POST localhost:8080/remediations \
  -H 'content-type: application/json' \
  -d '{"cve_ids": ["CVE-2021-44228", "CVE-2014-0160"]}'
```

Risposta:

```json
{
  "remediations": [
    {
      "cve_id": "CVE-2021-44228",
      "audience": "developer",
      "steps": ["...", "...", "..."]
    }
  ]
}
```

`GET /healthz` restituisce `200`.

## Configurazione

| Variabile             | Obbligatoria | Descrizione                                                            |
| --------------------- | ------------ | ---------------------------------------------------------------------- |
| `ANTHROPIC_API_KEY`   | No           | Abilita l'advisor Claude. Se assente, viene usato un advisor statico.  |
| `DISCORD_BOT_TOKEN`   | No           | Abilita il bot Discord. Se assente, l'app parte in modalità solo-HTTP. |
| `PORT`                | No           | Porta HTTP (default `8080`).                                           |

## Avvio rapido

1. Clonare il repository.
2. (Opzionale) Esportare `ANTHROPIC_API_KEY` e/o `DISCORD_BOT_TOKEN`.
3. Avviare con `go run .` (oppure `go build` e poi eseguire il binario).
