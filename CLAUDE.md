# civue — direttive di architettura

Queste direttive sono **vincolanti** per ogni contributo al codice di `civue`.

## Architettura obbligatoria: esagonale (ports & adapters)

Il codice è organizzato in un **core** isolato e in **adattatori** attorno ad esso.

```
internal/
├── core/                       # logica di dominio — NON dipende da nulla di esterno
│   ├── domain/                 # entità e tipi del dominio (CVE, Remediation, Audience)
│   ├── port/                   # interfacce (ports): inbound (driving) e outbound (driven)
│   └── service/                # implementazione dei driving port; orchestra i driven port
└── adapter/
    ├── inbound/                # adattatori che GUIDANO il core (HTTP, Discord, ...)
    └── outbound/               # adattatori GUIDATI dal core (provider CVE, advisor AI, ...)
```

## Regola delle dipendenze (non negoziabile)

- Le dipendenze puntano **solo verso l'interno**: `adapter → core`.
- Il pacchetto `core` (`domain`, `port`, `service`) **non importa** adattatori, SDK di terze parti
  o framework (niente `net/http`, `discordgo`, `anthropic-sdk-go`, ecc.). Deve restare
  tecnologia-agnostico e testabile senza rete.
- Gli adattatori dipendono dalle **interfacce** in `core/port`, mai da altri adattatori.
- Il wiring concreto vive **solo** in `main.go` (composition root): è l'unico punto che conosce
  tutti i pezzi e li collega.

## Ports

- **Inbound (driving)** — `port.RemediationService`: implementato dal `core/service`, invocato dagli
  adattatori inbound.
- **Outbound (driven)** — `port.CVEProvider`, `port.RemediationAdvisor`: implementati dagli
  adattatori outbound, invocati dal core.

## Come estendere

- **Nuova sorgente/tecnologia per una capacità esistente** = **nuovo adattatore** che implementa un
  port già esistente. Esempi: un altro provider CVE (implementa `CVEProvider`), un nuovo canale
  inbound come una CLI o gRPC (usa `RemediationService`), un advisor diverso o un modello diverso
  (implementa `RemediationAdvisor`). **Non si tocca il core.**
- **Nuovo tipo di capacità** = **nuovo port** in `core/port` (+ eventuali entità in `core/domain`) e
  poi l'adattatore che lo implementa.
- Ogni port deve essere sostituibile con un doppio in-memory per i test del core (vedi
  `internal/core/service/remediation_test.go`).

## Convenzioni

- Entità e logica di dominio in italiano/inglese neutro, senza riferimenti a tecnologie specifiche.
- Un adattatore per pacchetto, sotto `internal/adapter/{inbound,outbound}/<nome>`.
- I DTO/serializzazioni (JSON, payload Discord, ecc.) restano nell'adattatore, non nel dominio.
