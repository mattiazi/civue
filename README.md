# civue-private

Get CVE fixes by AI for IT

## Descrizione

civue-private è uno strumento che aiuta i team IT a identificare, spiegare e proporre patch per vulnerabilità (CVE) sfruttando modelli di intelligenza artificiale. Fornisce report sintetici, suggerimenti di mitigazione e riferimenti utili per velocizzare la gestione delle vulnerabilità in ambienti aziendali.

## Caratteristiche principali

- Analisi automatica di descrizioni CVE e contesti di deployment.
- Sintesi leggibile e prioritizzazione del rischio.
- Suggerimenti di fix e mitigazioni pratiche.
- Generazione di report e note per i team operativi.
- Integrazione con strumenti di ticketing e CI/CD (configurabile).

## Come funziona

1. Importa o specifica una CVE (ID o descrizione).
2. Il motore AI analizza impatto, vettore d'attacco e componenti coinvolti.
3. Vengono proposte azioni: patch, workaround, aggiornamenti di configurazione.
4. Si genera un report pronto per essere allegato a ticket o condivisione interna.

## Installazione rapida

1. Clonare il repository.
2. Configurare le apikey per discord bot e openai.
3. Avviare main.go `go run main.go` o `go run .`.
