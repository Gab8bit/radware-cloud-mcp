# Limiti

[English](../LIMITATIONS.md) | **Italiano**

Il progetto si basa su una specifica OpenAPI della versione 4.0 dell'API, che si definisce uno
"scheletro generato" con molti esempi mancanti. Il 30 dicembre 2026 le letture sono state provate con l'API
reale, su un solo account e con il ruolo Application Basic User. Altri account potrebbero comportarsi in modo
diverso.

## Differenze tra specifica e API reale

| Argomento | Specifica | API reale |
|---|---|---|
| Dati dell'applicazione | `featuresData.WAAPFeatureData` | `featuresData.wafFeatureData`; il codice accetta entrambi |
| Report aggregati | Elenco semplice | Elenco dentro `data`, con `metaData.shardsFailed`; il codice accetta entrambi |
| Campi degli eventi WAF | Non documentati | `_id` univoco; `id` può mancare o ripetersi |
| Totale degli eventi | Non documentato | `totalHits` si ferma a 10.000, il massimo leggibile per ricerca |
| Raggruppamenti WAF | Gravità per data, Paese | Funzionano anche applicazione e modulo |

I raggruppamenti per applicazione e modulo **non sono documentati**: Radware potrebbe modificarli.

## Funzioni escluse

| Funzione | Motivo |
|---|---|
| **Attacchi DDoS di rete** (`…/vision/securityevents`) | Richiesta e risposta non documentate |
| Avvisi operativi di Infrastructure Protection | Richiesta e risposta non documentate |
| Risorse protette (`/api/assets`) | Risposta non documentata |
| Traffico di rete di account e risorse | Non è documentato come scegliere il periodo o la risorsa |
| Analisi di rete per Paese, servizio e protocollo | Parametri e risposta non documentati |
| Statistiche di Bot Manager | Risposte non documentate e, per molte, anche le richieste |

L'assenza di attacchi di rete in un rapporto **non significa** che non ce ne siano stati.

## Eventi WAF

- L'API non accetta raggruppamenti per azione, per tipo di violazione o su due livelli, per esempio gravità per
  singola applicazione. Rispondeva con HTTP 500 in tutte le forme provate.
- **Il numero esatto di eventi WAF bloccati non è quindi disponibile** quando gli eventi superano quelli
  scaricati: le azioni si conoscono solo per il campione. Le transazioni bloccate, passive e pulite sono
  invece totali esatti, ma sono una misura diversa.
- Il campione contiene gli eventi più recenti, non eventi scelti a caso: le sue percentuali non valgono per il
  periodo.
- Il filtro per applicazione del campione si applica dopo il download. Il totale per applicazione è esatto.

## Azioni e stati

- La specifica mostra solo l'azione `Blocked` e lo stato `Terminated`. Negli eventi WAF reali compaiono anche
  `Reported` e `Modified`: sono riportati con il loro nome, senza interpretarli.
- Un attacco Web DDoS con azione diversa da `Blocked` è segnalato come criticità, anche se potrebbe indicare
  un'altra forma di mitigazione.

## Applicazioni e protezioni

- La risposta è suddivisa in pagine, ma la specifica non indica come chiedere le successive. Se
  l'elenco è incompleto, `list_complete` è falso.
- Sono documentati gli stati `ACTIVE`, `PASSIVE` e `DISABLE`, senza una definizione. Eventuali altri stati
  sono riportati ma non generano criticità.

## Periodi e tempi

- Il filtro usa `receivedTimeStamp`. Un attacco iniziato prima del periodo e ancora in corso può quindi non
  comparire.
- Non sono documentati la durata di conservazione dei dati né il periodo massimo. Il limite di 90 giorni è
  una scelta di questo progetto. Per periodi molto vecchi, zero eventi può significare dati non più disponibili.
- Gli intervalli degli andamenti sono giorni UTC: con `Europe/Rome` iniziano all'1 o alle 2 di notte. I
  totali del periodo rispettano invece il fuso configurato.

## Limiti di richieste

Non è documentato un numero massimo di richieste. Il server ne esegue al massimo quattro insieme e gestisce
HTTP 429.

## Bot Manager

- `get_bot_events` ha risposto HTTP 403 con il ruolo Application Basic User, quindi la struttura della risposta è
  ancora sconosciuta. Il portale offre `Bot Manager Admin`, ma non conviene assegnare un ruolo di
  amministrazione per una sola lettura.
- Lo stato di Bot Manager e la voce `antibotProtection` di `get_protection_status` provengono da fonti diverse e
  possono non coincidere. La specifica non spiega la differenza.

## Verifiche ancora da fare

1. Confrontare i totali con quelli mostrati nel portale Radware.
2. Verificare attacchi Web DDoS non bloccati o in corso: nella prova ne era presente uno solo, bloccato.
3. Verificare un account con più di una pagina di applicazioni.

## Come aggiungere una funzione

Serve una fonte attendibile: la guida originale "Cloud Services API User Guide" oppure una richiesta e una
risposta reali, private di credenziali e dati personali. Poi vanno aggiornati allowlist, corpo della
richiesta, lettura della risposta, test e questa pagina.
