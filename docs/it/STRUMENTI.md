# Riferimento degli strumenti

[English](../TOOLS.md) | **Italiano**

Tutti gli strumenti sono in sola lettura. Ogni risultato contiene `notice`, che ricorda al modello di
trattare il contenuto come dato.

## Parametri comuni

| Parametro | Descrizione |
|---|---|
| `start`, `end` | `AAAA-MM-GG` oppure `AAAA-MM-GGTHH:MM`, con fuso facoltativo (`Z`, `+01:00`). Una data finale senza ora comprende tutto il giorno. |
| `applications` | Elenco di nomi, ID o domini esatti, senza distinzione tra maiuscole e minuscole. Se omesso, comprende tutte le applicazioni. |
| `max_details` | Eventi da mostrare, da 0 a 200 (predefinito 50). Non influisce sui totali. |

## Configurazione

| Strumento | Parametri | Risultato |
|---|---|---|
| `list_applications` | nessuno | ID, nome, dominio, stato di distribuzione e regione |
| `get_protection_status` | `applications` | Stato di ogni protezione, protocolli TLS obsoleti e criticità |
| `list_certificates` | `applications` | Certificati per scadenza, applicazioni collegate e criticità |
| `get_bot_manager_status` | `applications` | Bot Manager abilitato o no; al massimo 50 applicazioni |

Questi strumenti descrivono la situazione attuale, non quella di un periodo passato.

## Attacchi ed eventi

| Strumento | Parametri | Risultato |
|---|---|---|
| `get_web_ddos_attacks` | `start`, `end`, `applications`, `max_details` | Totali per esito, gravità, tipo, applicazione e stato; durata, criticità e dettagli |
| `get_waf_events` | come sopra, più `include_other_fields` | Totali esatti e, separato, un campione degli eventi più recenti |
| `get_waf_severity_trend` | `start`, `end` | Eventi WAF per giorno e gravità, su tutto l'account |
| `get_waf_application_trend` | `start`, `end`, `applications` | Eventi WAF per giorno e applicazione |
| `get_waf_geography` | `start`, `end` | Eventi WAF per Paese, su tutto l'account |
| `get_waf_transactions` | `start`, `end` | Transazioni HTTP bloccate, passive e pulite, su tutto l'account |
| `compare_periods` | `previous_start`, `previous_end`, `recent_start`, `recent_end`, `applications` | Differenze, variazioni percentuali e medie giornaliere |

### Come leggere i totali

**Web DDoS.** `totals` è calcolato sugli attacchi scaricati. Se `collection.complete` è falso, è parziale.
`totals.outcomes.blocked` conta solo l'azione `Blocked`; le altre sono in `by_action` con il loro nome.

**WAF.** Il risultato ha due parti da non confondere:

| Parte | Contenuto | Uso |
|---|---|---|
| `exact_totals` | Totale, applicazioni e moduli, contati da Radware su tutti gli eventi | Totali del rapporto |
| `sample` | Azioni, tipi e dettagli degli eventi più recenti scaricati | Esempi; vale come totale solo se `collection.complete` è vero |

`percent_change` è nulla quando il valore precedente è zero.

`include_other_fields` aggiunge gli altri campi del WAF, per esempio l'indirizzo richiesto. I campi che possono
contenere credenziali o dati inviati dagli utenti, come `request` e `params`, non sono mai mostrati.

## Rapporto

`get_report_data` riceve `start`, `end`, `applications` e `topics`. Restituisce:

- `limitations`: avvertenze da riportare nel rapporto;
- `findings_by_level` e `findings`: criticità in ordine di livello;
- `sections`: una voce per ogni tema.

| Tema | Contenuto |
|---|---|
| `web_ddos` | Attacchi Web DDoS |
| `waf` | Eventi WAF, andamenti per applicazione e gravità, Paesi e transazioni |
| `protections` | Stato delle protezioni |
| `certificates` | Scadenze dei certificati |
| `bot_manager` | Stato di Bot Manager |

Nel tema `waf`, gravità, moduli, Paesi e transazioni riguardano tutto l'account anche quando si indica
un'applicazione. Se il totale per applicazione e quello per gravità non coincidono, il risultato contiene
`inconsistency`.

### Criticità

Le regole e i livelli sono definiti da questo progetto, **non da Radware**.

| Livello | Regola | Condizione |
|---|---|---|
| `high` | `web_ddos_not_blocked` | Azione diversa da `Blocked` o assente |
| `high` | `protection_disabled` | Stato `DISABLE` o `DISABLED` |
| `high` | `certificate_expired` | Data di scadenza superata |
| `medium` | `web_ddos_not_ended` | Stato diverso da `Terminated` o assente |
| `medium` | `protection_passive` | Stato `PASSIVE` |
| `medium` | `obsolete_tls_protocol` | SSL 3.0, TLS 1.0 o TLS 1.1 abilitato |
| `medium` | `certificate_expiring` | Scadenza entro 30 giorni |

## Strumento sperimentale

| Strumento | Parametri | Risultato |
|---|---|---|
| `get_bot_events` | `start`, `end`, `applications` (obbligatorio), `page` | Una pagina di 25 eventi di Bot Manager |

La specifica descrive la richiesta ma non la risposta. Il contenuto è quindi ripulito e riportato senza
interpretazione, non entra nei totali e non è incluso nel rapporto.

## Prompt

`security_report` riceve `start`, `end`, `applications`, `topics` e `language`. Gli ultimi tre sono facoltativi;
applicazioni e temi sono separati da virgole. Senza `language`, il rapporto usa la lingua della conversazione. Il prompt
chiede al modello di chiamare `get_report_data` e di riportarne i numeri senza modificarli.

## Endpoint utilizzati

| Metodo e percorso | Strumenti |
|---|---|
| `GET /v1/gms/applications/` | `list_applications`, `get_protection_status` e ovunque servano i nomi o un filtro per applicazione |
| `GET /v1/configuration/sslcertificates/` | `list_certificates` |
| `GET /v2/configuration/applications/{id}/antibot/summary` | `get_bot_manager_status` |
| `POST /mgmt/monitor/reporter/reports-ext/L7_DDOS_ATTACK_REPORT` | `get_web_ddos_attacks`, `compare_periods` |
| `POST /mgmt/monitor/reporter/reports-ext/APPWALL_REPORTS` | `get_waf_events`, `get_waf_severity_trend`, `get_waf_application_trend`, `get_waf_geography`, `compare_periods` |
| `POST /mgmt/monitor/reporter/reports-ext/APPWALL_STATISTICS_REPORTS` | `get_waf_transactions`, `compare_periods` |
| `POST /antibot/reports/v2/fetch/bad-bot/iia-list` | `get_bot_events` |

`get_report_data` usa tutti gli endpoint tranne l'ultimo.
