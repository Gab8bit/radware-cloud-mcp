# Architettura

[English](../ARCHITECTURE.md) | **Italiano**

Claude avvia il server come processo locale e comunica con lui tramite standard input/output. Il
server non apre porte di rete e non salva i dati ricevuti.

```mermaid
flowchart LR
    U[Utente] --> C[Claude Desktop<br/>o Claude Code]
    C <-->|MCP su stdio| S[server.py<br/>strumenti e prompt]
    S --> V[service.py<br/>paginazione, filtri, rapporto]
    V --> P[periods.py<br/>date e fusi orari]
    V --> Q[queries.py<br/>corpi delle richieste]
    V --> M[models.py<br/>lettura e pulizia]
    V --> A[analysis.py<br/>totali e criticità]
    V --> H[client.py<br/>timeout e tentativi]
    E[(.env)] --> F[config.py]
    F --> H
    H --> L{allowlist.py<br/>metodo + percorso}
    L -->|ammessa| R[api.radwarecloud.app]
    L -->|non ammessa| X[Richiesta bloccata]
```

## Moduli

| Modulo | Responsabilità |
|---|---|
| `server.py` | Definisce strumenti e prompt, trasforma gli errori previsti in messaggi leggibili |
| `service.py` | Coordina richieste, paginazione, filtri, confronti e rapporto |
| `client.py` | Esegue le richieste HTTP, con timeout, nuovi tentativi ed errori senza credenziali |
| `allowlist.py` | Contiene l'elenco chiuso delle operazioni ammesse |
| `config.py` | Legge e valida `.env` |
| `periods.py` | Interpreta le date e applica il fuso orario |
| `queries.py` | Costruisce i corpi delle richieste |
| `models.py` | Verifica la struttura delle risposte, ripulisce i testi e scarta i campi superflui |
| `analysis.py` | Calcola totali, variazioni e criticità, senza accedere alla rete |
| `errors.py` | Definisce gli errori previsti |

## Percorso di un rapporto

```mermaid
sequenceDiagram
    actor U as Utente
    participant C as Claude
    participant S as Server MCP
    participant R as API Radware
    U->>C: security_report(periodo, applicazioni, temi)
    C->>S: get_report_data(...)
    loop per ogni tema e pagina
        S->>R: lettura ammessa
        R-->>S: JSON
        S->>S: verifica, pulizia e riduzione
    end
    S->>S: calcolo di totali e criticità
    S-->>C: numeri, criticità e limiti
    C-->>U: testo del rapporto e consigli
```

Il codice calcola i numeri. Il modello scrive il testo e i consigli.

## Scelte principali

- **Operazioni, non percorsi.** Il client accetta solo voci dell'enumerazione `Operation`. Nessuno
  strumento può ricevere un percorso, un URL o un metodo.
- **Un errore non diventa uno zero.** Se manca `metaData.totalHits`, o la struttura è diversa da quella
  attesa, lo strumento si ferma con un errore.
- **Sezioni indipendenti.** Nel rapporto, l'errore di una sezione è riportato nei limiti e non elimina le
  altre. Fa eccezione HTTP 401, che interrompe tutto.
- **Periodi semiaperti.** L'inizio è incluso e la fine esclusa, così due periodi consecutivi non contano
  due volte lo stesso evento. Una data finale senza ora comprende tutto il giorno.
- **Configurazione letta a ogni chiamata.** Il server si avvia anche senza `.env` e spiega cosa manca.

## Totali e campione degli eventi WAF

Un account può registrare centinaia di migliaia di eventi WAF a settimana, ma l'API permette di leggerne al
massimo 10.000 per ricerca. Il server usa quindi due fonti distinte:

- **totali esatti:** Radware conta tutti gli eventi per giorno, gravità, applicazione, modulo o Paese;
- **campione:** gli eventi più recenti, scaricati per ricavare azioni, tipi di violazione e dettagli.

Nel rapporto, il totale per applicazione e quello per gravità vengono confrontati: se non coincidono, il
risultato contiene `inconsistency`.

## Paginazione e nuovi tentativi

Gli eventi si leggono fino a 1.000 per volta, dal più recente. La lettura termina quando si raggiunge il
totale dichiarato, quando una pagina non contiene eventi nuovi, a `RADWARE_MAX_EVENTS` o al limite di 10.000
dell'API. Gli eventi ripetuti si riconoscono da `_id`, oppure da `id` se `_id` manca. Se gli eventi letti non
coincidono con il totale, la raccolta è parziale. Le sezioni del rapporto si leggono in parallelo, al massimo
quattro per volta.

Su HTTP 429, 5xx ed errori di rete il client esegue fino a quattro tentativi, con attese di circa 1, 2 e 4
secondi. Rispetta `Retry-After` fino a 60 secondi; oltre, si ferma e lo comunica. Ripetere le richieste è
sicuro perché sono tutte letture.
