# Sicurezza

[English](../SECURITY.md) | **Italiano**

## Sola lettura

Il client può eseguire solo le sette operazioni elencate in
[`allowlist.py`](../../src/radware_cloud_mcp/allowlist.py), ciascuna definita da metodo **e** percorso.
Filtrare per metodo non basterebbe: i report si leggono con POST e, sul percorso
`/v1/gms/applications/`, GET legge mentre POST gestisce le applicazioni.

- Il controllo avviene prima di ogni invio.
- Gli identificativi inseriti nei percorsi accettano solo lettere, cifre e trattini.
- L'host è fisso e i reindirizzamenti non vengono seguiti.
- Nessuno strumento accetta percorsi, URL o metodi.
- Un test confronta l'intero elenco: ogni modifica deve essere intenzionale.

L'allowlist protegge dagli errori di questo programma, non limita la API key. **Usa una key con il solo
ruolo Application Basic User**, che nel portale Radware è descritto come di sola visualizzazione.

## Credenziali

- Si trovano solo in `.env`, nella cartella del progetto, escluso da Git.
- Non vengono copiate nelle variabili d'ambiente, nei log, negli errori o nei risultati.
- I valori con caratteri non validi sono rifiutati prima dell'uso, perché la libreria HTTP potrebbe
  riportarli in un errore.
- Negli errori HTTP 400, l'unico caso in cui si mostra testo dell'API, le credenziali vengono oscurate.

Il file `.env` è in chiaro: chi accede al tuo utente può leggerlo. Su macOS e Linux limita i permessi con
`chmod 600 .env`. Escludi la cartella da sincronizzazioni cloud e backup condivisi.

Se una key viene esposta, revocala subito nel portale Radware e creane una nuova. Cancellarla dalla
cronologia di Git non basta.

Claude Code può leggere i file del progetto in cui lavora. Per impedirgli di aprire `.env`, aggiungi alle
sue impostazioni:

```json
{ "permissions": { "deny": ["Read(./.env)"] } }
```

La regola non è una barriera assoluta: un comando della shell potrebbe comunque leggere il file.

## Dati inviati al modello

I risultati vengono elaborati da Claude, quindi **lasciano il computer**. Possono contenere nomi di
applicazioni, domini e indirizzi IP, che possono essere dati personali. Verifica che l'uso sia compatibile
con le regole della tua organizzazione.

Per ridurre i dati inviati, il server esclude server di origine, regole di accesso, catene dei certificati
e indirizzi email. I dettagli WAF contengono invece l'indirizzo IP di origine. Gli altri campi sono
mostrati solo con `include_other_fields`; quelli che possono contenere cookie, password o dati inviati dagli
utenti (`request`, `details`, `params` e simili) non lo sono mai. Lo strumento sperimentale `get_bot_events`
riporta l'intera risposta, ripulita e ridotta.

## Istruzioni nascoste nei dati

Chi attacca può controllare parte del testo registrato in un evento, per esempio un URL, e inserirvi frasi
rivolte al modello. Il server adotta queste difese:

- elimina caratteri di controllo e invisibili, e accorcia i testi;
- accompagna ogni risultato con l'avviso che si tratta di dati;
- ripete la regola nelle istruzioni del server e nel prompt;
- non offre alcuna operazione di modifica.

Queste difese riducono il rischio ma non lo eliminano. Fai attenzione se nella stessa conversazione sono
attivi altri strumenti, capaci per esempio di inviare messaggi o modificare file.

## Rete

La verifica dei certificati TLS è sempre attiva. La libreria HTTP rispetta le variabili di sistema per
proxy e certificati (`HTTPS_PROXY`, `SSL_CERT_FILE`): impostale solo con valori affidabili.

## Segnalazioni

Non aprire segnalazioni pubbliche che contengano credenziali, eventi reali o dati dei clienti. Contatta in
privato chi gestisce il repository.
