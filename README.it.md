# Radware Cloud MCP

[English](README.md) | **Italiano**

Server [MCP](https://modelcontextprotocol.io) locale che permette a Claude di analizzare gli eventi
WAF e gli attacchi Web DDoS registrati da Radware Cloud Services, e di produrre
rapporti nella lingua che preferisci.

[![Demo animata: Claude risponde a domande su attacchi Web DDoS ed eventi WAF e prepara un rapporto](docs/media/demo-it.gif)](https://cdn.jsdelivr.net/gh/Gab8bit/radware-cloud-mcp@main/docs/media/demo-it.mp4)

**[Guarda la demo di 30 secondi con audio](https://cdn.jsdelivr.net/gh/Gab8bit/radware-cloud-mcp@main/docs/media/demo-it.mp4)**. Illustrazione animata con dati di esempio.

- **Sola lettura.** Può eseguire soltanto sette operazioni di lettura, elencate nel codice.
- **Numeri calcolati dal codice.** Totali, confronti e criticità non sono stimati dal modello.
- **Limiti dichiarati.** Se un dato è parziale o non disponibile, il risultato lo dice.

> [!IMPORTANT]
> **Gli attacchi DDoS di rete (livelli 3 e 4) non sono inclusi**: la documentazione disponibile non
> descrive come leggerli. Le letture principali sono state verificate con l'API reale su un solo
> account; `get_bot_events` non è ancora stato verificato. Leggi
> [docs/it/LIMITI.md](docs/it/LIMITI.md) prima di usare i rapporti per prendere decisioni.

Progetto non ufficiale, non affiliato a Radware.

## Requisiti

- Python 3.11 o successivo
- Una API key di Radware Cloud Services con il solo ruolo **Application Basic User**, che permette di
  visualizzare i dati di Application Protection
- L'**Application Protection ID** del tuo account, da usare come `RADWARE_CONTEXT`
- Claude Desktop o Claude Code
- Accesso HTTPS a `api.radwarecloud.app`

## Installazione

Scarica il repository in una cartella stabile e apri un terminale al suo interno:

```bash
git clone https://github.com/Gab8bit/radware-cloud-mcp.git
cd radware-cloud-mcp
```

L'opzione `-e` è
necessaria: permette al server di trovare il file `.env` nella cartella del progetto.

### macOS e Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
cp .env.example .env
chmod 600 .env
```

Su Debian e Ubuntu può servire prima `sudo apt install python3-venv`.

### Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
Copy-Item .env.example .env
```

### Credenziali

Apri `.env` con un editor di testo e sostituisci i due valori finti:

```ini
RADWARE_API_KEY=la-tua-api-key
RADWARE_CONTEXT=il-tuo-application-protection-id
```

Il file è escluso da Git. **Non incollare la API key nella chat con Claude**: non serve mai.

| Variabile facoltativa | Predefinito | Significato |
|---|---|---|
| `RADWARE_TIMEZONE` | `UTC` | Fuso orario delle date; per l'Italia usa `Europe/Rome` |
| `RADWARE_MAX_EVENTS` | `5000` | Eventi scaricati al massimo per ogni ricerca (1-10000) |
| `RADWARE_MAX_DAYS` | `90` | Durata massima di un periodo in giorni (1-366) |
| `RADWARE_TIMEOUT` | `30` | Attesa massima di ogni richiesta in secondi (1-120) |

Le modifiche a `.env` valgono dalla richiesta successiva, senza riavviare il server.

## Configurazione di Claude

Usa sempre il **percorso completo** del programma installato:

| Sistema | Percorso |
|---|---|
| macOS e Linux | `/percorso/del/progetto/.venv/bin/radware-cloud-mcp` |
| Windows | `C:\percorso\del\progetto\.venv\Scripts\radware-cloud-mcp.exe` |

### Claude Desktop

1. Apri **Impostazioni → Sviluppatore → Modifica configurazione**. Si apre la cartella che contiene
   `claude_desktop_config.json`.
2. Aggiungi il server. Se il file contiene già `mcpServers`, inserisci solo la voce `radware-cloud`.

   macOS e Linux:

   ```json
   {
     "mcpServers": {
       "radware-cloud": {
         "command": "/percorso/del/progetto/.venv/bin/radware-cloud-mcp"
       }
     }
   }
   ```

   Windows, con le barre rovesciate raddoppiate:

   ```json
   {
     "mcpServers": {
       "radware-cloud": {
         "command": "C:\\percorso\\del\\progetto\\.venv\\Scripts\\radware-cloud-mcp.exe"
       }
     }
   }
   ```

3. Chiudi del tutto Claude Desktop e riaprilo.

Le credenziali restano in `.env`: non copiarle in questo file.

### Claude Code

macOS e Linux:

```bash
claude mcp add --scope user radware-cloud -- /percorso/del/progetto/.venv/bin/radware-cloud-mcp
```

Windows:

```powershell
claude mcp add --scope user radware-cloud -- C:\percorso\del\progetto\.venv\Scripts\radware-cloud-mcp.exe
```

Controlla il collegamento con `claude mcp list`.

## Esempi di richieste

Comincia da una richiesta semplice, utile anche per verificare le credenziali:

> Elenca le mie applicazioni Radware.

Poi, per esempio:

> Quali attacchi Web DDoS ci sono stati dal 1° al 15 marzo 2026? Quanti non risultano bloccati?

> Mostra l'andamento per gravità degli eventi WAF di marzo 2026.

> Confronta febbraio e marzo 2026 per l'applicazione "negozio".

> Quali applicazioni hanno protezioni disattivate o in modalità passiva?

> Ci sono certificati in scadenza nei prossimi 30 giorni?

### Rapporto completo

Il prompt `security_report` chiede periodo, applicazioni, temi e lingua:

- **Claude Desktop:** scegli il prompt dal menu **+** della chat.
- **Claude Code:** digita `/mcp__radware-cloud__security_report`.

Puoi anche chiederlo a parole:

> Prepara un rapporto di sicurezza Radware dal 1° al 31 marzo 2026 per "negozio" e "portale", su
> attacchi Web DDoS, WAF e certificati.

I temi disponibili sono `web_ddos`, `waf`, `protections`, `certificates` e `bot_manager`.

## Risoluzione dei problemi

I messaggi del server sono in inglese; Claude li spiega nella lingua della conversazione.

| Messaggio o sintomo | Cosa fare |
|---|---|
| Il server non compare in Claude | Controlla che il percorso sia completo e che il JSON sia valido, poi riavvia Claude. |
| "Configuration file not found" | Crea `.env` nella cartella indicata. Se la cartella è sbagliata, reinstalla con `pip install -e .`. |
| "RADWARE_API_KEY is missing" | Sostituisci il valore finto in `.env`. |
| HTTP 401 | La API key non è valida o è scaduta. |
| HTTP 403 | Mancano i permessi, oppure `RADWARE_CONTEXT` è l'ID di un altro account o servizio. |
| HTTP 429 | Troppe richieste: il server ha già riprovato. Attendi qualche minuto. |
| "The API did not respond within…" | Riduci il periodo o aumenta `RADWARE_TIMEOUT`. |
| Risultato "PARTIAL" | Riduci il periodo o aumenta `RADWARE_MAX_EVENTS`. Per il WAF, `exact_totals` resta valido. |
| Rapporto lento | Con molti eventi può richiedere circa 30 secondi. Riduci il periodo o `RADWARE_MAX_EVENTS`. |
| "Does not have the expected structure" | L'API ha risposto in un formato diverso da quello previsto: vedi [docs/it/LIMITI.md](docs/it/LIMITI.md). |
| "Application not found" | Usa il nome esatto, l'ID o il dominio mostrati da `list_applications`. |
| Errore di certificato in una rete aziendale | Imposta la variabile d'ambiente `SSL_CERT_FILE` con il certificato della tua azienda. Non disattivare la verifica TLS. |

I log di Claude Desktop sono in `~/Library/Logs/Claude` su macOS e in `%APPDATA%\Claude\logs` su
Windows. Prima di condividerli, controlla che non contengano dati riservati.

Avviato a mano, il programma resta in attesa senza mostrare nulla: è normale, perché comunica con
Claude tramite lo standard input. Per chiuderlo premi `Ctrl+C`.

## Sviluppo

```bash
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/ruff format --check .
```

I test usano un'API simulata: non richiedono credenziali e bloccano ogni accesso alla rete.

## Documentazione

- [Architettura](docs/it/ARCHITETTURA.md)
- [Riferimento degli strumenti](docs/it/STRUMENTI.md)
- [Sicurezza](docs/it/SICUREZZA.md)
- [Limiti](docs/it/LIMITI.md)
- [Changelog](CHANGELOG.md)

## Licenza

[MIT](LICENSE) © 2026 Gab8bit. La licenza riguarda solo il codice e la documentazione di questo progetto. La
specifica OpenAPI e i documenti di Radware non sono inclusi nel repository.
