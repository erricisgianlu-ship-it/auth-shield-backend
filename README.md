\# AuthShield Backend \& Web UI



Backend in Go e interfacce web statiche per:

\- Controllo stato dispositivi e revoca rapida (Kill Switch)

\- Recupero account con attesa temporale (Time-Lock)

\- Cassaforte password Zero-Knowledge lato browser (AES-GCM + PBKDF2)

\- Avvisi / radar email



\## Struttura del progetto



\- `cmd/server/` — Entrypoint HTTP (`:8080`), routing separato tra API (`/v1/`) e UI statiche (`/app/`)

\- `cmd/shieldcli/` — CLI di supporto

\- `internal/` — Logica di dominio (`alerts`, `devices`, `recovery`, `storage`, `vault`)

\- `web/simple/` — Modalità semplice (`index.html`, `app.js`, `styles.css`)

\- `web/zk/` — Console avanzata \& ZK Vault (`index.html`, `app.js`, `sw.js`, `manifest.webmanifest`)

\- `web/help-menu.js` — Cassetto condiviso \*\*Menu \& Aiuto\*\* (manuale rapido, reset URL `:8080`, pulizia cache Service Worker, toggle persistente per spiegazioni extra nei campi e avviso lunghezza minima passphrase)



\## Avvio rapido



```powershell

cd C:\\Users\\Gianluca\\auth-shield-backend

go run ./cmd/server

