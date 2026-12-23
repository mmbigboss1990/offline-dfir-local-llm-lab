# Offline DFIR & Detection Engineering Lab (Local LLM)

Laboratorio 100% offline progettato per analisi **DFIR**, **Detection Engineering** (YARA, Sigma, Sysmon, auditd) e test **Purple Team** in ottica privacy-by-design, eseguito su singola GPU consumer.

## Ambiente e Stack
* **GPU:** AMD Radeon RX 7900 XT (20 GB VRAM)
* **Motore di inferenza:** LM Studio / `llama.cpp` su backend **Vulkan**
* **Modello:** `Qwen3.8-27B` (`Q4_K_M`, contesto 32K, KV Cache `Q8_0`)
* **RAG & Orchestrazione:** AnythingLLM (workspace dedicato, chunking calibrato, micro-schede pinnate)

## Ottimizzazione Jinja e Risultati
Diagnosticati e risolti tramite *Server Logs* i colli di bottiglia di ragionamento (rimozione di `preserve_thinking` dal template Jinja e gestione di `presence_penalty`), ottenendo:
* **-51% sui tempi di generazione** a parità di carico DFIR;
* **`graph reallocs = 0 / 0`** in VRAM;
* Validazione rigorosa **Human-in-the-Loop** per intercettare e correggere gli errori residui della quantizzazione 4-bit (es. Event ID Windows, sintassi regole e assunzioni forensi).

## Contenuto della Repository

| Cartella / File | Descrizione |
| :--- | :--- |
| `docs/Ingegnerizzare_Laboratorio_AI_100_Offline.pdf` | Documentazione completa dell'architettura, parametri e benchmark |
| `docs/Dossier_IR-2026-1026-OME.pdf` | Caso di studio DFIR / Incident Response (`Ome-Relay.exe`) |
| `jinja-fix/Template_Jinja_Mod.txt` | Template Jinja patchato per la pipeline `llama.cpp` |
| `jinja-fix/Log_Jinja_Mod.txt` | Estratti reali dei Server Logs con metriche prima/dopo |
| `transcripts/Chat_01_GD_Infostealer_6turni.md` | Sessione completa a 6 turni sul caso infostealer |
| `transcripts/Chat_02_PurpleTeam_Linux_Audit_Detect[...].md` | Sessione Purple Team su Linux (`auditd` e detection) |

> **Nota metodologica:** L'LLM locale accelera bozze, correlazioni e documentazione, ma non sostituisce la verifica manuale di log, comandi, regole di detection e IOC.
>
> Post e video walkthrough completo: https://lnkd.in/p/dA5puzgN
