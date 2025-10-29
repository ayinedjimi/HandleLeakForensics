# 🚀 HandleLeakForensics


**Analyseur Forensics de Handles Suspects**
*Ayi NEDJIMI Consultants - WinToolsSuite Série 3*

---

## Vue d'ensemble

**HandleLeakForensics** est un outil d'analyse forensics spécialisé dans la détection de handles Windows suspects utilisés par les malwares pour :

- **Communication C2** : Named pipes malveillants
- **Persistence** : Mutexes de synchronisation entre instances
- **IPC malveillant** : Sections mémoire partagées inter-processus

L'outil utilise les APIs undocumented `NtQuerySystemInformation` pour énumérer tous les handles système et applique des heuristiques forensics pour identifier les patterns malveillants connus.

- --


## ✨ Fonctionnalités

### 1. Énumération Handles Système (NtQuerySystemInformation)

**Principe** : Windows maintient une table globale de tous les handles ouverts par tous les processus. L'API undocumented `NtQuerySystemInformation` avec la classe `SystemHandleInformation` expose cette table.

**Méthode d'extraction** :
```cpp
NTSTATUS NtQuerySystemInformation(
    SystemHandleInformation,  // Classe 16
    buffer,                   // Buffer SYSTEM_HANDLE_INFORMATION
    bufferSize,               // Taille dynamique (1MB+)
    &returnLength
);
```

**Structure retournée** :
```cpp
struct SYSTEM_HANDLE_TABLE_ENTRY_INFO {
    USHORT UniqueProcessId;      // PID propriétaire
    UCHAR ObjectTypeIndex;       // Type handle (File, Mutant, etc.)
    USHORT HandleValue;          // Valeur handle dans processus
    PVOID Object;                // Pointeur kernel object
    ULONG GrantedAccess;         // Droits d'accès
};
```

**Types forensics pertinents** :
- **File (28)** : Fichiers, named pipes, devices
- **Mutant (17)** : Mutexes de synchronisation
- **Event (12)** : Événements synchronisation
- **Section (27)** : Sections mémoire partagée

*Note : Les indices varient selon version Windows (Win7/8/10/11)*

- --

### 2. Détection Named Pipes C2 Malveillants

**Principe** : Les frameworks C2 (Command & Control) comme Cobalt Strike, Metasploit, Empire utilisent des named pipes pour communication inter-processus entre beacon/implant et handlers.

**Patterns Cobalt Strike détectés** :
```
\\.\pipe\MSSE-<random>           (Artifact Kit default)
\\.\pipe\msagent_<hex>           (Malleable C2 profile)
\\.\pipe\postex_<random>         (Post-exploitation jobs)
\\.\pipe\status_<random>         (Status updates)
```

**Patterns Metasploit** :
```
\\.\pipe\ntsvcs                  (Meterpreter named pipe)
\\.\pipe\scerpc                  (Reverse named pipe)
```

**Heuristiques génériques** :
- Nom > 100 caractères (obfuscation)
- Contient > 20 caractères hexadécimaux (UUID/GUID aléatoires)
- Préfixes suspects : `dce_`, `SearchTextHarvester`

**Méthode de résolution** :
```cpp
// Dupliquer handle pour interrogation locale
DuplicateHandle(hProcess, hRemoteHandle, GetCurrentProcess(), &hDup, ...);

// Obtenir nom via NtQueryObject
NtQueryObject(hDup, ObjectNameInformation, buffer, ...);
// Retourne : \Device\NamedPipe\msagent_abc123
```

**Cas d'usage forensics** :
```
Scénario : Détection Cobalt Strike Beacon
- Beacon crée named pipe \\.\pipe\MSSE-1a2b3c4d
- HandleLeakForensics énumère tous handles File
- Détecte pattern "MSSE-" → Alerte Criticité HAUTE
- Investigateur dump processus avec procdump
- Extraction payload Beacon pour analyse IoCs
```

- --

### 3. Détection Mutexes de Persistence Malware

**Principe** : Les malwares utilisent des mutexes pour :
1. **Single instance** : Éviter multiples instances (détection sandbox)
2. **Synchronisation** : Coordonner modules (dropper, payload, watchdog)
3. **Persistence** : Identifier état infection entre redémarrages

**Patterns malware connus** :

| Malware | Mutex | Famille |
|---------|-------|---------|
| Gh0stRAT | `Gh0st` | RAT chinois |
| DarkComet | `DC_MUTEX` | RAT |
| ZeroAccess | `\\BaseNamedObjects\\3749282D-*` | Rootkit |
| Shodi | `Shodi` | Trojan bancaire |
| Xtrat | `xtrat` | Infostealer |

**Heuristiques génériques** :
- Préfixe `Global\` + nom non-Microsoft (contourne sessions)
- Chaînes suspectes : `BKDR` (backdoor), `_SAIR_`, `DC_`
- Sessions non-standard : `\\Sessions\\1\\BaseNamedObjects\\Local\\`

**Faux positifs exclus** :
- Mutexes contenant "Microsoft" ou "Windows"
- Mutexes système connus (AppInit, ShimSharedMemory)

**Cas d'usage forensics** :
```
Scénario : Analyse post-infection Emotet
- Emotet crée mutex Global\I5H1M3U8 (ID unique machine)
- HandleLeakForensics détecte préfixe Global\ avec nom aléatoire
- Alerte Mutex de persistence malware
- Investigateur extrait hash mutex pour IoC sharing
- Recherche mutex dans environnement pour propagation latérale
```

- --

### 4. Analyse Sections Mémoire Partagées

**Principe** : Les sections mémoire (Memory-Mapped Files) permettent IPC (Inter-Process Communication) par mémoire partagée. Techniques malware :

- **Code injection** : Mapper shellcode accessible par processus cible
- **Exfiltration** : Buffer partagé pour collecter données
- **Rootkit coordination** : Communication usermode ↔ kernelmode

**Détection** :
```cpp
// Sections nommées dans namespace \BaseNamedObjects\
\BaseNamedObjects\MySharedMemory  → Suspect si non-système
```

**Sections légitimes exclues** :
- `ShimSharedMemory` (Application Compatibility Shims)
- `windows_shell_global_counters` (Windows Shell)

**Cas d'usage forensics** :
```
Scénario : Détection Process Doppelgänging
- Attaquant crée section mémoire \BaseNamedObjects\evilsection
- Mappe code malveillant dans section
- Crée processus légitime mappant cette section
- HandleLeakForensics détecte section suspecte
- Cross-référence avec processus multiples accédant même section
```

- --


## Architecture Technique

### Structure `HandleInfo`

```cpp
struct HandleInfo {
    DWORD pid;                  // Process ID propriétaire
    std::wstring processName;   // Nom du processus
    std::wstring handleType;    // File / Mutant / Event / Section
    std::wstring handleName;    // Nom complet résolu
    ULONG access;               // Masque droits d'accès
    bool isSuspicious;          // Flag détection heuristique
    std::wstring notes;         // Raison suspicion
};
```

### Flow d'Analyse

```
1. NtQuerySystemInformation(SystemHandleInformation)
   ↓
2. Itération sur SYSTEM_HANDLE_INFORMATION.Handles[]
   ↓
3. Filtrage types forensics (File, Mutant, Event, Section)
   ↓
4. Pour chaque handle :
   - OpenProcess(PROCESS_DUP_HANDLE, PID)
   - DuplicateHandle(hProcess, hRemote, hLocal, ...)
   - NtQueryObject(hLocal, ObjectNameInformation, ...)
   ↓
5. Application heuristiques :
   - IsSuspiciousPipe()
   - IsSuspiciousMutex()
   - IsSuspiciousSection()
   ↓
6. Affichage ListView + Export CSV
```

### APIs Windows Utilisées

| API | Bibliothèque | Usage |
|-----|--------------|-------|
| `NtQuerySystemInformation` | ntdll.lib | Énumérer handles système |
| `NtQueryObject` | ntdll.lib | Résoudre nom handle |
| `OpenProcess` | kernel32.lib | Ouvrir processus pour dup |
| `DuplicateHandle` | kernel32.lib | Dupliquer handle distant |
| `QueryFullProcessImageNameW` | kernel32.lib | Nom processus |

### Privilèges Requis

- **SeDebugPrivilege** : Activer pour accéder processus protégés
- **Exécution Administrateur** : Obligatoire pour `PROCESS_DUP_HANDLE` sur processus système

- --


## 🚀 Utilisation

### Compilation

```batch
go.bat
```

**Prérequis** : Visual Studio 2019+ avec MSVC

**Important** : Compiler en x64 pour compatibilité structures NT

### Interface Graphique

1. **Scanner Handles** : Énumération complète (peut prendre 10-30s)
2. **Afficher uniquement suspects** : Checkbox filtrage temps réel
3. **Filtrer Suspects** : Rafraîchir vue avec heuristiques
4. **Exporter CSV** : Rapport forensics UTF-8 BOM

### ListView Colonnes

| Colonne | Description | Exemple |
|---------|-------------|---------|
| PID | Process ID | 1337 |
| Processus | Nom exécutable | malware.exe |
| Type | Catégorie handle | File |
| Nom Handle | Chemin complet | \\Device\\NamedPipe\\msagent_abc |
| Accès | Droits hexadécimaux | 0x1F0003 |
| Suspect | Flag OUI/NON | OUI |
| Notes | Raison détection | Pattern C2 détecté |

- --


## Interprétation des Résultats

### Named Pipe C2 Détecté

```
Type: File
Nom: \Device\NamedPipe\MSSE-a1b2c3d4
Suspect: OUI
Notes: Pattern C2 détecté
```

**Actions Forensics** :
1. Identifier processus client/serveur du pipe :
   ```powershell
   Get-Process -Id <PID> | Select-Object *
   ```
2. Capturer trafic pipe avec API Monitor
3. Dumper processus : `procdump -ma <PID> malware.dmp`
4. Extraire config C2 avec outils dédiés (CobaltStrikeParser)
5. Bloquer IoCs réseau associés (IPs, domaines C2)

### Mutex Malware Détecté

```
Type: Mutant
Nom: \BaseNamedObjects\Global\Gh0st
Suspect: OUI
Notes: Mutex de persistence malware
```

**Actions Forensics** :
1. Identifier famille malware via mutex (Gh0stRAT)
2. Rechercher mutex dans logs historiques :
   ```powershell
   Select-String -Path C:\Logs\handles_*.csv -Pattern "Gh0st"
   ```
3. Tuer processus propriétaire
4. Scan complet avec YARA rules Gh0stRAT
5. Vérifier persistence (Run keys, services)

### Section Mémoire Suspecte

```
Type: Section
Nom: \BaseNamedObjects\EvilSharedMem
Suspect: OUI
Notes: Section mémoire partagée inter-processus
```

**Actions Forensics** :
1. Lister tous processus avec handle sur cette section :
   ```cpp
   // Filtrer g_handles avec handleName == "EvilSharedMem"
   ```
2. Identifier processus injecteur vs injecté
3. Dumper section mémoire :
   ```cpp
   HANDLE hSection = OpenFileMapping(FILE_MAP_READ, FALSE, L"EvilSharedMem");
   LPVOID pBuf = MapViewOfFile(hSection, FILE_MAP_READ, 0, 0, 0);
   // Dump pBuf vers fichier
   ```
4. Analyser contenu (shellcode ? données exfiltrées ?)

- --


## Export CSV Forensics

Format généré :

```csv
PID,Processus,Type,NomHandle,Accès,Suspect,Notes
1337,malware.exe,"File","\Device\NamedPipe\MSSE-abc",0x1F0003,OUI,"Pattern C2 détecté"
1337,malware.exe,"Mutant","\BaseNamedObjects\Global\DC_MUTEX",0x1F0001,OUI,"Mutex de persistence malware"
2048,injector.exe,"Section","\BaseNamedObjects\SharedCode",0x4,OUI,"Section mémoire partagée inter-processus"
```

**Intégration workflow** :
- Import dans Splunk avec source type `csv`
- Corrélation avec logs réseau (Timeline C2 activity)
- Alerting si `Suspect == OUI` et `Type == File`

- --


## Logs Forensics

Fichier : `%TEMP%\WinTools_HandleLeakForensics_log.txt`

Exemple :
```
14:35:12 - ========== HandleLeakForensics - Démarrage ==========
14:35:13 - Début du scan handles système
14:35:14 - Nombre de handles système: 87342
14:35:28 - Scan terminé: 2847 handle(s) collecté(s)
14:35:45 - Filtrage terminé: 12 handle(s) suspect(s)
14:36:02 - Export CSV terminé: C:\Reports\handle_forensics.csv
```

- --


## Limitations Connues

1. **Performance** : L'énumération de 80k+ handles prend 15-30 secondes. `NtQueryObject` peut bloquer sur handles exotiques (pipes nommés bloquants).

2. **ObjectTypeIndex variable** : Les indices de types (File=28, Mutant=17) varient entre Windows 7/8/10/11. L'outil utilise mapping générique.

3. **Handles protégés** : Impossible de dupliquer handles de processus protégés (PPL - Protected Process Light) même en Admin.

4. **Faux positifs** : Les applications légitimes peuvent utiliser mutexes Global\ (exemple : Chrome update mutex). Toujours vérifier contexte processus.

5. **Named pipes éphémères** : Les pipes C2 peuvent être créés/détruits rapidement. Nécessite monitoring continu (pas snapshot unique).

- --


## 🚀 Scénarios d'Utilisation Avancés

### Scénario 1 : Hunt Cobalt Strike Beacons

**Contexte** : SOC reçoit alerte IDS sur trafic C2 suspect

**Workflow** :
1. Déployer HandleLeakForensics sur endpoints suspects via GPO
2. Exporter CSV centralisés vers SIEM
3. Query Splunk :
   ```spl
   source="handle_forensics.csv" Type="File" NomHandle="*MSSE-*" OR NomHandle="*msagent_*"
   | stats count by Processus, PID, host
   ```
4. Isoler machines avec détections
5. Dump mémoire complète : `winpmem -o beacon.raw`
6. Analyse avec Volatility plugin `pslist`, `handles`, `netscan`

### Scénario 2 : Analyse Mutex-based Infection Tracking

**Contexte** : Propagation worm dans réseau d'entreprise

**Workflow** :
1. Identifier mutex unique du worm (ex: `Global\W0rmSync`)
2. Déployer script PowerShell sur tous endpoints :
   ```powershell
   .\HandleLeakForensics.exe /scan /export C:\Logs\handles.csv
   Sleep 60
   Select-String -Path C:\Logs\handles.csv -Pattern "W0rmSync"
   ```
3. Centraliser résultats pour cartographie propagation
4. Identifier patient zero (machine avec timestamp création mutex le plus ancien)
5. Bloquer vecteur propagation (SMB, WMI, etc.)

### Scénario 3 : Détection Reflective DLL Injection

**Contexte** : EDR détecte injection mais pas fichier sur disque

**Workflow** :
1. HandleLeakForensics scan processus cible
2. Identifier section mémoire suspecte partagée
3. Cross-référence avec MemoryArtifactExtractor (régions RWX)
4. Dump intersection : section mémoire + région RWX
5. Désassembler avec IDA Pro pour identifier :
   - Reflective loader (GetProcAddress, LoadLibrary patterns)
   - Payload DLL (exports, imports)
6. Extraire YARA rule pour détection future

- --


## Outils Complémentaires

| Outil | Usage | Synergie avec HandleLeakForensics |
|-------|-------|-----------------------------------|
| **Process Hacker** | Viewer handles live | Valider détections, voir propriétés handle |
| **API Monitor** | Trace API calls | Capturer CreateNamedPipe, CreateMutex |
| **Sysmon** | Event logging | Corrélation Event ID 17/18 (Pipes) |
| **Volatility** | Memory forensics | Analyse post-mortem avec plugin `handles` |
| **CobaltStrikeParser** | Config extractor | Parser beacon dumpé depuis pipe détecté |

- --


## Références Forensics

### Techniques Malware

- **Named Pipe C2** : [MITRE ATT&CK T1559.001](https://attack.mitre.org/techniques/T1559/001/)
- **Mutex Persistence** : [MITRE ATT&CK T1070](https://attack.mitre.org/techniques/T1070/)
- **Process Injection** : [MITRE ATT&CK T1055](https://attack.mitre.org/techniques/T1055/)

### Documentation API

- [NtQuerySystemInformation](https://ntdoc.m417z.com/ntquerysysteminformation)
- [NtQueryObject](https://ntdoc.m417z.com/ntqueryobject)
- [DuplicateHandle](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)

### Ressources Cobalt Strike

- **Malleable C2 Profiles** : [https://github.com/xx0hcd/Malleable-C2-Profiles](https://github.com/xx0hcd/Malleable-C2-Profiles)
- **Cobalt Strike Detection** : [https://www.cobaltstrike.com/blog/](https://www.cobaltstrike.com/blog/)

### Livres Recommandés

- **"The Art of Memory Forensics"** - Michael Hale Ligh (Chapitre 11 : Handle Tables)
- **"Rootkits and Bootkits"** - Alex Matrosov (Chapitre 4 : Object Manager)
- **"Windows Internals 7th Ed."** - Pavel Yosifovich (Part 1, Chapitre 8 : Object Manager)

- --


## Support & Contact

**Développé par** : Ayi NEDJIMI Consultants
**Série** : WinToolsSuite - Forensics Mémoire & Processus (3/6)
**Licence** : Usage interne entreprise - Forensics & Security

**Note** : Cet outil nécessite privilèges Administrateur et SeDebugPrivilege. Utiliser uniquement dans cadre légal d'investigation forensics.

- --

*Dernière mise à jour : 2025-10-20*


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>