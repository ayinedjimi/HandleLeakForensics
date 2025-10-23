/*******************************************************************************
 * HandleLeakForensics - Analyseur de Handles Suspects
 *
 * Ayi NEDJIMI Consultants - Forensics & Security Suite
 * Série 3 : Outils Forensics Mémoire & Processus
 *
 * Description : Analyse forensics des handles suspects (named pipes C2,
 *               mutexes persistence, sections mémoire partagées)
 *
 * Fonctionnalités :
 *   - Énumération handles système via NtQuerySystemInformation
 *   - Détection named pipes malveillants (patterns C2)
 *   - Identification mutexes de persistence malware
 *   - Analyse sections mémoire partagées inter-processus
 *   - Résolution noms handles avec NtQueryObject
 *   - Export rapport CSV UTF-8 BOM
 *
 * Compilation : Voir go.bat
 ******************************************************************************/

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <psapi.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <sstream>
#include <fstream>
#include <iomanip>
#include <algorithm>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ntdll.lib")

// Constantes
#define WM_SCAN_COMPLETE (WM_USER + 1)
#define IDC_LISTVIEW 1001
#define IDC_BTN_SCAN 1002
#define IDC_BTN_FILTER 1003
#define IDC_BTN_EXPORT 1004
#define IDC_STATUS 1005
#define IDC_CHECK_FILTER 1006

// Structures NT undocumented
#define SystemHandleInformation 16
#define ObjectNameInformation 1

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO {
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR ObjectTypeIndex;
    UCHAR HandleAttributes;
    USHORT HandleValue;
    PVOID Object;
    ULONG GrantedAccess;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO, *PSYSTEM_HANDLE_TABLE_ENTRY_INFO;

typedef struct _SYSTEM_HANDLE_INFORMATION {
    ULONG NumberOfHandles;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO Handles[1];
} SYSTEM_HANDLE_INFORMATION, *PSYSTEM_HANDLE_INFORMATION;

// RAII Handle Wrapper
class AutoHandle {
    HANDLE h;
public:
    AutoHandle(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~AutoHandle() { if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h); }
    operator HANDLE() const { return h; }
    HANDLE* operator&() { return &h; }
    HANDLE get() const { return h; }
    bool isValid() const { return h != INVALID_HANDLE_VALUE && h != NULL; }
};

// Structure Handle Info
struct HandleInfo {
    DWORD pid;
    std::wstring processName;
    std::wstring handleType;
    std::wstring handleName;
    ULONG access;
    bool isSuspicious;
    std::wstring notes;
};

// Globales
HWND g_hListView = NULL;
HWND g_hStatus = NULL;
HWND g_hCheckFilter = NULL;
std::vector<HandleInfo> g_handles;
std::mutex g_mutex;
std::wofstream g_logFile;

// Prototypes
LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
void InitListView(HWND hList);
void Log(const std::wstring& message);
void ScanHandles();
void FilterSuspicious();
void ExportToCSV();
std::wstring GetProcessName(DWORD pid);
std::wstring GetHandleTypeName(UCHAR typeIndex);
std::wstring GetHandleName(HANDLE hProcess, HANDLE hHandle);
bool IsSuspiciousPipe(const std::wstring& pipeName);
bool IsSuspiciousMutex(const std::wstring& mutexName);
bool IsSuspiciousSection(const std::wstring& sectionName);

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser log
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logPath = std::wstring(tempPath) + L"WinTools_HandleLeakForensics_log.txt";
    g_logFile.open(logPath, std::ios::app);
    g_logFile.imbue(std::locale(g_logFile.getloc(), new std::codecvt_utf8<wchar_t>));

    Log(L"========== HandleLeakForensics - Démarrage ==========");

    // Activer privilège SeDebugPrivilege
    HANDLE hToken;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &hToken)) {
        TOKEN_PRIVILEGES tp;
        LUID luid;
        LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &luid);
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
        CloseHandle(hToken);
    }

    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icex = { sizeof(INITCOMMONCONTROLSEX), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icex);

    // Classe de fenêtre
    WNDCLASSEXW wc = { sizeof(WNDCLASSEXW) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"HandleLeakForensicsClass";
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.hIconSm = LoadIcon(NULL, IDI_APPLICATION);

    if (!RegisterClassExW(&wc)) {
        MessageBoxW(NULL, L"Échec d'enregistrement de la classe!", L"Erreur", MB_ICONERROR);
        return 1;
    }

    // Créer fenêtre
    HWND hWnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        wc.lpszClassName,
        L"Handle Leak Forensics - Ayi NEDJIMI Consultants",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1300, 700,
        NULL, NULL, hInstance, NULL
    );

    if (!hWnd) {
        MessageBoxW(NULL, L"Échec de création de fenêtre!", L"Erreur", MB_ICONERROR);
        return 1;
    }

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    // Boucle de messages
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    g_logFile.close();
    return (int)msg.wParam;
}

// Procédure de fenêtre
LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static HINSTANCE hInst;

    switch (msg) {
    case WM_CREATE: {
        hInst = ((LPCREATESTRUCT)lParam)->hInstance;

        // ListView
        g_hListView = CreateWindowExW(
            0, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | WS_BORDER,
            10, 10, 1260, 550,
            hWnd, (HMENU)IDC_LISTVIEW, hInst, NULL
        );
        InitListView(g_hListView);

        // Checkbox filtrage
        g_hCheckFilter = CreateWindowW(L"BUTTON", L"Afficher uniquement suspects",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            10, 570, 250, 25, hWnd, (HMENU)IDC_CHECK_FILTER, hInst, NULL);

        // Boutons
        CreateWindowW(L"BUTTON", L"Scanner Handles",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            270, 570, 180, 30, hWnd, (HMENU)IDC_BTN_SCAN, hInst, NULL);

        CreateWindowW(L"BUTTON", L"Filtrer Suspects",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            460, 570, 150, 30, hWnd, (HMENU)IDC_BTN_FILTER, hInst, NULL);

        CreateWindowW(L"BUTTON", L"Exporter CSV",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            620, 570, 150, 30, hWnd, (HMENU)IDC_BTN_EXPORT, hInst, NULL);

        // Barre de statut
        g_hStatus = CreateWindowW(L"STATIC", L"Prêt - Exécuter en tant qu'Administrateur pour meilleurs résultats",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            10, 610, 1260, 20, hWnd, (HMENU)IDC_STATUS, hInst, NULL);

        return 0;
    }

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_BTN_SCAN:
            SetWindowTextW(g_hStatus, L"Scan en cours...");
            std::thread(ScanHandles).detach();
            break;
        case IDC_BTN_FILTER:
            FilterSuspicious();
            break;
        case IDC_BTN_EXPORT:
            ExportToCSV();
            break;
        }
        break;

    case WM_SCAN_COMPLETE:
        SetWindowTextW(g_hStatus, L"Scan terminé");
        break;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// Initialiser ListView
void InitListView(HWND hList) {
    ListView_SetExtendedListViewStyle(hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH };
    const wchar_t* headers[] = { L"PID", L"Processus", L"Type", L"Nom Handle", L"Accès", L"Suspect", L"Notes" };
    int widths[] = { 60, 180, 100, 400, 100, 80, 320 };

    for (int i = 0; i < 7; i++) {
        col.pszText = (LPWSTR)headers[i];
        col.cx = widths[i];
        ListView_InsertColumn(hList, i, &col);
    }
}

// Logging
void Log(const std::wstring& message) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    std::wstringstream ss;
    ss << std::setfill(L'0')
       << std::setw(2) << st.wHour << L":"
       << std::setw(2) << st.wMinute << L":"
       << std::setw(2) << st.wSecond << L" - " << message << std::endl;

    if (g_logFile.is_open()) {
        g_logFile << ss.str();
        g_logFile.flush();
    }
}

// Scanner les handles
void ScanHandles() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_handles.clear();
    ListView_DeleteAllItems(g_hListView);

    Log(L"Début du scan handles système");

    // Allouer buffer pour SystemHandleInformation
    ULONG bufferSize = 0x100000; // 1 MB initial
    std::vector<BYTE> buffer(bufferSize);
    NTSTATUS status;

    typedef NTSTATUS(WINAPI* PNtQuerySystemInformation)(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength
    );

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto NtQuerySystemInformation = (PNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");

    if (!NtQuerySystemInformation) {
        Log(L"ERREUR: NtQuerySystemInformation introuvable");
        return;
    }

    // Obtenir la liste des handles
    while ((status = NtQuerySystemInformation(SystemHandleInformation, buffer.data(), bufferSize, NULL)) == STATUS_INFO_LENGTH_MISMATCH) {
        bufferSize *= 2;
        buffer.resize(bufferSize);
    }

    if (status != 0) {
        Log(L"ERREUR: NtQuerySystemInformation échoué");
        return;
    }

    auto handleInfo = (PSYSTEM_HANDLE_INFORMATION)buffer.data();
    Log(L"Nombre de handles système: " + std::to_wstring(handleInfo->NumberOfHandles));

    // Analyser chaque handle
    for (ULONG i = 0; i < handleInfo->NumberOfHandles; i++) {
        auto& handle = handleInfo->Handles[i];

        // Filtrer types intéressants (File=28, Mutant=17, Event=12, Section=27 sur Win10)
        // Ces valeurs varient selon version Windows - on collecte tout

        std::wstring typeName = GetHandleTypeName(handle.ObjectTypeIndex);

        // Filtrer uniquement types forensics pertinents
        if (typeName != L"File" && typeName != L"Mutant" &&
            typeName != L"Event" && typeName != L"Section") {
            continue;
        }

        HandleInfo info;
        info.pid = handle.UniqueProcessId;
        info.processName = GetProcessName(handle.UniqueProcessId);
        info.handleType = typeName;
        info.access = handle.GrantedAccess;
        info.isSuspicious = false;

        // Dupliquer handle pour interrogation
        AutoHandle hProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, handle.UniqueProcessId);
        if (hProcess.isValid()) {
            HANDLE hDup = NULL;
            if (DuplicateHandle(hProcess, (HANDLE)(ULONG_PTR)handle.HandleValue,
                                GetCurrentProcess(), &hDup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {

                info.handleName = GetHandleName(hProcess, hDup);
                CloseHandle(hDup);

                // Détection patterns suspects
                if (typeName == L"File") {
                    info.isSuspicious = IsSuspiciousPipe(info.handleName);
                    if (info.isSuspicious) {
                        info.notes = L"Pattern C2 détecté";
                    }
                }
                else if (typeName == L"Mutant") {
                    info.isSuspicious = IsSuspiciousMutex(info.handleName);
                    if (info.isSuspicious) {
                        info.notes = L"Mutex de persistence malware";
                    }
                }
                else if (typeName == L"Section") {
                    info.isSuspicious = IsSuspiciousSection(info.handleName);
                    if (info.isSuspicious) {
                        info.notes = L"Section mémoire partagée inter-processus";
                    }
                }
            }
        }

        g_handles.push_back(info);
    }

    // Remplir ListView
    bool filterSuspicious = (Button_GetCheck(g_hCheckFilter) == BST_CHECKED);

    int index = 0;
    for (const auto& info : g_handles) {
        if (filterSuspicious && !info.isSuspicious) continue;

        LVITEMW item = { LVIF_TEXT };
        item.iItem = index++;

        std::wstring pidStr = std::to_wstring(info.pid);
        item.pszText = (LPWSTR)pidStr.c_str();
        ListView_InsertItem(g_hListView, &item);

        ListView_SetItemText(g_hListView, item.iItem, 1, (LPWSTR)info.processName.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 2, (LPWSTR)info.handleType.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 3, (LPWSTR)info.handleName.c_str());

        std::wstringstream accessSS;
        accessSS << L"0x" << std::hex << std::uppercase << info.access;
        std::wstring accessStr = accessSS.str();
        ListView_SetItemText(g_hListView, item.iItem, 4, (LPWSTR)accessStr.c_str());

        std::wstring suspStr = info.isSuspicious ? L"OUI" : L"NON";
        ListView_SetItemText(g_hListView, item.iItem, 5, (LPWSTR)suspStr.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 6, (LPWSTR)info.notes.c_str());
    }

    Log(L"Scan terminé: " + std::to_wstring(g_handles.size()) + L" handle(s) collecté(s)");
    PostMessage(GetParent(g_hListView), WM_SCAN_COMPLETE, 0, 0);
}

// Obtenir nom processus
std::wstring GetProcessName(DWORD pid) {
    if (pid == 0) return L"System Idle";
    if (pid == 4) return L"System";

    AutoHandle hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProcess.isValid()) return L"<Accès refusé>";

    wchar_t name[MAX_PATH];
    DWORD size = MAX_PATH;
    if (QueryFullProcessImageNameW(hProcess, 0, name, &size)) {
        std::wstring fullPath = name;
        size_t pos = fullPath.find_last_of(L"\\");
        return (pos != std::wstring::npos) ? fullPath.substr(pos + 1) : fullPath;
    }

    return L"<Inconnu>";
}

// Obtenir nom de type handle
std::wstring GetHandleTypeName(UCHAR typeIndex) {
    // Mapping approximatif (varie selon version Windows)
    // Sur Windows 10 x64: File=28, Mutant=17, Event=12, Section=27
    static const wchar_t* types[] = {
        L"Unknown", L"Type1", L"Directory", L"SymbolicLink", L"Token", L"Job",
        L"Process", L"Thread", L"Event", L"EventPair", L"Mutant", L"Callback",
        L"Semaphore", L"Timer", L"Profile", L"KeyedEvent", L"WindowStation",
        L"Desktop", L"TpWorkerFactory", L"Adapter", L"Controller", L"Device",
        L"Driver", L"IoCompletion", L"File", L"TmTm", L"TmTx", L"TmRm",
        L"TmEn", L"Section", L"Session", L"Key", L"ALPC Port", L"PowerRequest",
        L"WmiGuid", L"EtwRegistration", L"EtwConsumer", L"FilterConnectionPort",
        L"FilterCommunicationPort", L"PcwObject"
    };

    if (typeIndex < sizeof(types) / sizeof(types[0])) {
        return types[typeIndex];
    }

    return L"Type" + std::to_wstring(typeIndex);
}

// Obtenir nom handle
std::wstring GetHandleName(HANDLE hProcess, HANDLE hHandle) {
    typedef NTSTATUS(WINAPI* PNtQueryObject)(
        HANDLE Handle,
        ULONG ObjectInformationClass,
        PVOID ObjectInformation,
        ULONG ObjectInformationLength,
        PULONG ReturnLength
    );

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    auto NtQueryObject = (PNtQueryObject)GetProcAddress(hNtdll, "NtQueryObject");

    if (!NtQueryObject) return L"";

    BYTE buffer[4096];
    ULONG returnLength;

    // NtQueryObject peut bloquer sur certains handles - timeout implicite
    NTSTATUS status = NtQueryObject(hHandle, (OBJECT_INFORMATION_CLASS)ObjectNameInformation,
                                     buffer, sizeof(buffer), &returnLength);

    if (status == 0) {
        auto nameInfo = (PUNICODE_STRING)buffer;
        if (nameInfo->Length > 0 && nameInfo->Buffer) {
            return std::wstring(nameInfo->Buffer, nameInfo->Length / sizeof(wchar_t));
        }
    }

    return L"";
}

// Détecter named pipe suspect
bool IsSuspiciousPipe(const std::wstring& pipeName) {
    if (pipeName.empty()) return false;

    // Patterns C2 connus
    std::vector<std::wstring> c2Patterns = {
        L"\\Device\\NamedPipe\\msagent_",
        L"\\Device\\NamedPipe\\MSSE-",
        L"\\Device\\NamedPipe\\postex_",
        L"\\Device\\NamedPipe\\status_",
        L"\\Device\\NamedPipe\\SearchTextHarvester",
        L"\\Device\\NamedPipe\\dce_",
        L"\\Device\\NamedPipe\\ntsvcs",
        L"\\Device\\NamedPipe\\scerpc"
    };

    for (const auto& pattern : c2Patterns) {
        if (pipeName.find(pattern) != std::wstring::npos) {
            return true;
        }
    }

    // Patterns génériques suspects (UUID aléatoires, noms longs)
    if (pipeName.length() > 100) return true;

    // Compter chiffres hexadécimaux (UUID-like)
    int hexCount = 0;
    for (wchar_t c : pipeName) {
        if ((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F')) {
            hexCount++;
        }
    }

    return (hexCount > 20); // Probable UUID/GUID
}

// Détecter mutex suspect
bool IsSuspiciousMutex(const std::wstring& mutexName) {
    if (mutexName.empty()) return false;

    // Mutexes malware connus
    std::vector<std::wstring> malwareMutexes = {
        L"Global\\",
        L"\\BaseNamedObjects\\3749282D-",
        L"\\Sessions\\1\\BaseNamedObjects\\Local\\",
        L"DC_MUTEX",
        L"BKDR",
        L"_SAIR_",
        L"Shodi",
        L"Gh0st",
        L"xtrat"
    };

    for (const auto& pattern : malwareMutexes) {
        if (mutexName.find(pattern) != std::wstring::npos) {
            // Exclure mutexes légitimes Microsoft
            if (mutexName.find(L"Microsoft") != std::wstring::npos ||
                mutexName.find(L"Windows") != std::wstring::npos) {
                return false;
            }
            return true;
        }
    }

    return false;
}

// Détecter section mémoire suspecte
bool IsSuspiciousSection(const std::wstring& sectionName) {
    if (sectionName.empty()) return false;

    // Sections partagées inter-processus
    if (sectionName.find(L"\\BaseNamedObjects\\") != std::wstring::npos) {
        // Exclure sections système légitimes
        if (sectionName.find(L"ShimSharedMemory") != std::wstring::npos ||
            sectionName.find(L"windows_shell") != std::wstring::npos) {
            return false;
        }
        return true;
    }

    return false;
}

// Filtrer suspects
void FilterSuspicious() {
    ListView_DeleteAllItems(g_hListView);

    int index = 0;
    for (const auto& info : g_handles) {
        if (!info.isSuspicious) continue;

        LVITEMW item = { LVIF_TEXT };
        item.iItem = index++;

        std::wstring pidStr = std::to_wstring(info.pid);
        item.pszText = (LPWSTR)pidStr.c_str();
        ListView_InsertItem(g_hListView, &item);

        ListView_SetItemText(g_hListView, item.iItem, 1, (LPWSTR)info.processName.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 2, (LPWSTR)info.handleType.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 3, (LPWSTR)info.handleName.c_str());

        std::wstringstream accessSS;
        accessSS << L"0x" << std::hex << std::uppercase << info.access;
        std::wstring accessStr = accessSS.str();
        ListView_SetItemText(g_hListView, item.iItem, 4, (LPWSTR)accessStr.c_str());

        ListView_SetItemText(g_hListView, item.iItem, 5, L"OUI");
        ListView_SetItemText(g_hListView, item.iItem, 6, (LPWSTR)info.notes.c_str());
    }

    std::wstring msg = L"Filtrage terminé: " + std::to_wstring(index) + L" handle(s) suspect(s)";
    SetWindowTextW(g_hStatus, msg.c_str());
    Log(msg);
}

// Export CSV
void ExportToCSV() {
    wchar_t filename[MAX_PATH] = L"handle_forensics.csv";

    OPENFILENAMEW ofn = { sizeof(OPENFILENAMEW) };
    ofn.hwndOwner = GetParent(g_hListView);
    ofn.lpstrFilter = L"CSV Files\0*.csv\0All Files\0*.*\0";
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) return;

    std::wofstream csvFile(filename, std::ios::binary);

    // UTF-8 BOM
    const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    csvFile.write((wchar_t*)bom, sizeof(bom));
    csvFile.imbue(std::locale(csvFile.getloc(), new std::codecvt_utf8<wchar_t, 0x10ffff, std::consume_header>));

    // En-têtes
    csvFile << L"PID,Processus,Type,NomHandle,Accès,Suspect,Notes\n";

    // Données
    for (const auto& info : g_handles) {
        csvFile << info.pid << L","
                << L"\"" << info.processName << L"\","
                << L"\"" << info.handleType << L"\","
                << L"\"" << info.handleName << L"\","
                << L"0x" << std::hex << std::uppercase << info.access << L","
                << (info.isSuspicious ? L"OUI" : L"NON") << L","
                << L"\"" << info.notes << L"\"\n";
    }

    csvFile.close();

    std::wstring msg = L"Export CSV terminé: " + std::wstring(filename);
    MessageBoxW(GetParent(g_hListView), msg.c_str(), L"Succès", MB_ICONINFORMATION);
    Log(msg);
}
