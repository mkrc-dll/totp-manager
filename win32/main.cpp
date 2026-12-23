#include <cstdint>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <bcrypt.h>
#include <string>
#include <vector>
#include <fstream>
#include <cstdio>
#include <cstring>
#include <cctype>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

static std::string normalizeKey(const std::string &s) {
    std::string r;
    for (char c : s) {
        if (isalnum((unsigned char)c)) r += (char)toupper((unsigned char)c);
    }
    return r;
}

static bool isValidKey(const std::string &s) {
    std::string n = normalizeKey(s);
    if (n.size() < 16) return false;
    for (char c : n) {
        if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) return false;
    }
    return true;
}

static std::vector<uint8_t> fromBase32(const std::string &s) {
    std::string n = normalizeKey(s);
    std::vector<uint8_t> out;
    int buffer = 0, bits = 0;
    for (char c : n) {
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= '2' && c <= '7') v = 26 + c - '2';
        else continue;
        buffer = (buffer << 5) | v;
        bits += 5;
        if (bits >= 8) {
            out.push_back((uint8_t)(buffer >> (bits - 8)));
            bits -= 8;
        }
    }
    return out;
}

static std::vector<uint8_t> sha1(const std::vector<uint8_t> &data) {
    BCRYPT_ALG_HANDLE hAlg;
    BCRYPT_HASH_HANDLE hHash;
    UCHAR hash[20];
    BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA1_ALGORITHM, NULL, 0);
    BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    BCryptHashData(hHash, (PUCHAR)data.data(), (ULONG)data.size(), 0);
    BCryptFinishHash(hHash, hash, 20, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return std::vector<uint8_t>(hash, hash + 20);
}

static std::vector<uint8_t> hmacSha1(const std::vector<uint8_t> &key, const std::vector<uint8_t> &msg) {
    const size_t B = 64;
    std::vector<uint8_t> k = key;
    if (k.size() > B) k = sha1(k);
    k.resize(B, 0);
    std::vector<uint8_t> ipad(B), opad(B);
    for (size_t i = 0; i < B; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }
    std::vector<uint8_t> inner = ipad;
    inner.insert(inner.end(), msg.begin(), msg.end());
    auto ih = sha1(inner);
    std::vector<uint8_t> outer = opad;
    outer.insert(outer.end(), ih.begin(), ih.end());
    return sha1(outer);
}

static std::string generateTOTP(const std::string &secret) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    uint64_t sec = (ui.QuadPart / 10000000ULL) - 11644473600ULL;
    uint64_t counter = sec / 30;
    std::vector<uint8_t> msg(8);
    for (int i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)(counter & 0xFF);
        counter >>= 8;
    }
    auto key = fromBase32(secret);
    auto hash = hmacSha1(key, msg);
    int offset = hash[hash.size() - 1] & 0x0F;
    uint32_t binary = ((hash[offset] & 0x7F) << 24) |
                      ((hash[offset + 1] & 0xFF) << 16) |
                      ((hash[offset + 2] & 0xFF) << 8) |
                      (hash[offset + 3] & 0xFF);
    uint32_t otp = binary % 1000000;
    char buf[8];
    snprintf(buf, sizeof(buf), "%06u", otp);
    return std::string(buf);
}

static std::string configPath() {
    char *appdata = nullptr;
    size_t len = 0;
    _dupenv_s(&appdata, &len, "APPDATA");
    std::string dir = appdata ? appdata : ".";
    free(appdata);
    dir += "\\totp-manager";
    CreateDirectoryA(dir.c_str(), NULL);
    return dir + "\\keys.txt";
}

static std::vector<std::pair<std::string, std::string>> loadAll() {
    std::vector<std::pair<std::string, std::string>> result;
    std::ifstream f(configPath());
    std::string line;
    while (std::getline(f, line)) {
        auto pos = line.find('|');
        if (pos != std::string::npos)
            result.push_back({ line.substr(0, pos), line.substr(pos + 1) });
    }
    return result;
}

static void saveAll(const std::vector<std::pair<std::string, std::string>> &entries) {
    std::ofstream f(configPath(), std::ios::trunc);
    for (auto &e : entries) f << e.first << "|" << e.second << "\n";
}

static std::vector<std::pair<std::string, std::string>> g_entries;
static HWND g_input, g_list, g_copyToast = nullptr;
static HFONT g_fontSmall, g_fontBig;

static std::wstring toWide(const std::string &s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    return w;
}

static void refreshList() {
    int sel = (int)SendMessageA(g_list, LB_GETCURSEL, 0, 0);
    SendMessageA(g_list, LB_RESETCONTENT, 0, 0);
    for (auto &e : g_entries) {
        std::string otp = generateTOTP(e.second);
        std::string text = e.first + "   " + otp.substr(0, 3) + " " + otp.substr(3);
        std::wstring w = toWide(text);
        SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)w.c_str());
    }
    if (sel >= 0 && sel < (int)g_entries.size())
        SendMessageA(g_list, LB_SETCURSEL, sel, 0);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_fontSmall = CreateFontA(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");
        g_fontBig = CreateFontA(28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");

        g_input = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            10, 10, 280, 28, hwnd, (HMENU)1001, NULL, NULL);
        SendMessageA(g_input, WM_SETFONT, (WPARAM)g_fontSmall, TRUE);
        SendMessageW(g_input, EM_SETCUEBANNER, 0, (LPARAM)L"Вставьте ключ настройки");

        CreateWindowExW(0, L"BUTTON", L"+", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            300, 10, 36, 28, hwnd, (HMENU)1002, NULL, NULL);

        g_list = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_NOTIFY | WS_VSCROLL,
            10, 48, 326, 200, hwnd, (HMENU)1003, NULL, NULL);
        SendMessageA(g_list, WM_SETFONT, (WPARAM)g_fontBig, TRUE);

        refreshList();
        SetTimer(hwnd, 1, 500, NULL);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == 1002) {
            wchar_t wbuf[256];
            GetWindowTextW(g_input, wbuf, 256);
            std::string buf;
            int len = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, NULL, 0, NULL, NULL);
            buf.resize(len);
            WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, &buf[0], len, NULL, NULL);
            if (!isValidKey(buf)) {
                MessageBoxW(hwnd, L"Неверный формат ключа Base32", L"Ошибка", MB_ICONWARNING);
                break;
            }
            std::string secret = normalizeKey(buf);
            std::string name = "Ключ " + std::to_string(g_entries.size() + 1);
            g_entries.push_back({ name, secret });
            saveAll(g_entries);
            SetWindowTextW(g_input, L"");
            refreshList();
        } else if (id == 1003 && HIWORD(wp) == LBN_SELCHANGE) {
            int idx = (int)SendMessageA(g_list, LB_GETCURSEL, 0, 0);
            if (idx >= 0 && idx < (int)g_entries.size()) {
                std::string otp = generateTOTP(g_entries[idx].second);
                if (OpenClipboard(hwnd)) {
                    EmptyClipboard();
                    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, otp.size() + 1);
                    memcpy(GlobalLock(h), otp.c_str(), otp.size() + 1);
                    GlobalUnlock(h);
                    SetClipboardData(CF_TEXT, h);
                    CloseClipboard();
                }
                if (g_copyToast) DestroyWindow(g_copyToast);
                g_copyToast = CreateWindowExW(0, L"STATIC", L"Скопировано",
                    WS_CHILD | WS_VISIBLE | SS_CENTER, 120, 30, 120, 26, hwnd, NULL, NULL, NULL);
                SetTimer(hwnd, 2, 1000, NULL);
            }
        }
        return 0;
    }
    case WM_TIMER:
        if (wp == 1) refreshList();
        else if (wp == 2) {
            KillTimer(hwnd, 2);
            if (g_copyToast) { DestroyWindow(g_copyToast); g_copyToast = nullptr; }
        }
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int nCmdShow) {
    INITCOMMONCONTROLSEX icc{ sizeof(icc), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    g_entries = loadAll();

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TotpManagerWnd";
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, L"TotpManagerWnd", L"TOTP Manager",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 360, 320, NULL, NULL, hInst, NULL);
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
