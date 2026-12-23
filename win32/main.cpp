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

// --- Base32 + TOTP ---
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

static int remainingSeconds() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    uint64_t sec = (ui.QuadPart / 10000000ULL) - 11644473600ULL;
    return 30 - (int)(sec % 30);
}

// --- Storage ---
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

// --- GUI ---
static std::vector<std::pair<std::string, std::string>> g_entries;
static HWND g_input, g_addBtn, g_scroll, g_cards, g_toast = nullptr;
static HFONT g_fontSmall, g_fontBig, g_fontName;
static int g_scrollPos = 0;

static std::wstring toWide(const std::string &s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    return w;
}

static void showToast(HWND hwnd) {
    if (g_toast) DestroyWindow(g_toast);
    g_toast = CreateWindowExW(0, L"STATIC", L"Скопировано",
        WS_CHILD | WS_VISIBLE | SS_CENTER, 120, 6, 120, 24, hwnd, NULL, NULL, NULL);
    SendMessageA(g_toast, WM_SETFONT, (WPARAM)g_fontSmall, TRUE);
    SetTimer(hwnd, 2, 1200, NULL);
}

static void refreshCards(HWND hwnd) {
    if (g_cards) DestroyWindow(g_cards);
    g_cards = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE,
        0, 0, 10, 10, g_scroll, NULL, NULL, NULL);

    int y = 0;
    for (size_t i = 0; i < g_entries.size(); i++) {
        const auto &e = g_entries[i];
        std::string otp = generateTOTP(e.second);
        std::string pretty = otp.substr(0, 3) + " " + otp.substr(3);

        // Карточка
        HWND card = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_NOTIFY,
            8, y, 320, 90, g_cards, (HMENU)(int)(1000 + i), NULL, NULL);
        SendMessageA(card, WM_SETFONT, (WPARAM)g_fontBig, TRUE);

        HWND name = CreateWindowExW(0, L"STATIC", toWide(e.first).c_str(),
            WS_CHILD | WS_VISIBLE, 10, 6, 220, 18, card, NULL, NULL, NULL);
        SendMessageA(name, WM_SETFONT, (WPARAM)g_fontName, TRUE);

        HWND code = CreateWindowExW(0, L"STATIC", toWide(pretty).c_str(),
            WS_CHILD | WS_VISIBLE, 10, 26, 240, 40, card, NULL, NULL, NULL);
        SendMessageA(code, WM_SETFONT, (WPARAM)g_fontBig, TRUE);

        HWND del = CreateWindowExW(0, L"BUTTON", L"🗑",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 282, 6, 28, 24, card, (HMENU)(int)(2000 + i), NULL, NULL);
        SendMessageA(del, WM_SETFONT, (WPARAM)g_fontSmall, TRUE);

        // Полоска времени
        HWND bar = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD | WS_VISIBLE,
            10, 68, 300, 8, card, NULL, NULL, NULL);
        SendMessageA(bar, PBM_SETRANGE, 0, MAKELPARAM(0, 30));
        SendMessageA(bar, PBM_SETPOS, remainingSeconds(), 0);

        y += 100;
    }
    SetWindowPos(g_cards, NULL, 0, 0, 340, y + 10, SWP_NOZORDER);
    SetWindowPos(g_scroll, NULL, 10, 48, 340, 250, SWP_NOZORDER);
    ShowWindow(g_cards, SW_SHOW);
}

static void updateTimerValues(HWND hwnd) {
    // перерисовываем карточки (упрощённо: просто обновляем текст кодов)
    // Для простоты — пересоздаём карточки
    refreshCards(hwnd);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_fontSmall = CreateFontA(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");
        g_fontName = CreateFontA(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");
        g_fontBig = CreateFontA(26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");

        g_input = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            10, 10, 280, 28, hwnd, (HMENU)1001, NULL, NULL);
        SendMessageA(g_input, WM_SETFONT, (WPARAM)g_fontSmall, TRUE);
        SendMessageW(g_input, EM_SETCUEBANNER, 0, (LPARAM)L"Вставьте ключ настройки");

        g_addBtn = CreateWindowExW(0, L"BUTTON", L"+", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            300, 10, 36, 28, hwnd, (HMENU)1002, NULL, NULL);
        SendMessageA(g_addBtn, WM_SETFONT, (WPARAM)g_fontSmall, TRUE);

        g_scroll = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL,
            10, 48, 340, 250, hwnd, NULL, NULL, NULL);

        refreshCards(hwnd);
        SetTimer(hwnd, 1, 1000, NULL);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == 1002) {
            wchar_t wbuf[256];
            GetWindowTextW(g_input, wbuf, 256);
            int len = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, NULL, 0, NULL, NULL);
            std::string buf(len > 0 ? len - 1 : 0, '\0');
            if (len > 1) WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, &buf[0], len, NULL, NULL);
            if (!isValidKey(buf)) {
                MessageBoxW(hwnd, L"Неверный формат ключа Base32", L"Ошибка", MB_ICONWARNING);
                break;
            }
            std::string secret = normalizeKey(buf);
            std::string name = "Ключ " + std::to_string(g_entries.size() + 1);
            g_entries.push_back({ name, secret });
            saveAll(g_entries);
            SetWindowTextW(g_input, L"");
            refreshCards(hwnd);
        } else if (id >= 1000 && id < 1000 + (int)g_entries.size()) {
            int idx = id - 1000;
            std::string otp = generateTOTP(g_entries[idx].second);
            if (OpenClipboard(hwnd)) {
                EmptyClipboard();
                HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, otp.size() + 1);
                memcpy(GlobalLock(h), otp.c_str(), otp.size() + 1);
                GlobalUnlock(h);
                SetClipboardData(CF_TEXT, h);
                CloseClipboard();
            }
            showToast(hwnd);
        } else if (id >= 2000 && id < 2000 + (int)g_entries.size()) {
            int idx = id - 2000;
            g_entries.erase(g_entries.begin() + idx);
            saveAll(g_entries);
            refreshCards(hwnd);
        }
        return 0;
    }
    case WM_TIMER:
        if (wp == 1) {
            refreshCards(hwnd);
        } else if (wp == 2) {
            KillTimer(hwnd, 2);
            if (g_toast) { DestroyWindow(g_toast); g_toast = nullptr; }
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
    wc.hbrBackground = CreateSolidBrush(RGB(30, 30, 30));
    wc.lpszClassName = L"TotpManagerWnd";
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, L"TotpManagerWnd", L"TOTP Manager",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 380, 360, NULL, NULL, hInst, NULL);
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
