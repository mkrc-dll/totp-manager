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
    for (char c : s) if (isalnum((unsigned char)c)) r += (char)toupper((unsigned char)c);
    return r;
}

static bool isValidKey(const std::string &s) {
    std::string n = normalizeKey(s);
    if (n.size() < 16) return false;
    for (char c : n) if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) return false;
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
        if (bits >= 8) { out.push_back((uint8_t)(buffer >> (bits - 8))); bits -= 8; }
    }
    return out;
}

static std::vector<uint8_t> sha1(const std::vector<uint8_t> &data) {
    BCRYPT_ALG_HANDLE hAlg; BCRYPT_HASH_HANDLE hHash; UCHAR hash[20];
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
    for (size_t i = 0; i < B; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5C; }
    std::vector<uint8_t> inner = ipad; inner.insert(inner.end(), msg.begin(), msg.end());
    auto ih = sha1(inner);
    std::vector<uint8_t> outer = opad; outer.insert(outer.end(), ih.begin(), ih.end());
    return sha1(outer);
}

static std::string generateTOTP(const std::string &secret) {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui; ui.LowPart = ft.dwLowDateTime; ui.HighPart = ft.dwHighDateTime;
    uint64_t sec = (ui.QuadPart / 10000000ULL) - 11644473600ULL;
    uint64_t counter = sec / 30;
    std::vector<uint8_t> msg(8);
    for (int i = 7; i >= 0; i--) { msg[i] = (uint8_t)(counter & 0xFF); counter >>= 8; }
    auto hash = hmacSha1(fromBase32(secret), msg);
    int offset = hash[hash.size() - 1] & 0x0F;
    uint32_t binary = ((hash[offset] & 0x7F) << 24) | ((hash[offset + 1] & 0xFF) << 16) |
                      ((hash[offset + 2] & 0xFF) << 8) | (hash[offset + 3] & 0xFF);
    char buf[8]; snprintf(buf, sizeof(buf), "%06u", binary % 1000000);
    return std::string(buf);
}

static int remainingSeconds() {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui; ui.LowPart = ft.dwLowDateTime; ui.HighPart = ft.dwHighDateTime;
    uint64_t sec = (ui.QuadPart / 10000000ULL) - 11644473600ULL;
    return 30 - (int)(sec % 30);
}

static std::string configPath() {
    char *appdata = nullptr; size_t len = 0; _dupenv_s(&appdata, &len, "APPDATA");
    std::string dir = appdata ? appdata : "."; free(appdata);
    dir += "\\totp-manager"; CreateDirectoryA(dir.c_str(), NULL);
    return dir + "\\keys.txt";
}

static void loadEntry(std::string &secret) {
    std::ifstream f(configPath()); std::string line;
    if (std::getline(f, line)) {
        auto pos = line.find('|');
        if (pos != std::string::npos) secret = line.substr(pos + 1);
    }
}

static void saveEntry(const std::string &secret) {
    std::ofstream f(configPath(), std::ios::trunc);
    f << "1|" << secret << "\n";
}

static HWND g_input;
static HFONT g_fontBig, g_fontName, g_fontInput, g_fontBtn;
static std::string g_secret;
static RECT g_genRect, g_copyRect, g_delRect, g_cardRect;
static bool g_hasEntry = false;
static bool g_toastVisible = false;
static int g_toastTicks = 0;

static std::wstring toWide(const std::string &s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], len);
    return w;
}

static void addKey(HWND hwnd) {
    wchar_t wbuf[256]; GetWindowTextW(g_input, wbuf, 256);
    int len = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, NULL, 0, NULL, NULL);
    std::string buf(len > 0 ? len - 1 : 0, '\0');
    if (len > 1) WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, &buf[0], len, NULL, NULL);
    if (!isValidKey(buf)) {
        MessageBoxW(hwnd, L"Неверный формат ключа Base32", L"Ошибка", MB_ICONWARNING);
        return;
    }
    g_secret = normalizeKey(buf);
    g_hasEntry = true;
    saveEntry(g_secret);
    SetWindowTextW(g_input, L"");
    InvalidateRect(hwnd, NULL, TRUE);
}

static void copyOtp(HWND hwnd) {
    if (!g_hasEntry) return;
    std::string otp = generateTOTP(g_secret);
    if (OpenClipboard(hwnd)) {
        EmptyClipboard();
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, otp.size() + 1);
        memcpy(GlobalLock(h), otp.c_str(), otp.size() + 1);
        GlobalUnlock(h);
        SetClipboardData(CF_TEXT, h);
        CloseClipboard();
    }
    g_toastVisible = true; g_toastTicks = 2;
    InvalidateRect(hwnd, NULL, FALSE);
}

static void drawTrash(HDC hdc, RECT r) {
    int cx = (r.left + r.right) / 2;
    int cy = (r.top + r.bottom) / 2;
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(224, 224, 224));
    HGDIOBJ old = SelectObject(hdc, pen);
    MoveToEx(hdc, cx - 5, cy - 5, NULL); LineTo(hdc, cx + 5, cy - 5);
    MoveToEx(hdc, cx - 2, cy - 7, NULL); LineTo(hdc, cx + 2, cy - 7);
    MoveToEx(hdc, cx - 4, cy - 4, NULL); LineTo(hdc, cx - 3, cy + 6);
    MoveToEx(hdc, cx + 4, cy - 4, NULL); LineTo(hdc, cx + 3, cy + 6);
    MoveToEx(hdc, cx - 3, cy + 6, NULL); LineTo(hdc, cx + 3, cy + 6);
    SelectObject(hdc, old);
    DeleteObject(pen);
}

static void paintAll(HWND hwnd) {
    PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc; GetClientRect(hwnd, &rc);
    HBRUSH bg = CreateSolidBrush(RGB(30, 30, 30)); FillRect(hdc, &rc, bg); DeleteObject(bg);

    // Кнопка «Сгенерировать код ответа»
    RECT btn = { 10, 48, rc.right - 10, 80 };
    HBRUSH btnBg = CreateSolidBrush(RGB(42, 42, 42));
    FillRect(hdc, &btn, btnBg); DeleteObject(btnBg);
    HPEN btnPen = CreatePen(PS_SOLID, 1, RGB(68, 68, 68));
    HGDIOBJ oldPen = SelectObject(hdc, btnPen);
    MoveToEx(hdc, btn.left, btn.top, NULL);
    LineTo(hdc, btn.right, btn.top);
    LineTo(hdc, btn.right, btn.bottom);
    LineTo(hdc, btn.left, btn.bottom);
    LineTo(hdc, btn.left, btn.top);
    SelectObject(hdc, oldPen);
    DeleteObject(btnPen);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(224, 224, 224));
    SelectObject(hdc, g_fontBtn);
    {
        SIZE sz;
        GetTextExtentPoint32W(hdc, L"Сгенерировать код ответа", 24, &sz);
        int tx = btn.left + (btn.right - btn.left - sz.cx) / 2;
        int ty = btn.top + (btn.bottom - btn.top - sz.cy) / 2;
        TextOutW(hdc, tx, ty, L"Сгенерировать код ответа", 24);
    }
    g_genRect = btn;

    if (g_hasEntry) {
        RECT card = { 10, 88, rc.right - 10, rc.bottom - 10 };
        HBRUSH cardBg = CreateSolidBrush(RGB(37, 37, 37));
        HPEN cardPen = CreatePen(PS_SOLID, 1, RGB(58, 58, 58));
        HGDIOBJ ob = SelectObject(hdc, cardBg), op = SelectObject(hdc, cardPen);
        RoundRect(hdc, card.left, card.top, card.right, card.bottom, 12, 12);
        SelectObject(hdc, ob); SelectObject(hdc, op);
        DeleteObject(cardBg); DeleteObject(cardPen);

        std::string otp = generateTOTP(g_secret);
        std::string pretty = otp.substr(0, 3) + " " + otp.substr(3);
        std::wstring wcode = toWide(pretty);
        SetTextColor(hdc, RGB(255, 255, 255));
        SelectObject(hdc, g_fontBig);
        TextOutW(hdc, card.left + 14, card.top + 10, wcode.c_str(), (int)wcode.size());

        RECT copyR = { card.right - 136, card.top + 10, card.right - 40, card.top + 40 };
        HBRUSH copyBg = CreateSolidBrush(RGB(42, 42, 42)); FillRect(hdc, &copyR, copyBg); DeleteObject(copyBg);
        HPEN copyPen = CreatePen(PS_SOLID, 1, RGB(68, 68, 68));
        SelectObject(hdc, copyPen);
        MoveToEx(hdc, copyR.left, copyR.top, NULL);
        LineTo(hdc, copyR.right, copyR.top);
        LineTo(hdc, copyR.right, copyR.bottom);
        LineTo(hdc, copyR.left, copyR.bottom);
        LineTo(hdc, copyR.left, copyR.top);
        DeleteObject(copyPen);
        SetTextColor(hdc, RGB(224, 224, 224));
        SelectObject(hdc, g_fontBtn);
        TextOutW(hdc, copyR.left + 10, copyR.top + 8, L"Скопировать", 11);
        g_copyRect = copyR;

        RECT delR = { card.right - 32, card.top + 10, card.right - 4, card.top + 38 };
        drawTrash(hdc, delR);
        g_delRect = delR;

        int rem = remainingSeconds();
        RECT bar = { card.left + 14, card.top + 54, card.right - 14, card.top + 60 };
        HBRUSH barBg = CreateSolidBrush(RGB(42, 42, 42)); FillRect(hdc, &bar, barBg); DeleteObject(barBg);
        RECT fill = { bar.left, bar.top, bar.left + (bar.right - bar.left) * rem / 30, bar.bottom };
        HBRUSH barFill = CreateSolidBrush(RGB(224, 90, 90)); FillRect(hdc, &fill, barFill); DeleteObject(barFill);

        SetTextColor(hdc, RGB(158, 158, 158)); SelectObject(hdc, g_fontName);
        std::wstring wrem = toWide("Код будет действителен еще: " + std::to_string(rem) + " сек.");
        TextOutW(hdc, card.left + 14, card.top + 72, wrem.c_str(), (int)wrem.size());

        g_cardRect = card;
    }

    if (g_toastVisible) {
        RECT t = { rc.right / 2 - 60, rc.bottom - 36, rc.right / 2 + 60, rc.bottom - 12 };
        HBRUSH tb = CreateSolidBrush(RGB(46, 125, 50)); FillRect(hdc, &t, tb); DeleteObject(tb);
        SetTextColor(hdc, RGB(255, 255, 255)); SelectObject(hdc, g_fontName);
        TextOutW(hdc, t.left + 28, t.top + 4, L"Скопировано", 11);
    }

    EndPaint(hwnd, &ps);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_fontName = CreateFontA(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");
        g_fontBig = CreateFontA(30, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");
        g_fontInput = CreateFontA(17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");
        g_fontBtn = CreateFontA(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Segoe UI");

        g_input = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_CENTER,
            10, 10, 400, 24, hwnd, (HMENU)1001, NULL, NULL);
        SendMessageA(g_input, WM_SETFONT, (WPARAM)g_fontInput, TRUE);
        SendMessageW(g_input, EM_SETCUEBANNER, 0, (LPARAM)L"Вставьте ключ настройки Aspia");
        SendMessageW(g_input, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(8, 8));

        HICON hIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), L"IDI_ICON1", IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR);
        if (hIcon) {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hIcon);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)hIcon);
        }

        loadEntry(g_secret);
        g_hasEntry = !g_secret.empty();

        SetTimer(hwnd, 1, 1000, NULL);
        return 0;
    }
    case WM_LBUTTONDOWN: {
        POINT pt = { LOWORD(lp), HIWORD(lp) };
        if (PtInRect(&g_genRect, pt)) {
            addKey(hwnd);
            return 0;
        }
        if (g_hasEntry) {
            if (PtInRect(&g_delRect, pt)) {
                g_secret.clear();
                g_hasEntry = false;
                saveEntry("");
                InvalidateRect(hwnd, NULL, TRUE);
                return 0;
            }
            if (PtInRect(&g_copyRect, pt)) {
                copyOtp(hwnd);
                return 0;
            }
        }
        return 0;
    }
    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wp;
        SetTextColor(hdc, RGB(255, 255, 255));
        SetBkColor(hdc, RGB(42, 42, 42));
        static HBRUSH brush = CreateSolidBrush(RGB(42, 42, 42));
        return (LRESULT)brush;
    }
    case WM_TIMER:
        if (wp == 1) {
            if (g_toastVisible) { if (--g_toastTicks <= 0) g_toastVisible = false; }
            InvalidateRect(hwnd, NULL, FALSE);
        }
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        paintAll(hwnd);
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

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = L"TotpManagerWnd";
    wc.hIcon = (HICON)LoadImageW(hInst, L"IDI_ICON1", IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_DEFAULTCOLOR);
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(0, L"TotpManagerWnd", L"TOTP Manager",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 440, 230, NULL, NULL, hInst, NULL);
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
