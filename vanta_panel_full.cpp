// language: C++, file: vanta_panel_full.cpp, runtime: Win32/ComCtl32/WinSock2/WinHTTP, target: Windows 11, MSVC
// *compila con: cl /std:c++20 /O2 /EHsc vanta_panel_full.cpp user32.lib gdi32.lib comctl32.lib ws2_32.lib winhttp.lib*
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <winhttp.h>
#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")

namespace fs = std::filesystem;

namespace {

constexpr const wchar_t* kWindowClass = L"VantaSingleOwnerFullPanel";
constexpr const wchar_t* kRequiredPassword = L"1 2 3 4 5 6 7 8 9 10";
constexpr const char* kLogFilePath = "panel_logs.jsonl";
constexpr const char* kSessionsFilePath = "panel_sessions.jsonl";

enum CtrlId : int {
    // Gate de acceso (sin creacion de cuentas)
    kIdPassBanner = 1001,
    kIdPassLabel,
    kIdPassInput,
    kIdPassSubmit,
    kIdPassStatus,

    // Barra superior y pestanas principales
    kIdTabMain,
    kIdBtnLock,

    // Pestana 0: Build
    kIdBuildOutName,
    kIdBuildHost,
    kIdBuildPort,
    kIdBuildPath,
    kIdBuildPumpMb,
    kIdBuildAutoExec,
    kIdBuildBtnGenFiles,
    kIdBuildBtnCopyCmd,
    kIdBuildOutput,

    // Pestana 1: Logs
    kIdLogsFilter,
    kIdLogsBtnRefresh,
    kIdLogsBtnExport,
    kIdLogsBtnClear,
    kIdLogsCountLabel,
    kIdLogsText,

    // Pestana 2: Remote Access (Listener HTTP + PowerShell + Sesiones)
    kIdRemotePort,
    kIdRemoteBtnStartSrv,
    kIdRemoteBtnStopSrv,
    kIdRemoteHostInput,
    kIdRemoteUserInput,
    kIdRemoteAddrInput,
    kIdRemoteBtnAddSess,
    kIdRemoteBtnRemoveSess,
    kIdRemoteSessList,
    kIdRemotePsCmd,
    kIdRemoteBtnRunPs,
    kIdRemoteOutput
};

struct SessionRecord {
    std::string id;
    std::string host;
    std::string user;
    std::string addr;
    std::string added_ts;
};

struct PanelContext {
    bool unlocked = false;
    int active_tab = 0;

    HWND hwnd_main = nullptr;

    // Gate
    HWND h_pass_banner = nullptr;
    HWND h_pass_label = nullptr;
    HWND h_pass_input = nullptr;
    HWND h_pass_submit = nullptr;
    HWND h_pass_status = nullptr;

    // Top bar
    HWND h_tab = nullptr;
    HWND h_btn_lock = nullptr;

    // Build
    HWND h_build_name = nullptr;
    HWND h_build_host = nullptr;
    HWND h_build_port = nullptr;
    HWND h_build_path = nullptr;
    HWND h_build_pump = nullptr;
    HWND h_build_autoexec = nullptr;
    HWND h_build_gen = nullptr;
    HWND h_build_copy_cmd = nullptr;
    HWND h_build_out = nullptr;

    // Logs
    HWND h_logs_filter = nullptr;
    HWND h_logs_refresh = nullptr;
    HWND h_logs_export = nullptr;
    HWND h_logs_clear = nullptr;
    HWND h_logs_count = nullptr;
    HWND h_logs_text = nullptr;

    // Remote Access
    HWND h_rem_port = nullptr;
    HWND h_rem_start_srv = nullptr;
    HWND h_rem_stop_srv = nullptr;
    HWND h_rem_host = nullptr;
    HWND h_rem_user = nullptr;
    HWND h_rem_addr = nullptr;
    HWND h_rem_add_sess = nullptr;
    HWND h_rem_rem_sess = nullptr;
    HWND h_rem_sess_list = nullptr;
    HWND h_rem_ps_cmd = nullptr;
    HWND h_rem_run_ps = nullptr;
    HWND h_rem_out = nullptr;

    // GDI resources
    HFONT h_font_title = nullptr;
    HFONT h_font_ui = nullptr;
    HFONT h_font_mono = nullptr;
    HBRUSH h_brush_bg = nullptr;
    HBRUSH h_brush_edit = nullptr;

    // Server & state
    std::mutex io_mutex;
    std::atomic<bool> srv_running{false};
    SOCKET srv_socket = INVALID_SOCKET;
    std::thread srv_thread;
    std::vector<SessionRecord> sessions;
};

PanelContext g_ctx;

std::string utc_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc_tm{};
    gmtime_s(&utc_tm, &tt);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
    return buf;
}

std::string make_id() {
    auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
    std::ostringstream oss;
    oss << "ev_" << std::hex << ticks;
    return oss.str();
}

std::string escape_json(const std::string& raw) {
    std::ostringstream oss;
    for (unsigned char c : raw) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b";  break;
            case '\f': oss << "\\f";  break;
            case '\n': oss << "\\n";  break;
            case '\r': oss << "\\r";  break;
            case '\t': oss << "\\t";  break;
            default:
                if (c < 0x20) {
                    char hex[8];
                    snprintf(hex, sizeof(hex), "\\u%04x", c);
                    oss << hex;
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    return oss.str();
}

std::wstring to_wide(const std::string& utf8) {
    if (utf8.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), w.data(), n);
    return w;
}

std::string to_utf8(const std::wstring& wide) {
    if (wide.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring read_control_text(HWND h_ctrl) {
    if (!h_ctrl) return L"";
    int len = GetWindowTextLengthW(h_ctrl);
    std::wstring buf(static_cast<size_t>(len), L'\0');
    GetWindowTextW(h_ctrl, buf.data(), len + 1);
    if (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return buf;
}

void append_log_entry(const std::string& source, const std::string& event_type, const std::string& detail_json) {
    std::lock_guard<std::mutex> lock(g_ctx.io_mutex);
    std::ofstream ofs(kLogFilePath, std::ios::app);
    if (!ofs.is_open()) return;
    ofs << "{\"id\":\"" << make_id() << "\","
        << "\"ts\":\"" << utc_timestamp() << "\","
        << "\"source\":\"" << escape_json(source) << "\","
        << "\"type\":\"" << escape_json(event_type) << "\","
        << "\"data\":" << (detail_json.empty() ? "{}" : detail_json) << "}\n";
}

std::string load_filtered_logs(const std::string& filter_substr, size_t& out_count) {
    std::lock_guard<std::mutex> lock(g_ctx.io_mutex);
    std::ifstream ifs(kLogFilePath);
    out_count = 0;
    if (!ifs.is_open()) {
        return "No existe " + std::string(kLogFilePath) + " todavia.";
    }
    std::ostringstream oss;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty()) continue;
        if (filter_substr.empty() || line.find(filter_substr) != std::string::npos) {
            oss << line << "\r\n";
            ++out_count;
        }
    }
    std::string res = oss.str();
    return res.empty() ? "Sin coincidencias en los logs." : res;
}

void save_sessions_disk() {
    std::ofstream ofs(kSessionsFilePath, std::ios::trunc);
    if (!ofs.is_open()) return;
    for (const auto& s : g_ctx.sessions) {
        ofs << "{\"id\":\"" << escape_json(s.id) << "\","
            << "\"host\":\"" << escape_json(s.host) << "\","
            << "\"user\":\"" << escape_json(s.user) << "\","
            << "\"addr\":\"" << escape_json(s.addr) << "\","
            << "\"added_ts\":\"" << escape_json(s.added_ts) << "\"}\n";
    }
}

void load_sessions_disk() {
    g_ctx.sessions.clear();
    std::ifstream ifs(kSessionsFilePath);
    if (!ifs.is_open()) return;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty()) continue;
        // Extraccion simple de campos conocidos por clave
        auto extract = [&](const std::string& key) -> std::string {
            std::string pat = "\"" + key + "\":\"";
            auto p = line.find(pat);
            if (p == std::string::npos) return "";
            p += pat.size();
            auto e = line.find('"', p);
            if (e == std::string::npos) return "";
            return line.substr(p, e - p);
        };
        SessionRecord rec{
            extract("id"),
            extract("host"),
            extract("user"),
            extract("addr"),
            extract("added_ts")
        };
        if (!rec.host.empty() || !rec.addr.empty()) {
            g_ctx.sessions.push_back(rec);
        }
    }
}

void refresh_sessions_listbox() {
    if (!g_ctx.h_rem_sess_list) return;
    SendMessageW(g_ctx.h_rem_sess_list, LB_RESETCONTENT, 0, 0);
    for (const auto& s : g_ctx.sessions) {
        std::string label = s.host + " | " + s.user + " | " + s.addr;
        SendMessageW(g_ctx.h_rem_sess_list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(to_wide(label).c_str()));
    }
}

void append_text_box(HWND h_edit, const std::string& utf8_chunk) {
    if (!h_edit) return;
    std::wstring wchunk = to_wide(utf8_chunk);
    int len = GetWindowTextLengthW(h_edit);
    SendMessageW(h_edit, EM_SETSEL, len, len);
    SendMessageW(h_edit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(wchunk.c_str()));
}

bool run_powershell_sync(const std::wstring& ps_cmd, std::string& out_text, DWORD& exit_code) {
    out_text.clear();
    exit_code = 1;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE h_read = nullptr;
    HANDLE h_write = nullptr;
    if (!CreatePipe(&h_read, &h_write, &sa, 0)) {
        out_text = "Error creando pipe anonimo para PowerShell.";
        return false;
    }
    SetHandleInformation(h_read, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = h_write;
    si.hStdError = h_write;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::wstring cmdline = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + ps_cmd + L"\"";
    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');

    BOOL started = CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(h_write);

    if (!started) {
        CloseHandle(h_read);
        out_text = "Error lanzando powershell.exe.";
        return false;
    }

    char buf[4096];
    DWORD read_n = 0;
    while (ReadFile(h_read, buf, sizeof(buf) - 1, &read_n, nullptr) && read_n > 0) {
        buf[read_n] = '\0';
        out_text.append(buf, read_n);
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(h_read);
    return true;
}

void handle_http_client(SOCKET client_sock) {
    char buf[4096];
    std::string req;
    int got = 0;
    while ((got = recv(client_sock, buf, sizeof(buf) - 1, 0)) > 0) {
        buf[got] = '\0';
        req.append(buf, static_cast<size_t>(got));
        auto hdr_end = req.find("\r\n\r\n");
        if (hdr_end != std::string::npos) {
            size_t clen = 0;
            auto pos = req.find("Content-Length:");
            if (pos == std::string::npos) pos = req.find("content-length:");
            if (pos != std::string::npos && pos < hdr_end) {
                clen = static_cast<size_t>(std::strtoull(req.c_str() + pos + 15, nullptr, 10));
            }
            size_t body_start = hdr_end + 4;
            if (req.size() >= body_start + clen) {
                std::string body = req.substr(body_start, clen);
                std::string safe_body = body.empty() ? "{}" : ("\"" + escape_json(body) + "\"");
                append_log_entry("HTTP_LISTENER", "INBOUND_POST", "{\"raw\":" + safe_body + "}");

                const char* ok_resp =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: 15\r\n"
                    "Connection: close\r\n\r\n"
                    "{\"status\":\"ok\"}";
                send(client_sock, ok_resp, static_cast<int>(std::strlen(ok_resp)), 0);
                break;
            }
        }
    }
    closesocket(client_sock);
}

void server_worker(int port) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        g_ctx.srv_running = false;
        return;
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        WSACleanup();
        g_ctx.srv_running = false;
        return;
    }

    BOOL reuse = TRUE;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
        listen(listen_sock, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(listen_sock);
        WSACleanup();
        g_ctx.srv_running = false;
        return;
    }

    g_ctx.srv_socket = listen_sock;
    g_ctx.srv_running = true;
    append_log_entry("REMOTE_SERVER", "STARTED", "{\"bind\":\"127.0.0.1\",\"port\":" + std::to_string(port) + "}");

    while (g_ctx.srv_running.load()) {
        SOCKET c = accept(listen_sock, nullptr, nullptr);
        if (c == INVALID_SOCKET) break;
        std::thread(handle_http_client, c).detach();
    }

    closesocket(listen_sock);
    g_ctx.srv_socket = INVALID_SOCKET;
    WSACleanup();
    g_ctx.srv_running = false;
    append_log_entry("REMOTE_SERVER", "STOPPED", "{\"port\":" + std::to_string(port) + "}");
}

std::string generate_client_cpp_code(const std::string& host, int port, const std::string& path, bool auto_exec) {
    std::ostringstream oss;
    oss << "// Generado por vanta_panel_full.cpp | auto_exec=" << (auto_exec ? "true" : "false") << "\n"
        << "// Compilar con: cl /std:c++20 /O2 /EHsc client_stub.cpp winhttp.lib advapi32.lib\n"
        << "#include <windows.h>\n"
        << "#include <winhttp.h>\n"
        << "#include <string>\n"
        << "#include <sstream>\n"
        << "#pragma comment(lib, \"winhttp.lib\")\n\n"
        << "static bool post_json(const std::wstring& host, INTERNET_PORT port, const std::wstring& path, const std::string& body) {\n"
        << "    HINTERNET hSes = WinHttpOpen(L\"VantaClient/1.0\", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,\n"
        << "                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);\n"
        << "    if (!hSes) return false;\n"
        << "    HINTERNET hCon = WinHttpConnect(hSes, host.c_str(), port, 0);\n"
        << "    if (!hCon) { WinHttpCloseHandle(hSes); return false; }\n"
        << "    HINTERNET hReq = WinHttpOpenRequest(hCon, L\"POST\", path.c_str(), nullptr,\n"
        << "                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);\n"
        << "    if (!hReq) { WinHttpCloseHandle(hCon); WinHttpCloseHandle(hSes); return false; }\n"
        << "    std::wstring hdr = L\"Content-Type: application/json\\r\\n\";\n"
        << "    BOOL ok = WinHttpSendRequest(hReq, hdr.c_str(), (DWORD)hdr.size(),\n"
        << "                                 (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0)\n"
        << "              && WinHttpReceiveResponse(hReq, nullptr);\n"
        << "    WinHttpCloseHandle(hReq);\n"
        << "    WinHttpCloseHandle(hCon);\n"
        << "    WinHttpCloseHandle(hSes);\n"
        << "    return ok != FALSE;\n"
        << "}\n\n"
        << "int main() {\n"
        << "    char comp[MAX_COMPUTERNAME_LENGTH + 1] = {};\n"
        << "    DWORD sz = sizeof(comp);\n"
        << "    GetComputerNameA(comp, &sz);\n"
        << "    std::string payload = std::string(\"{\\\"host\\\":\\\"\") + comp + \"\\\",\\\"auto_exec\\\":"
        << (auto_exec ? "true" : "false") << "}\";\n"
        << "    bool sent = post_json(L\"" << host << "\", " << port << ", L\"" << path << "\", payload);\n"
        << "    return sent ? 0 : 1;\n"
        << "}\n";
    return oss.str();
}

void set_ctrl_font(HWND h, HFONT f) {
    if (h && f) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
}

void sync_ui_visibility() {
    bool up = g_ctx.unlocked;

    ShowWindow(g_ctx.h_pass_banner, up ? SW_HIDE : SW_SHOW);
    ShowWindow(g_ctx.h_pass_label, up ? SW_HIDE : SW_SHOW);
    ShowWindow(g_ctx.h_pass_input, up ? SW_HIDE : SW_SHOW);
    ShowWindow(g_ctx.h_pass_submit, up ? SW_HIDE : SW_SHOW);
    ShowWindow(g_ctx.h_pass_status, up ? SW_HIDE : SW_SHOW);

    ShowWindow(g_ctx.h_tab, up ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_btn_lock, up ? SW_SHOW : SW_HIDE);

    int tab = up ? TabCtrl_GetCurSel(g_ctx.h_tab) : -1;
    bool is_build = (tab == 0);
    bool is_logs = (tab == 1);
    bool is_rem = (tab == 2);

    // Build controls
    ShowWindow(g_ctx.h_build_name, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_host, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_port, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_path, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_pump, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_autoexec, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_gen, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_copy_cmd, is_build ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_build_out, is_build ? SW_SHOW : SW_HIDE);

    // Logs controls
    ShowWindow(g_ctx.h_logs_filter, is_logs ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_logs_refresh, is_logs ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_logs_export, is_logs ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_logs_clear, is_logs ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_logs_count, is_logs ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_logs_text, is_logs ? SW_SHOW : SW_HIDE);

    // Remote controls
    ShowWindow(g_ctx.h_rem_port, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_start_srv, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_stop_srv, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_host, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_user, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_addr, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_add_sess, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_rem_sess, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_sess_list, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_ps_cmd, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_run_ps, is_rem ? SW_SHOW : SW_HIDE);
    ShowWindow(g_ctx.h_rem_out, is_rem ? SW_SHOW : SW_HIDE);

    if (is_logs) {
        size_t cnt = 0;
        std::string filt = to_utf8(read_control_text(g_ctx.h_logs_filter));
        std::string txt = load_filtered_logs(filt, cnt);
        SetWindowTextW(g_ctx.h_logs_text, to_wide(txt).c_str());
        SetWindowTextW(g_ctx.h_logs_count, to_wide("Entradas: " + std::to_string(cnt)).c_str());
    }
    if (is_rem) {
        refresh_sessions_listbox();
    }
}

void layout_all(int w, int h) {
    // Gate centrado
    int gx = (w - 440) / 2;
    int gy = (h - 190) / 2;
    MoveWindow(g_ctx.h_pass_banner, gx, gy, 440, 28, TRUE);
    MoveWindow(g_ctx.h_pass_label, gx, gy + 32, 440, 22, TRUE);
    MoveWindow(g_ctx.h_pass_input, gx, gy + 60, 320, 32, TRUE);
    MoveWindow(g_ctx.h_pass_submit, gx + 328, gy + 60, 112, 32, TRUE);
    MoveWindow(g_ctx.h_pass_status, gx, gy + 100, 440, 24, TRUE);

    // Top bar
    MoveWindow(g_ctx.h_btn_lock, w - 118, 12, 102, 28, TRUE);
    MoveWindow(g_ctx.h_tab, 14, 14, w - 140, h - 28, TRUE);

    int left = 26;
    int top = 56;
    int iw = w - 52;
    int ih = h - 72;

    // Build layout
    int col_w = (iw - 24) / 3;
    MoveWindow(g_ctx.h_build_name, left, top, col_w, 30, TRUE);
    MoveWindow(g_ctx.h_build_host, left + col_w + 12, top, col_w, 30, TRUE);
    MoveWindow(g_ctx.h_build_port, left + (col_w + 12) * 2, top, col_w, 30, TRUE);

    MoveWindow(g_ctx.h_build_path, left, top + 38, col_w, 30, TRUE);
    MoveWindow(g_ctx.h_build_pump, left + col_w + 12, top + 38, col_w, 30, TRUE);
    MoveWindow(g_ctx.h_build_autoexec, left + (col_w + 12) * 2, top + 40, col_w, 26, TRUE);

    MoveWindow(g_ctx.h_build_gen, left, top + 76, 175, 32, TRUE);
    MoveWindow(g_ctx.h_build_copy_cmd, left + 185, top + 76, 175, 32, TRUE);
    MoveWindow(g_ctx.h_build_out, left, top + 116, iw, ih - 116, TRUE);

    // Logs layout
    MoveWindow(g_ctx.h_logs_filter, left, top, 240, 30, TRUE);
    MoveWindow(g_ctx.h_logs_refresh, left + 250, top, 105, 30, TRUE);
    MoveWindow(g_ctx.h_logs_export, left + 363, top, 115, 30, TRUE);
    MoveWindow(g_ctx.h_logs_clear, left + 486, top, 105, 30, TRUE);
    MoveWindow(g_ctx.h_logs_count, left + 602, top + 6, 180, 22, TRUE);
    MoveWindow(g_ctx.h_logs_text, left, top + 38, iw, ih - 38, TRUE);

    // Remote Access layout
    MoveWindow(g_ctx.h_rem_port, left, top, 110, 30, TRUE);
    MoveWindow(g_ctx.h_rem_start_srv, left + 118, top, 130, 30, TRUE);
    MoveWindow(g_ctx.h_rem_stop_srv, left + 256, top, 130, 30, TRUE);

    MoveWindow(g_ctx.h_rem_host, left, top + 38, 160, 30, TRUE);
    MoveWindow(g_ctx.h_rem_user, left + 168, top + 38, 150, 30, TRUE);
    MoveWindow(g_ctx.h_rem_addr, left + 326, top + 38, 180, 30, TRUE);
    MoveWindow(g_ctx.h_rem_add_sess, left + 514, top + 38, 125, 30, TRUE);
    MoveWindow(g_ctx.h_rem_rem_sess, left + 647, top + 38, 115, 30, TRUE);

    int list_w = 270;
    int list_h = ih - 76;
    MoveWindow(g_ctx.h_rem_sess_list, left, top + 76, list_w, list_h, TRUE);

    int rx = left + list_w + 12;
    int rw = iw - list_w - 12;
    MoveWindow(g_ctx.h_rem_ps_cmd, rx, top + 76, rw - 135, 30, TRUE);
    MoveWindow(g_ctx.h_rem_run_ps, rx + rw - 125, top + 76, 125, 30, TRUE);
    MoveWindow(g_ctx.h_rem_out, rx, top + 114, rw, list_h - 38, TRUE);
}

LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            g_ctx.hwnd_main = hwnd;
            load_sessions_disk();

            g_ctx.h_brush_bg = CreateSolidBrush(RGB(14, 14, 18));
            g_ctx.h_brush_edit = CreateSolidBrush(RGB(22, 22, 28));
            g_ctx.h_font_title = CreateFontW(-18, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                           CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            g_ctx.h_font_ui = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
            g_ctx.h_font_mono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                          DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                          CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

            // Gate (sin registro de cuentas)
            g_ctx.h_pass_banner = CreateWindowExW(0, L"STATIC", L"PANEL C++20 — ACCESO UNICO (SIN REGISTRO)",
                                                  WS_CHILD | WS_VISIBLE, 0, 0, 100, 24, hwnd,
                                                  reinterpret_cast<HMENU>(kIdPassBanner), nullptr, nullptr);
            g_ctx.h_pass_label = CreateWindowExW(0, L"STATIC", L"Contrasena requerida: 1 2 3 4 5 6 7 8 9 10",
                                                 WS_CHILD | WS_VISIBLE, 0, 0, 100, 24, hwnd,
                                                 reinterpret_cast<HMENU>(kIdPassLabel), nullptr, nullptr);
            g_ctx.h_pass_input = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                                 WS_CHILD | WS_VISIBLE | WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL,
                                                 0, 0, 100, 30, hwnd, reinterpret_cast<HMENU>(kIdPassInput), nullptr, nullptr);
            g_ctx.h_pass_submit = CreateWindowExW(0, L"BUTTON", L"Desbloquear",
                                                  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                                  0, 0, 100, 30, hwnd, reinterpret_cast<HMENU>(kIdPassSubmit), nullptr, nullptr);
            g_ctx.h_pass_status = CreateWindowExW(0, L"STATIC", L"",
                                                  WS_CHILD | WS_VISIBLE, 0, 0, 100, 24, hwnd,
                                                  reinterpret_cast<HMENU>(kIdPassStatus), nullptr, nullptr);

            // Top bar
            g_ctx.h_tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_CLIPSIBLINGS,
                                          0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kIdTabMain), nullptr, nullptr);
            g_ctx.h_btn_lock = CreateWindowExW(0, L"BUTTON", L"Bloquear",
                                               WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 28, hwnd,
                                               reinterpret_cast<HMENU>(kIdBtnLock), nullptr, nullptr);

            TCITEMW ti{};
            ti.mask = TCIF_TEXT;
            wchar_t tab0[] = L"Build";
            ti.pszText = tab0;
            TabCtrl_InsertItem(g_ctx.h_tab, 0, &ti);

            wchar_t tab1[] = L"Logs";
            ti.pszText = tab1;
            TabCtrl_InsertItem(g_ctx.h_tab, 1, &ti);

            wchar_t tab2[] = L"Remote Access";
            ti.pszText = tab2;
            TabCtrl_InsertItem(g_ctx.h_tab, 2, &ti);

            // Build tab controls
            g_ctx.h_build_name = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"client_stub",
                                                 WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdBuildOutName), nullptr, nullptr);
            g_ctx.h_build_host = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"127.0.0.1",
                                                 WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdBuildHost), nullptr, nullptr);
            g_ctx.h_build_port = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"8080",
                                                 WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdBuildPort), nullptr, nullptr);
            g_ctx.h_build_path = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"/ingest",
                                                 WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdBuildPath), nullptr, nullptr);
            g_ctx.h_build_pump = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"0",
                                                 WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdBuildPumpMb), nullptr, nullptr);
            g_ctx.h_build_autoexec = CreateWindowExW(0, L"BUTTON", L"Auto-exec flag",
                                                     WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 100, 26, hwnd,
                                                     reinterpret_cast<HMENU>(kIdBuildAutoExec), nullptr, nullptr);
            SendMessageW(g_ctx.h_build_autoexec, BM_SETCHECK, BST_CHECKED, 0);

            g_ctx.h_build_gen = CreateWindowExW(0, L"BUTTON", L"Generar .cpp + .ps1",
                                                WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                reinterpret_cast<HMENU>(kIdBuildBtnGenFiles), nullptr, nullptr);
            g_ctx.h_build_copy_cmd = CreateWindowExW(0, L"BUTTON", L"Copiar Comando Build",
                                                    WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                    reinterpret_cast<HMENU>(kIdBuildBtnCopyCmd), nullptr, nullptr);
            g_ctx.h_build_out = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                                WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY,
                                                0, 0, 200, 200, hwnd, reinterpret_cast<HMENU>(kIdBuildOutput), nullptr, nullptr);

            // Logs tab controls
            g_ctx.h_logs_filter = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                                  WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                  reinterpret_cast<HMENU>(kIdLogsFilter), nullptr, nullptr);
            g_ctx.h_logs_refresh = CreateWindowExW(0, L"BUTTON", L"Refrescar",
                                                   WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                   reinterpret_cast<HMENU>(kIdLogsBtnRefresh), nullptr, nullptr);
            g_ctx.h_logs_export = CreateWindowExW(0, L"BUTTON", L"Exportar JSON",
                                                  WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                  reinterpret_cast<HMENU>(kIdLogsBtnExport), nullptr, nullptr);
            g_ctx.h_logs_clear = CreateWindowExW(0, L"BUTTON", L"Vaciar Logs",
                                                 WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdLogsBtnClear), nullptr, nullptr);
            g_ctx.h_logs_count = CreateWindowExW(0, L"STATIC", L"Entradas: 0",
                                                 WS_CHILD, 0, 0, 100, 24, hwnd,
                                                 reinterpret_cast<HMENU>(kIdLogsCountLabel), nullptr, nullptr);
            g_ctx.h_logs_text = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                                WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY,
                                                0, 0, 200, 200, hwnd, reinterpret_cast<HMENU>(kIdLogsText), nullptr, nullptr);

            // Remote Access tab controls
            g_ctx.h_rem_port = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"8080",
                                               WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                               reinterpret_cast<HMENU>(kIdRemotePort), nullptr, nullptr);
            g_ctx.h_rem_start_srv = CreateWindowExW(0, L"BUTTON", L"Iniciar Listener",
                                                    WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                    reinterpret_cast<HMENU>(kIdRemoteBtnStartSrv), nullptr, nullptr);
            g_ctx.h_rem_stop_srv = CreateWindowExW(0, L"BUTTON", L"Detener Listener",
                                                   WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                   reinterpret_cast<HMENU>(kIdRemoteBtnStopSrv), nullptr, nullptr);

            g_ctx.h_rem_host = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                               WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                               reinterpret_cast<HMENU>(kIdRemoteHostInput), nullptr, nullptr);
            g_ctx.h_rem_user = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                               WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                               reinterpret_cast<HMENU>(kIdRemoteUserInput), nullptr, nullptr);
            g_ctx.h_rem_addr = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                               WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                               reinterpret_cast<HMENU>(kIdRemoteAddrInput), nullptr, nullptr);
            g_ctx.h_rem_add_sess = CreateWindowExW(0, L"BUTTON", L"Registrar Host",
                                                   WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                   reinterpret_cast<HMENU>(kIdRemoteBtnAddSess), nullptr, nullptr);
            g_ctx.h_rem_rem_sess = CreateWindowExW(0, L"BUTTON", L"Quitar Host",
                                                   WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                   reinterpret_cast<HMENU>(kIdRemoteBtnRemoveSess), nullptr, nullptr);
            g_ctx.h_rem_sess_list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                                    WS_CHILD | WS_BORDER | WS_VSCROLL | LBS_NOTIFY,
                                                    0, 0, 200, 200, hwnd, reinterpret_cast<HMENU>(kIdRemoteSessList), nullptr, nullptr);
            g_ctx.h_rem_ps_cmd = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"Get-Process | Select-Object -First 10 Name,Id",
                                                 WS_CHILD | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdRemotePsCmd), nullptr, nullptr);
            g_ctx.h_rem_run_ps = CreateWindowExW(0, L"BUTTON", L"Ejecutar PS",
                                                 WS_CHILD | BS_PUSHBUTTON, 0, 0, 100, 30, hwnd,
                                                 reinterpret_cast<HMENU>(kIdRemoteBtnRunPs), nullptr, nullptr);
            g_ctx.h_rem_out = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                              WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY,
                                              0, 0, 200, 200, hwnd, reinterpret_cast<HMENU>(kIdRemoteOutput), nullptr, nullptr);

            // Apply fonts
            set_ctrl_font(g_ctx.h_pass_banner, g_ctx.h_font_title);
            set_ctrl_font(g_ctx.h_pass_label, g_ctx.h_font_ui);
            set_ctrl_font(g_ctx.h_pass_input, g_ctx.h_font_mono);
            set_ctrl_font(g_ctx.h_pass_submit, g_ctx.h_font_ui);
            set_ctrl_font(g_ctx.h_pass_status, g_ctx.h_font_ui);
            set_ctrl_font(g_ctx.h_tab, g_ctx.h_font_ui);
            set_ctrl_font(g_ctx.h_btn_lock, g_ctx.h_font_ui);

            for (HWND h : {
                g_ctx.h_build_name, g_ctx.h_build_host, g_ctx.h_build_port, g_ctx.h_build_path,
                g_ctx.h_build_pump, g_ctx.h_build_out, g_ctx.h_logs_filter, g_ctx.h_logs_text,
                g_ctx.h_rem_port, g_ctx.h_rem_host, g_ctx.h_rem_user, g_ctx.h_rem_addr,
                g_ctx.h_rem_sess_list, g_ctx.h_rem_ps_cmd, g_ctx.h_rem_out
            }) {
                set_ctrl_font(h, g_ctx.h_font_mono);
            }
            for (HWND h : {
                g_ctx.h_build_autoexec, g_ctx.h_build_gen, g_ctx.h_build_copy_cmd,
                g_ctx.h_logs_refresh, g_ctx.h_logs_export, g_ctx.h_logs_clear, g_ctx.h_logs_count,
                g_ctx.h_rem_start_srv, g_ctx.h_rem_stop_srv, g_ctx.h_rem_add_sess, g_ctx.h_rem_rem_sess,
                g_ctx.h_rem_run_ps
            }) {
                set_ctrl_font(h, g_ctx.h_font_ui);
            }

            sync_ui_visibility();
            return 0;
        }
        case WM_SIZE: {
            layout_all(LOWORD(lp), HIWORD(lp));
            return 0;
        }
        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(lp);
            if (nm && nm->idFrom == kIdTabMain && nm->code == TCN_SELCHANGE) {
                sync_ui_visibility();
            }
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == kIdPassSubmit) {
                std::wstring pwd = read_control_text(g_ctx.h_pass_input);
                if (pwd == kRequiredPassword) {
                    g_ctx.unlocked = true;
                    SetWindowTextW(g_ctx.h_pass_input, L"");
                    SetWindowTextW(g_ctx.h_pass_status, L"");
                    append_log_entry("AUTH", "UNLOCK_OK", "{\"mode\":\"single-owner\",\"no-account-creation\":true}");
                    sync_ui_visibility();
                } else {
                    SetWindowTextW(g_ctx.h_pass_status, L"Clave invalida. Debe ser: 1 2 3 4 5 6 7 8 9 10");
                    append_log_entry("AUTH", "UNLOCK_FAIL", "{\"reason\":\"invalid_password\"}");
                }
                return 0;
            }
            if (!g_ctx.unlocked) return 0;

            if (id == kIdBtnLock) {
                g_ctx.unlocked = false;
                append_log_entry("AUTH", "LOCKED", "{}");
                sync_ui_visibility();
                return 0;
            }
            if (id == kIdBuildBtnGenFiles) {
                std::string base = to_utf8(read_control_text(g_ctx.h_build_name));
                if (base.empty()) base = "client_stub";
                std::string host = to_utf8(read_control_text(g_ctx.h_build_host));
                if (host.empty()) host = "127.0.0.1";
                int port = std::atoi(to_utf8(read_control_text(g_ctx.h_build_port)).c_str());
                if (port <= 0 || port > 65535) port = 8080;
                std::string path = to_utf8(read_control_text(g_ctx.h_build_path));
                if (path.empty()) path = "/ingest";
                double pump_mb = std::atof(to_utf8(read_control_text(g_ctx.h_build_pump)).c_str());
                bool auto_exec = (SendMessageW(g_ctx.h_build_autoexec, BM_GETCHECK, 0, 0) == BST_CHECKED);

                std::string cpp_path = base + ".cpp";
                std::string ps1_path = "build_" + base + ".ps1";
                std::string cpp_code = generate_client_cpp_code(host, port, path, auto_exec);

                size_t pad_bytes = static_cast<size_t>(std::max(0.0, std::min(pump_mb, 64.0)) * 1024.0 * 1024.0);
                {
                    std::ofstream ofs(cpp_path, std::ios::binary);
                    ofs.write(cpp_code.data(), static_cast<std::streamsize>(cpp_code.size()));
                    if (pad_bytes > 0) {
                        std::string zeros(pad_bytes, '\0');
                        ofs.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
                    }
                }
                std::string ps1_script =
                    "$ErrorActionPreference = 'Stop'\n"
                    "cl /std:c++20 /O2 /EHsc \"" + cpp_path + "\" winhttp.lib advapi32.lib /Fe:\"" + base + ".exe\"\n";
                {
                    std::ofstream pofs(ps1_path, std::ios::binary);
                    pofs.write(ps1_script.data(), static_cast<std::streamsize>(ps1_script.size()));
                }

                std::string meta = "{\"cpp\":\"" + escape_json(cpp_path) + "\",\"ps1\":\"" + escape_json(ps1_path) +
                                   "\",\"endpoint\":\"" + escape_json(host) + ":" + std::to_string(port) + escape_json(path) + "\"}";
                append_log_entry("BUILD", "FILES_WRITTEN", meta);
                SetWindowTextW(g_ctx.h_build_out, to_wide("Escritos: " + cpp_path + " y " + ps1_path + "\r\n\r\n" + cpp_code).c_str());
                return 0;
            }
            if (id == kIdBuildBtnCopyCmd) {
                std::string base = to_utf8(read_control_text(g_ctx.h_build_name));
                if (base.empty()) base = "client_stub";
                std::string cmd = "cl /std:c++20 /O2 /EHsc " + base + ".cpp winhttp.lib advapi32.lib /Fe:" + base + ".exe";
                if (OpenClipboard(hwnd)) {
                    EmptyClipboard();
                    std::wstring wcmd = to_wide(cmd);
                    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, (wcmd.size() + 1) * sizeof(wchar_t));
                    if (hg) {
                        auto* dst = static_cast<wchar_t*>(GlobalLock(hg));
                        wcscpy_s(dst, wcmd.size() + 1, wcmd.c_str());
                        GlobalUnlock(hg);
                        SetClipboardData(CF_UNICODETEXT, hg);
                    }
                    CloseClipboard();
                }
                append_text_box(g_ctx.h_build_out, "\r\n[COPIADO] " + cmd + "\r\n");
                return 0;
            }
            if (id == kIdLogsBtnRefresh || (id == kIdLogsFilter && HIWORD(wp) == EN_CHANGE)) {
                size_t cnt = 0;
                std::string filt = to_utf8(read_control_text(g_ctx.h_logs_filter));
                std::string txt = load_filtered_logs(filt, cnt);
                SetWindowTextW(g_ctx.h_logs_text, to_wide(txt).c_str());
                SetWindowTextW(g_ctx.h_logs_count, to_wide("Entradas: " + std::to_string(cnt)).c_str());
                return 0;
            }
            if (id == kIdLogsBtnExport) {
                size_t cnt = 0;
                std::string txt = load_filtered_logs("", cnt);
                std::string exp_name = "exported_logs_" + std::to_string(std::time(nullptr)) + ".jsonl";
                std::ofstream eofs(exp_name, std::ios::binary);
                eofs.write(txt.data(), static_cast<std::streamsize>(txt.size()));
                append_log_entry("LOGS", "EXPORTED", "{\"file\":\"" + escape_json(exp_name) + "\",\"count\":" + std::to_string(cnt) + "}");
                MessageBoxW(hwnd, to_wide("Exportado a " + exp_name).c_str(), L"Logs", MB_OK);
                return 0;
            }
            if (id == kIdLogsBtnClear) {
                {
                    std::lock_guard<std::mutex> lock(g_ctx.io_mutex);
                    std::ofstream clr(kLogFilePath, std::ios::trunc);
                }
                SetWindowTextW(g_ctx.h_logs_text, L"");
                SetWindowTextW(g_ctx.h_logs_count, L"Entradas: 0");
                return 0;
            }
            if (id == kIdRemoteBtnStartSrv) {
                if (!g_ctx.srv_running.load()) {
                    int port = std::atoi(to_utf8(read_control_text(g_ctx.h_rem_port)).c_str());
                    if (port <= 0 || port > 65535) port = 8080;
                    if (g_ctx.srv_thread.joinable()) g_ctx.srv_thread.join();
                    g_ctx.srv_thread = std::thread(server_worker, port);
                    append_text_box(g_ctx.h_rem_out, "[SRV] Escuchando en 127.0.0.1:" + std::to_string(port) + "\r\n");
                }
                return 0;
            }
            if (id == kIdRemoteBtnStopSrv) {
                if (g_ctx.srv_running.load()) {
                    g_ctx.srv_running = false;
                    if (g_ctx.srv_socket != INVALID_SOCKET) {
                        closesocket(g_ctx.srv_socket);
                    }
                    if (g_ctx.srv_thread.joinable()) {
                        g_ctx.srv_thread.join();
                    }
                    append_text_box(g_ctx.h_rem_out, "[SRV] Detenido.\r\n");
                }
                return 0;
            }
            if (id == kIdRemoteBtnAddSess) {
                std::string h = to_utf8(read_control_text(g_ctx.h_rem_host));
                std::string u = to_utf8(read_control_text(g_ctx.h_rem_user));
                std::string a = to_utf8(read_control_text(g_ctx.h_rem_addr));
                if (!h.empty() || !a.empty()) {
                    SessionRecord rec{make_id(), h.empty() ? "host" : h, u.empty() ? "user" : u, a.empty() ? "127.0.0.1" : a, utc_timestamp()};
                    g_ctx.sessions.push_back(rec);
                    save_sessions_disk();
                    refresh_sessions_listbox();
                    append_log_entry("REMOTE", "SESSION_ADDED", "{\"host\":\"" + escape_json(rec.host) + "\",\"addr\":\"" + escape_json(rec.addr) + "\"}");
                }
                return 0;
            }
            if (id == kIdRemoteBtnRemoveSess) {
                LRESULT sel = SendMessageW(g_ctx.h_rem_sess_list, LB_GETCURSEL, 0, 0);
                if (sel != LB_ERR && static_cast<size_t>(sel) < g_ctx.sessions.size()) {
                    auto rem = g_ctx.sessions[static_cast<size_t>(sel)];
                    g_ctx.sessions.erase(g_ctx.sessions.begin() + sel);
                    save_sessions_disk();
                    refresh_sessions_listbox();
                    append_log_entry("REMOTE", "SESSION_REMOVED", "{\"host\":\"" + escape_json(rem.host) + "\"}");
                }
                return 0;
            }
            if (id == kIdRemoteBtnRunPs) {
                std::wstring wps = read_control_text(g_ctx.h_rem_ps_cmd);
                if (!wps.empty()) {
                    std::string out;
                    DWORD code = 0;
                    run_powershell_sync(wps, out, code);
                    std::string cmd_u8 = to_utf8(wps);
                    append_log_entry("POWERSHELL", "EXEC_DONE", "{\"cmd\":\"" + escape_json(cmd_u8) + "\",\"exit_code\":" + std::to_string(code) + "}");
                    append_text_box(g_ctx.h_rem_out, "\r\nPS> " + cmd_u8 + " (exit=" + std::to_string(code) + ")\r\n" + out + "\r\n");
                }
                return 0;
            }
            return 0;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, RGB(236, 236, 242));
            SetBkColor(hdc, RGB(22, 22, 28));
            return reinterpret_cast<LRESULT>(g_ctx.h_brush_edit);
        }
        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, RGB(212, 212, 220));
            SetBkColor(hdc, RGB(14, 14, 18));
            return reinterpret_cast<LRESULT>(g_ctx.h_brush_bg);
        }
        case WM_DESTROY: {
            g_ctx.srv_running = false;
            if (g_ctx.srv_socket != INVALID_SOCKET) {
                closesocket(g_ctx.srv_socket);
            }
            if (g_ctx.srv_thread.joinable()) {
                g_ctx.srv_thread.join();
            }
            if (g_ctx.h_font_title) DeleteObject(g_ctx.h_font_title);
            if (g_ctx.h_font_ui) DeleteObject(g_ctx.h_font_ui);
            if (g_ctx.h_font_mono) DeleteObject(g_ctx.h_font_mono);
            if (g_ctx.h_brush_bg) DeleteObject(g_ctx.h_brush_bg);
            if (g_ctx.h_brush_edit) DeleteObject(g_ctx.h_brush_edit);
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE h_inst, HINSTANCE, PWSTR, int show_cmd) {
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = h_inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(14, 14, 18));
    wc.lpszClassName = kWindowClass;

    if (!RegisterClassExW(&wc)) return 1;

    HWND hwnd = CreateWindowExW(0, kWindowClass, L"Panel C++20 — Build · Logs · Remote Access",
                                WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1080, 680,
                                nullptr, nullptr, h_inst, nullptr);
    if (!hwnd) return 1;

    ShowWindow(hwnd, show_cmd);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}