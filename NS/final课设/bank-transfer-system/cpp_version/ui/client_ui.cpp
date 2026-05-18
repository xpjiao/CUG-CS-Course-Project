// ui/client_ui.cpp
// Kerberos+RSA 银行转账系统 — Win32 GUI 协议演示客户端（客户端）
//
// 功能：
//   - 图形界面填写转账参数
//   - 点击「执行转账」后实时展示每个协议步骤的明文与密文
//   - 供老师验收时直观查看 AS/TGS/V 三阶段的密钥、加密内容与验证结果
//
// 注意：使用 Unicode (W) API，UTF-8 trace 消息经 MultiByteToWideChar 转码显示

// 必须在 windows.h 之前定义，启用 Unicode 版 Win32 API
#define UNICODE
#define _UNICODE

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <winsock2.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <time.h>

#include "../nodes/client_core.h"

#ifndef DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
#define DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 ((HANDLE)-4)
#endif

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Comctl32.lib")

/* ---- 控件 ID ---- */
#define IDC_EDIT_CFG  102
#define IDC_EDIT_CID  104
#define IDC_EDIT_FROM 106
#define IDC_EDIT_TO   108
#define IDC_EDIT_AMT  110
#define IDC_EDIT_PUR  112
#define IDC_BTN_RUN   113
#define IDC_BTN_CLR   114
#define IDC_TRACE     115
#define IDC_STATUS    116
#define IDC_HISTORY   117
#define IDC_ACCOUNTS  118
#define IDC_RESULT    119
#define IDC_HISTORY_FILTER 120
#define IDC_BTN_EXPORT 121
#define IDC_MODE_FILTER 122
#define IDC_PROGRESS 123
#define IDC_HISTORY_TIME_FILTER 124
#define IDC_LOGIN_ACCOUNT 125
#define IDC_LOGIN_PASSWORD 126
#define IDC_BTN_LOGIN 127
#define IDT_AUTO_REFRESH 2001

#define AUTO_REFRESH_MS 2000

#define HISTORY_VIEW_MAX 50
#define HISTORY_COL_COUNT 4

/* ---- 自定义消息 ---- */
#define WM_TRACE_LINE  (WM_APP + 1)   /* lParam = heap-alloc char* */
#define WM_XFER_DONE   (WM_APP + 2)   /* wParam = result code       */

/* ---- 全局句柄 ---- */
static HWND  g_hwnd        = NULL;
static HWND  g_edit_status = NULL;
static HWND  g_edit_accounts = NULL;
static HWND  g_edit_result = NULL;
static HWND  g_list_history = NULL;
static HWND  g_edit_trace  = NULL;
static HWND  g_lbl_result = NULL;
static HWND  g_lbl_trace = NULL;
static HWND  g_lbl_progress = NULL;
static HWND  g_lbl_history = NULL;
static HWND  g_lbl_history_time = NULL;
static HWND  g_lbl_history_type = NULL;
static HWND  g_cmb_history_filter = NULL;
static HWND  g_cmb_history_time_filter = NULL;
static HWND  g_btn_export = NULL;
static HWND  g_cmb_mode = NULL;
static HWND  g_edit_progress = NULL;
static HWND  g_login_panel = NULL;
static HWND  g_login_title = NULL;
static HWND  g_login_hint = NULL;
static HWND  g_edit_login_account = NULL;
static HWND  g_edit_login_password = NULL;
static HWND  g_btn_login = NULL;
static HFONT g_mono        = NULL;
static HFONT g_ui_font     = NULL;
static HINSTANCE g_hinst   = NULL;
static BOOL  g_running     = FALSE;
static char  g_last_result[64] = "尚未执行转账";

typedef struct {
    char cid [32];
    char from[32];
    char to  [32];
    char amt [32];
    char pur [256];
} LastRequest;

static LastRequest g_last_request;
static BOOL        g_has_last_request = FALSE;
static int         g_history_filter = 0; /* 0=全部, 1=收入, 2=支出, 3=失败 */
static int         g_history_time_filter = 0; /* 0=全部, 1=今日, 2=近7天, 3=近30天 */
static int         g_history_sort_col = -1;
static int         g_history_sort_asc = 1;
static int         g_ui_mode = 0; /* 0=普通, 1=专家 */
static int         g_step_state[3] = {0, 0, 0}; /* 0等待 1进行中 2完成 3已跳过 4失败 */
static int         g_require_login = 1;
static int         g_is_logged_in = 0;
static char        g_watch_account[32] = "";
static double      g_watch_balance = 0.0;
static int         g_has_watch_balance = 0;
static char        g_suppress_account[32] = "";
static double      g_suppress_outgoing_amount = 0.0;
static int         g_has_suppress_outgoing = 0;
static char        g_login_default_to[32] = "";

static int utf8_to_wide_buf(const char *utf8, wchar_t *wbuf, int wbuf_len);
static void build_cfg_dir(const char *cfg_path, char *dir, size_t dir_len);
static void history_load_to_view(const char *cfg_path);
static void show_balances(const char *cfg_path);
static void update_status_panel(void);
static void update_accounts_panel(void);
static void update_result_panel(void);
static void update_progress_panel(void);
static LRESULT CALLBACK LoginWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

static int get_system_dpi_x(void)
{
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        typedef UINT (WINAPI *GetDpiForSystemFn)(void);
        GetDpiForSystemFn pGetDpiForSystem =
            (GetDpiForSystemFn)GetProcAddress(user32, "GetDpiForSystem");
        if (pGetDpiForSystem) {
            UINT dpi = pGetDpiForSystem();
            if (dpi >= 96) return (int)dpi;
        }
    }
    return 96;
}

static void enable_dpi_awareness(void)
{
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        typedef BOOL (WINAPI *SetProcessDpiAwarenessContextFn)(HANDLE);
        SetProcessDpiAwarenessContextFn pSetContext =
            (SetProcessDpiAwarenessContextFn)GetProcAddress(user32, "SetProcessDpiAwarenessContext");
        if (pSetContext) {
            if (pSetContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return;
        }
    }
    SetProcessDPIAware();
}

static BOOL CALLBACK apply_ui_font_enum(HWND child, LPARAM lp)
{
    HFONT font = (HFONT)lp;
    SendMessageW(child, WM_SETFONT, (WPARAM)font, TRUE);
    return TRUE;
}

static void apply_ui_font_to_all_children(HWND parent)
{
    if (!parent || !g_ui_font) return;
    EnumChildWindows(parent, apply_ui_font_enum, (LPARAM)g_ui_font);
}

static void set_main_controls_enabled(int enabled)
{
    int ids[] = {
        IDC_EDIT_CID, IDC_EDIT_FROM, IDC_EDIT_TO, IDC_EDIT_AMT, IDC_EDIT_PUR,
        IDC_BTN_RUN, IDC_BTN_CLR, IDC_BTN_EXPORT,
        IDC_HISTORY_FILTER, IDC_HISTORY_TIME_FILTER, IDC_MODE_FILTER
    };
    int i;

    if (!g_hwnd) return;
    for (i = 0; i < (int)(sizeof(ids) / sizeof(ids[0])); i++) {
        HWND ctrl = GetDlgItem(g_hwnd, ids[i]);
        if (ctrl) EnableWindow(ctrl, enabled ? TRUE : FALSE);
    }

    if (GetDlgItem(g_hwnd, IDC_EDIT_CFG)) EnableWindow(GetDlgItem(g_hwnd, IDC_EDIT_CFG), TRUE);
    if (GetDlgItem(g_hwnd, IDC_EDIT_CID)) EnableWindow(GetDlgItem(g_hwnd, IDC_EDIT_CID), FALSE);
    if (GetDlgItem(g_hwnd, IDC_EDIT_FROM)) EnableWindow(GetDlgItem(g_hwnd, IDC_EDIT_FROM), FALSE);
}

static void set_login_overlay_visible(int visible)
{
    if (g_login_panel) ShowWindow(g_login_panel, visible ? SW_SHOW : SW_HIDE);
    if (visible && g_edit_login_account) SetFocus(g_edit_login_account);
}

static void apply_login_state(void)
{
    if (!g_require_login) {
        set_main_controls_enabled(1);
        set_login_overlay_visible(0);
        if (g_hwnd) ShowWindow(g_hwnd, SW_SHOW);
        return;
    }

    if (g_is_logged_in) {
        set_main_controls_enabled(1);
        set_login_overlay_visible(0);
        if (g_hwnd) {
            ShowWindow(g_hwnd, SW_SHOW);
            SetForegroundWindow(g_hwnd);
            UpdateWindow(g_hwnd);
        }
    } else {
        set_main_controls_enabled(0);
        set_login_overlay_visible(1);
        if (g_hwnd) ShowWindow(g_hwnd, SW_HIDE);
    }
}

static const char *step_state_text(int st)
{
    switch (st) {
    case 1: return "进行中";
    case 2: return "已完成";
    case 3: return "已跳过(缓存)";
    case 4: return "失败";
    default: return "等待";
    }
}

static void update_progress_panel(void)
{
    char text[512];
    wchar_t wtext[512];
    if (!g_edit_progress) return;

    snprintf(text, sizeof(text),
             "步骤进度\n"
             "AS 认证: %s\n"
             "TGS 票据: %s\n"
             "V 转账: %s\n\n"
             "当前模式: %s\n"
             "%s",
             step_state_text(g_step_state[0]),
             step_state_text(g_step_state[1]),
             step_state_text(g_step_state[2]),
             g_ui_mode == 0 ? "普通" : "专家",
             g_ui_mode == 0 ? "普通模式已折叠协议日志，可切到专家模式查看明密文。"
                            : "专家模式显示完整协议日志。");
    if (utf8_to_wide_buf(text, wtext, (int)(sizeof(wtext) / sizeof(wtext[0]))) > 0)
        SetWindowTextW(g_edit_progress, wtext);
}

static void progress_reset_running(void)
{
    g_step_state[0] = 1;
    g_step_state[1] = 0;
    g_step_state[2] = 0;
    update_progress_panel();
}

static void progress_update_from_trace(const char *msg)
{
    if (!msg) return;
    if (strstr(msg, "[跳过] Step 1/3") != NULL) {
        g_step_state[0] = 3;
    } else if (strstr(msg, "Step 1/3") != NULL) {
        g_step_state[0] = 1;
    }

    if (strstr(msg, "[跳过] Step 2/3") != NULL) {
        if (g_step_state[0] == 1) g_step_state[0] = 2;
        g_step_state[1] = 3;
    } else if (strstr(msg, "Step 2/3") != NULL) {
        if (g_step_state[0] == 1) g_step_state[0] = 2;
        if (g_step_state[0] == 0) g_step_state[0] = 2;
        g_step_state[1] = 1;
    }

    if (strstr(msg, "Step 3/3") != NULL) {
        if (g_step_state[1] == 1) g_step_state[1] = 2;
        if (g_step_state[1] == 0) g_step_state[1] = 2;
        if (g_step_state[0] == 1) g_step_state[0] = 2;
        g_step_state[2] = 1;
    }
    update_progress_panel();
}

static void progress_finalize_from_result(void)
{
    ClientLastResult r;
    client_core_get_last_result(&r);
    if (r.success) {
        if (g_step_state[0] == 1) g_step_state[0] = 2;
        if (g_step_state[1] == 1) g_step_state[1] = 2;
        g_step_state[2] = 2;
    } else {
        if (r.stage >= 1 && r.stage <= 3) {
            if (r.stage > 1 && g_step_state[0] == 1) g_step_state[0] = 2;
            if (r.stage > 2 && g_step_state[1] == 1) g_step_state[1] = 2;
            g_step_state[r.stage - 1] = 4;
        } else if (g_step_state[2] == 1) {
            g_step_state[2] = 4;
        } else if (g_step_state[1] == 1) {
            g_step_state[1] = 4;
        } else if (g_step_state[0] == 1) {
            g_step_state[0] = 4;
        }
    }
    update_progress_panel();
}

static int wide_to_utf8_buf(const wchar_t *wtext, char *buf, int buf_len)
{
    if (!wtext || !buf || buf_len <= 0) return 0;
    return WideCharToMultiByte(CP_UTF8, 0, wtext, -1, buf, buf_len, NULL, NULL);
}

static void history_view_insert_cells(const wchar_t *c0,
                                      const wchar_t *c1,
                                      const wchar_t *c2,
                                      const wchar_t *c3)
{
    LVITEMW item;
    int row;

    if (!g_list_history) return;
    memset(&item, 0, sizeof(item));
    item.mask = LVIF_TEXT;
    item.iItem = ListView_GetItemCount(g_list_history);
    item.pszText = (LPWSTR)c0;
    row = ListView_InsertItem(g_list_history, &item);
    if (row < 0) return;
    ListView_SetItemText(g_list_history, row, 1, (LPWSTR)c1);
    ListView_SetItemText(g_list_history, row, 2, (LPWSTR)c2);
    ListView_SetItemText(g_list_history, row, 3, (LPWSTR)c3);
}

static int history_compare_cell(const wchar_t *a,
                                const wchar_t *b,
                                int col)
{
    /* col 2 = 金额, col 3 = 余额, 按数字排序 */
    if (col == 2 || col == 3) {
        double va = wcstod(a, NULL);
        double vb = wcstod(b, NULL);
        if (va < vb) return -1;
        if (va > vb) return 1;
        return 0;
    }
    return wcscmp(a, b);
}

static void history_sort_view(int col, int asc)
{
    int count;
    int i;
    int j;
    typedef struct {
        wchar_t cell[HISTORY_COL_COUNT][96];
    } HistoryRow;
    HistoryRow *rows;

    if (!g_list_history || col < 0 || col >= HISTORY_COL_COUNT) return;
    count = ListView_GetItemCount(g_list_history);
    if (count <= 1) return;

    rows = (HistoryRow *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                   sizeof(HistoryRow) * (size_t)count);
    if (!rows) return;

    for (i = 0; i < count; i++) {
        int c;
        for (c = 0; c < HISTORY_COL_COUNT; c++) {
            ListView_GetItemText(g_list_history, i, c,
                                 rows[i].cell[c],
                                 (int)(sizeof(rows[i].cell[c]) / sizeof(wchar_t)));
        }
    }

    for (i = 0; i < count - 1; i++) {
        for (j = 0; j < count - 1 - i; j++) {
            int cmp = history_compare_cell(rows[j].cell[col], rows[j + 1].cell[col], col);
            int need_swap = asc ? (cmp > 0) : (cmp < 0);
            if (need_swap) {
                HistoryRow tmp = rows[j];
                rows[j] = rows[j + 1];
                rows[j + 1] = tmp;
            }
        }
    }

    ListView_DeleteAllItems(g_list_history);
    for (i = 0; i < count; i++) {
        history_view_insert_cells(rows[i].cell[0], rows[i].cell[1],
                                  rows[i].cell[2], rows[i].cell[3]);
    }
    HeapFree(GetProcessHeap(), 0, rows);
}

static void build_history_export_path(const char *cfg_path, char *path, size_t path_len)
{
    char dir[520] = {0};
    char log_dir[640] = {0};
    if (!path || path_len == 0) return;

    build_cfg_dir(cfg_path, dir, sizeof(dir));
    snprintf(log_dir, sizeof(log_dir), "%s\\logs", dir);
    CreateDirectoryA(log_dir, NULL);
    snprintf(path, path_len, "%s\\client_txn_history_export.csv", log_dir);
}

static void csv_write_field(FILE *f, const wchar_t *wtext)
{
    char utf8[512] = {0};
    int i;
    if (!f) return;
    if (!wtext) wtext = L"";
    wide_to_utf8_buf(wtext, utf8, (int)sizeof(utf8));

    fputc('"', f);
    for (i = 0; utf8[i] != '\0'; i++) {
        if (utf8[i] == '"') fputc('"', f);
        fputc((unsigned char)utf8[i], f);
    }
    fputc('"', f);
}

static int history_export_current_view_csv(const char *cfg_path)
{
    char out_path[640] = {0};
    FILE *f;
    int row_count;
    int i;
    int c;

    if (!g_list_history) return -1;
    build_history_export_path(cfg_path, out_path, sizeof(out_path));
    f = fopen(out_path, "wb");
    if (!f) return -1;

    fputc(0xEF, f); fputc(0xBB, f); fputc(0xBF, f);
    fprintf(f, "日期时间,摘要,金额(CNY),余额(CNY)\n");

    row_count = ListView_GetItemCount(g_list_history);
    for (i = 0; i < row_count; i++) {
        wchar_t cell[HISTORY_COL_COUNT][128];
        for (c = 0; c < HISTORY_COL_COUNT; c++) {
            ListView_GetItemText(g_list_history, i, c,
                                 cell[c],
                                 (int)(sizeof(cell[c]) / sizeof(wchar_t)));
            csv_write_field(f, cell[c]);
            if (c < HISTORY_COL_COUNT - 1) fputc(',', f);
        }
        fputc('\n', f);
    }
    fclose(f);
    return row_count;
}

static void history_view_set_column_widths(int view_width)
{
    int content_w;
    int avail;
    if (!g_list_history || view_width <= 20) return;
    content_w = view_width - 20;
    if (content_w < 300) content_w = 300;
    avail = content_w - 10;
    if (avail < 280) avail = 280;

    ListView_SetColumnWidth(g_list_history, 0, avail * 40 / 100); /* 日期时间 */
    ListView_SetColumnWidth(g_list_history, 1, avail * 30 / 100); /* 摘要 */
    ListView_SetColumnWidth(g_list_history, 2, avail * 15 / 100); /* 金额 */
    ListView_SetColumnWidth(g_list_history, 3, avail * 15 / 100); /* 余额 */
}

static void history_view_init_columns(void)
{
    LVCOLUMNW col;
    if (!g_list_history) return;

    memset(&col, 0, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH;

    col.pszText = L"日期时间";  col.cx = 150; ListView_InsertColumn(g_list_history, 0, &col);
    col.pszText = L"摘要";      col.cx = 130; ListView_InsertColumn(g_list_history, 1, &col);
    col.pszText = L"金额";      col.cx = 100; ListView_InsertColumn(g_list_history, 2, &col);
    col.pszText = L"余额";      col.cx = 100; ListView_InsertColumn(g_list_history, 3, &col);
}

static void history_view_clear(void)
{
    if (!g_list_history) return;
    ListView_DeleteAllItems(g_list_history);
}

static void history_view_add_row(const char *line)
{
    /* 新格式: YYYY-MM-DD HH:MM:SS|type|cid|peer|signed_amount|balance_after */
    char dt[32]    = "-";
    char type[16]  = "-";
    char cid[32]   = "-";
    char peer[64]  = "-";
    char samount[32] = "-"; /* 带符号金额, e.g. +100.00 或 -100.00 */
    char sbalance[32] = "-";
    char summary[96] = "-"; /* 摘要列: type + peer */
    wchar_t wdt[48], wsummary[128], wamt[48], wbal[48];

    if (!g_list_history || !line) return;

    /* 考虑旧格式兼容: 用管道分隔的新格式 */
    if (sscanf(line, "%31[^|]|%15[^|]|%31[^|]|%63[^|]|%31[^|]|%31[^\n]",
               dt, type, cid, peer, samount, sbalance) >= 5) {
        /* ok */
    } else {
        /* 老格式兑容: 日期就是第一列根 */
        strncpy(dt, line, sizeof(dt) - 1);
        strncpy(type, "?", sizeof(type) - 1);
    }

    if (strcmp(type, "支出") == 0)
        snprintf(summary, sizeof(summary), "转出 → %s", peer);
    else if (strcmp(type, "收入") == 0)
        snprintf(summary, sizeof(summary), "到账 ← %s", peer);
    else if (strcmp(type, "失败") == 0)
        snprintf(summary, sizeof(summary), "转账失败 %s", peer);
    else
        snprintf(summary, sizeof(summary), "%s %s", type, peer);

    if (utf8_to_wide_buf(dt,      wdt,      (int)(sizeof(wdt)      / sizeof(wdt[0])))      <= 0) return;
    if (utf8_to_wide_buf(summary, wsummary, (int)(sizeof(wsummary) / sizeof(wsummary[0]))) <= 0) return;
    if (utf8_to_wide_buf(samount, wamt,     (int)(sizeof(wamt)     / sizeof(wamt[0])))     <= 0) return;
    if (utf8_to_wide_buf(sbalance[0] ? sbalance : "-",
                         wbal, (int)(sizeof(wbal) / sizeof(wbal[0]))) <= 0) return;

    {
        LVITEMW item;
        int row;
        memset(&item, 0, sizeof(item));
        item.mask   = LVIF_TEXT;
        item.iItem  = ListView_GetItemCount(g_list_history);
        item.pszText = wdt;
        row = ListView_InsertItem(g_list_history, &item);
        if (row < 0) return;
        ListView_SetItemText(g_list_history, row, 1, wsummary);
        ListView_SetItemText(g_list_history, row, 2, wamt);
        ListView_SetItemText(g_list_history, row, 3, wbal);
    }
}

static void apply_dynamic_layout(int client_w, int client_h)
{
    int left_w;
    int right_x;
    int right_w;
    int y_status = 170;
    int h_status = 104;
    int y_accounts = 306;
    int h_accounts = 152;
    int y_history_title;
    int y_history_filter;
    int y_history_list;
    int h_history_list;
    int pad = 6;
    int filter_time_w = 110;
    int filter_type_w = 92;
    int filter_label_w = 56;
    int filter_gap = 10;
    int filter_block_w;
    int filter_x;
    int login_w;
    int login_h;
    int login_x;
    int login_y;

    if (client_w <= 0 || client_h <= 0) return;
    left_w = client_w * 48 / 100;
    if (left_w < 360) left_w = 360;
    if (left_w > 620) left_w = 620;
    right_x = left_w + 16;
    right_w = client_w - right_x - 6;
    if (right_w < 320) {
        right_w = 320;
        left_w = client_w - right_w - 22;
        if (left_w < 360) left_w = 360;
        right_x = left_w + 16;
        right_w = client_w - right_x - 6;
    }

    /* 最近交易区整体下移，避免压住“账户概览”区域 */
    y_history_title = y_accounts + h_accounts + 10;
    y_history_filter = y_history_title + 20;
    y_history_list = y_history_filter + 24;
    h_history_list = client_h - y_history_list - 6;
    if (h_history_list < 120) h_history_list = 120;

    /* 右对齐筛选条：时间 + 类型，两组控件不重叠 */
    filter_block_w = filter_label_w + filter_time_w + filter_gap +
                     filter_label_w + filter_type_w;
    filter_x = left_w - pad - filter_block_w;
    if (filter_x < 110) filter_x = 110;

    if (g_edit_status)
        SetWindowPos(g_edit_status, NULL, 6, y_status, left_w, h_status, SWP_NOZORDER);
    if (g_edit_accounts)
        SetWindowPos(g_edit_accounts, NULL, 6, y_accounts, left_w, h_accounts, SWP_NOZORDER);
    if (g_list_history)
        SetWindowPos(g_list_history, NULL, 6, y_history_list, left_w, h_history_list, SWP_NOZORDER);
    history_view_set_column_widths(left_w);
    if (g_lbl_history)
        SetWindowPos(g_lbl_history, NULL, 6, y_history_title, 132, 20, SWP_NOZORDER);
    if (g_lbl_history_time)
        SetWindowPos(g_lbl_history_time, NULL, filter_x, y_history_filter, filter_label_w, 20, SWP_NOZORDER);
    if (g_lbl_history_type)
        SetWindowPos(g_lbl_history_type, NULL,
                     filter_x + filter_label_w + filter_time_w + filter_gap,
                     y_history_filter, filter_label_w, 20, SWP_NOZORDER);
    if (g_cmb_history_filter)
        SetWindowPos(g_cmb_history_filter, NULL,
                     filter_x + filter_label_w + filter_time_w + filter_gap + filter_label_w,
                     y_history_filter - 2, filter_type_w, 220, SWP_NOZORDER);
    if (g_cmb_history_time_filter)
        SetWindowPos(g_cmb_history_time_filter, NULL,
                     filter_x + filter_label_w,
                     y_history_filter - 2, filter_time_w, 220, SWP_NOZORDER);
    if (g_btn_export)
        SetWindowPos(g_btn_export, NULL, 226, 108, 100, 28, SWP_NOZORDER);
    if (g_lbl_result)
        SetWindowPos(g_lbl_result, NULL, right_x, 148, 120, 18, SWP_NOZORDER);
    if (g_edit_result)
        SetWindowPos(g_edit_result, NULL, right_x, 170, right_w, 96, SWP_NOZORDER);
    if (g_lbl_progress)
        SetWindowPos(g_lbl_progress, NULL, right_x, 276, 120, 18, SWP_NOZORDER);
    if (g_edit_progress)
        SetWindowPos(g_edit_progress, NULL, right_x, 298, right_w,
                     g_ui_mode == 0 ? (client_h - 298 - 6) : 120, SWP_NOZORDER);
    if (g_lbl_trace)
        SetWindowPos(g_lbl_trace, NULL, right_x, 430, 120, 18, SWP_NOZORDER);
    if (g_edit_trace)
        SetWindowPos(g_edit_trace, NULL, right_x, 452, right_w, client_h - 452 - 6, SWP_NOZORDER);

    login_w = 420;
    login_h = 220;
    if (g_login_panel && g_hwnd) {
        RECT rcw;
        GetWindowRect(g_hwnd, &rcw);
        login_x = rcw.left + ((rcw.right - rcw.left) - login_w) / 2;
        login_y = rcw.top + ((rcw.bottom - rcw.top) - login_h) / 2;
        if (login_x < 40) login_x = 40;
        if (login_y < 40) login_y = 40;
        SetWindowPos(g_login_panel, NULL, login_x, login_y, login_w, login_h, SWP_NOZORDER);
    }

    if (g_ui_mode == 0) {
        if (g_lbl_trace) ShowWindow(g_lbl_trace, SW_HIDE);
        if (g_edit_trace) ShowWindow(g_edit_trace, SW_HIDE);
    } else {
        if (g_lbl_trace) ShowWindow(g_lbl_trace, SW_SHOW);
        if (g_edit_trace) ShowWindow(g_edit_trace, SW_SHOW);
    }
}

static int history_match_filter(const char *line)
{
    char type[16] = {0};
    if (!line) return 0;
    /* 新格式管道分隔: 第二字段是type */
    if (sscanf(line, "%*[^|]|%15[^|]", type) != 1) return g_history_filter == 0;
    if (g_history_filter == 1) return strcmp(type, "收入") == 0;
    if (g_history_filter == 2) return strcmp(type, "支出") == 0;
    if (g_history_filter == 3) return strcmp(type, "失败") == 0;
    return 1;
}

static int parse_history_time(const char *line, SYSTEMTIME *out_st, int *has_date)
{
    int y, m, d, hh, mm, ss;
    if (!line || !out_st || !has_date) return 0;

    memset(out_st, 0, sizeof(*out_st));
    *has_date = 0;

    /* 新格式: YYYY-MM-DD HH:MM:SS|… */
    if (sscanf(line, "%d-%d-%d %d:%d:%d", &y, &m, &d, &hh, &mm, &ss) == 6) {
        out_st->wYear   = (WORD)y;
        out_st->wMonth  = (WORD)m;
        out_st->wDay    = (WORD)d;
        out_st->wHour   = (WORD)hh;
        out_st->wMinute = (WORD)mm;
        out_st->wSecond = (WORD)ss;
        *has_date = 1;
        return 1;
    }
    return 0;
}

static int history_match_time_filter(const char *line)
{
    SYSTEMTIME row_st;
    SYSTEMTIME now;
    FILETIME row_ft;
    FILETIME now_ft;
    ULARGE_INTEGER row_ui;
    ULARGE_INTEGER now_ui;
    ULONGLONG diff_100ns;
    ULONGLONG max_100ns;
    int has_date = 0;
    int days;

    if (g_history_time_filter == 0) return 1;
    if (!parse_history_time(line, &row_st, &has_date)) return 0;
    if (!has_date) return 0;

    GetLocalTime(&now);
    if (g_history_time_filter == 1) {
        return row_st.wYear == now.wYear &&
               row_st.wMonth == now.wMonth &&
               row_st.wDay == now.wDay;
    }

    if (!SystemTimeToFileTime(&row_st, &row_ft)) return 0;
    if (!SystemTimeToFileTime(&now, &now_ft)) return 0;

    row_ui.LowPart = row_ft.dwLowDateTime;
    row_ui.HighPart = row_ft.dwHighDateTime;
    now_ui.LowPart = now_ft.dwLowDateTime;
    now_ui.HighPart = now_ft.dwHighDateTime;

    if (row_ui.QuadPart > now_ui.QuadPart) return 0;
    diff_100ns = now_ui.QuadPart - row_ui.QuadPart;
    days = (g_history_time_filter == 2) ? 7 : 30;
    max_100ns = (ULONGLONG)days * 24ULL * 60ULL * 60ULL * 10000000ULL;
    return diff_100ns <= max_100ns;
}

/* ---- 命令行设置的默认值（可被覆盖） ---- */
static wchar_t g_def_cid [32]  = L"";
static wchar_t g_def_from[32]  = L"";
static wchar_t g_def_to  [32]  = L"";

/* ================================================================
 * Trace 回调 — 从工作线程调用，PostMessage 给主窗口
 * ================================================================ */
static void trace_cb(const char *msg)
{
    size_t len = strlen(msg);
    char *copy = (char *)HeapAlloc(GetProcessHeap(), 0, len + 1);
    if (!copy) return;
    memcpy(copy, msg, len + 1);
    PostMessage(g_hwnd, WM_TRACE_LINE, 0, (LPARAM)copy);
}

/* ================================================================
 * 追加 UTF-8 文本到 trace 编辑框（在主线程调用）
 * 使用 MultiByteToWideChar 转码，确保中文正常显示
 * ================================================================ */
static void append_trace(const char *utf8)
{
    /* UTF-8 → UTF-16 */
    int wlen = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (wlen <= 0) return;
    wchar_t *wbuf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0,
                                          wlen * sizeof(wchar_t));
    if (!wbuf) return;
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, wlen);

    /* \n → \r\n */
    int extra = 0;
    for (int i = 0; wbuf[i]; i++)
        if (wbuf[i] == L'\n') extra++;
    wchar_t *crlf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0,
                                           (wlen + extra + 1) * sizeof(wchar_t));
    if (!crlf) { HeapFree(GetProcessHeap(), 0, wbuf); return; }
    int j = 0;
    for (int i = 0; wbuf[i]; i++) {
        if (wbuf[i] == L'\n' && (i == 0 || wbuf[i-1] != L'\r'))
            crlf[j++] = L'\r';
        crlf[j++] = wbuf[i];
    }
    crlf[j] = L'\0';
    HeapFree(GetProcessHeap(), 0, wbuf);

    int len = GetWindowTextLength(g_edit_trace);
    SendMessage(g_edit_trace, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessage(g_edit_trace, EM_REPLACESEL, FALSE, (LPARAM)crlf);
    SendMessage(g_edit_trace, WM_VSCROLL, SB_BOTTOM, 0);
    HeapFree(GetProcessHeap(), 0, crlf);
}

static int utf8_to_wide_buf(const char *utf8, wchar_t *wbuf, int wbuf_len)
{
    if (!utf8 || !wbuf || wbuf_len <= 0) return 0;
    return MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, wbuf_len);
}

static void set_edit_text_utf8(HWND edit, const char *utf8)
{
    int wlen;
    wchar_t *wbuf;
    wchar_t *crlf;
    int extra = 0;
    int i;
    int j;

    if (!edit || !utf8) return;
    wlen = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (wlen <= 0) return;

    wbuf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)wlen * sizeof(wchar_t));
    if (!wbuf) return;
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, wlen);

    for (i = 0; wbuf[i]; i++) {
        if (wbuf[i] == L'\n' && (i == 0 || wbuf[i - 1] != L'\r')) extra++;
    }
    crlf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0,
                                (size_t)(wlen + extra + 1) * sizeof(wchar_t));
    if (!crlf) {
        HeapFree(GetProcessHeap(), 0, wbuf);
        return;
    }

    j = 0;
    for (i = 0; wbuf[i]; i++) {
        if (wbuf[i] == L'\n' && (i == 0 || wbuf[i - 1] != L'\r')) crlf[j++] = L'\r';
        crlf[j++] = wbuf[i];
    }
    crlf[j] = L'\0';
    SetWindowTextW(edit, crlf);

    HeapFree(GetProcessHeap(), 0, crlf);
    HeapFree(GetProcessHeap(), 0, wbuf);
}

static const char *skip_line_prefix(const char *p)
{
    if (!p) return p;
    if ((unsigned char)p[0] == 0xEF &&
        (unsigned char)p[1] == 0xBB &&
        (unsigned char)p[2] == 0xBF) {
        p += 3;
    }
    while (*p && isspace((unsigned char)*p)) p++;
    return p;
}

static void trim_tail(char *s)
{
    size_t n;
    if (!s) return;
    n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[n - 1] = '\0';
        n--;
    }
}

static void build_auth_path(const char *cfg_path, char *path, size_t path_len)
{
    char dir[520] = {0};
    if (!cfg_path || !path || path_len == 0) return;

    build_cfg_dir(cfg_path, dir, sizeof(dir));
    snprintf(path, path_len, "%s\\keys\\user_auth.csv", dir);
}

static int authenticate_user(const char *cfg_path,
                             const char *account,
                             const char *password,
                             char *out_cid,
                             size_t out_cid_len,
                             char *out_from,
                             size_t out_from_len,
                             char *out_to,
                             size_t out_to_len)
{
    char auth_path[640] = {0};
    FILE *f;
    char line[256];

    if (!cfg_path || !account || !password || !account[0] || !password[0]) return 0;
    build_auth_path(cfg_path, auth_path, sizeof(auth_path));
    f = fopen(auth_path, "r");
    if (!f) return -1;

    while (fgets(line, sizeof(line), f)) {
        char *p = (char *)skip_line_prefix(line);
        char rec_account[32] = {0};
        char rec_password[64] = {0};
        char rec_cid[32] = {0};
        char rec_to[32] = {0};

        trim_tail(p);
        if (p[0] == '\0' || p[0] == '#') continue;
        if (sscanf(p, " %31[^,],%63[^,],%31[^,],%31[^\r\n]",
                   rec_account, rec_password, rec_cid, rec_to) < 3) {
            continue;
        }

        trim_tail(rec_account);
        trim_tail(rec_password);
        trim_tail(rec_cid);
        trim_tail(rec_to);

        if (strcmp(rec_account, account) == 0 && strcmp(rec_password, password) == 0) {
            if (out_cid && out_cid_len > 0) strncpy(out_cid, rec_cid, out_cid_len - 1);
            if (out_from && out_from_len > 0) strncpy(out_from, rec_account, out_from_len - 1);
            if (out_to && out_to_len > 0) strncpy(out_to, rec_to, out_to_len - 1);
            fclose(f);
            return 1;
        }
    }

    fclose(f);
    return 0;
}

static int perform_login(void)
{
    char cfg_path[512] = {0};
    char account[32] = {0};
    char password[64] = {0};
    char cid[32] = {0};
    char from[32] = {0};
    char to[32] = {0};
    int auth_rc;

    if (!g_hwnd || !g_edit_login_account || !g_edit_login_password) return 0;

    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
    GetWindowTextA(g_edit_login_account, account, sizeof(account));
    GetWindowTextA(g_edit_login_password, password, sizeof(password));
    trim_tail(cfg_path);
    trim_tail(account);
    trim_tail(password);

    if (account[0] == '\0' || password[0] == '\0') {
        MessageBoxW(g_hwnd, L"请输入账户号和密码。", L"登录失败", MB_ICONWARNING);
        return 0;
    }

    auth_rc = authenticate_user(cfg_path, account, password,
                                cid, sizeof(cid), from, sizeof(from), to, sizeof(to));
    if (auth_rc < 0) {
        MessageBoxW(g_hwnd, L"找不到登录凭据文件 keys\\user_auth.csv。", L"登录失败", MB_ICONERROR);
        return 0;
    }
    if (auth_rc == 0) {
        MessageBoxW(g_hwnd, L"账户号或密码错误，请重试。", L"登录失败", MB_ICONWARNING);
        SetWindowTextW(g_edit_login_password, L"");
        SetFocus(g_edit_login_password);
        return 0;
    }

    SetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_CID), cid);
    SetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_FROM), from);
    SetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_TO), to[0] ? to : "");
    SetWindowTextW(g_edit_login_password, L"");
    strncpy(g_login_default_to, to, sizeof(g_login_default_to) - 1);
    strncpy(g_last_result, "已登录", sizeof(g_last_result) - 1);
    g_last_result[sizeof(g_last_result) - 1] = '\0';
    g_has_watch_balance = 0;
    g_is_logged_in = 1;
    apply_login_state();
    update_status_panel();
    update_accounts_panel();
    update_result_panel();
    update_progress_panel();
    history_load_to_view(cfg_path);
    append_trace("\n[LOGIN] 登录成功，已进入当前账户界面。\n");
    show_balances(cfg_path);
    return 1;
}

static void build_cfg_dir(const char *cfg_path, char *dir, size_t dir_len)
{
    const char *s1;
    const char *s2;
    const char *sep;

    if (!cfg_path || !dir || dir_len == 0) return;
    s1 = strrchr(cfg_path, '\\');
    s2 = strrchr(cfg_path, '/');
    sep = (s1 && s2) ? (s1 > s2 ? s1 : s2) : (s1 ? s1 : s2);
    if (sep) {
        size_t n = (size_t)(sep - cfg_path);
        if (n < dir_len) {
            memcpy(dir, cfg_path, n);
            dir[n] = '\0';
            return;
        }
    }
    strncpy(dir, ".", dir_len - 1);
}

static void build_history_path(const char *cfg_path, const char *account, char *path, size_t path_len)
{
    char dir[520] = {0};
    char log_dir[640] = {0};
    char safe_account[64] = "unknown";
    int i;
    if (!path || path_len == 0) return;

    build_cfg_dir(cfg_path, dir, sizeof(dir));
    snprintf(log_dir, sizeof(log_dir), "%s\\logs", dir);
    CreateDirectoryA(log_dir, NULL);

    if (account && account[0]) {
        strncpy(safe_account, account, sizeof(safe_account) - 1);
        for (i = 0; safe_account[i]; i++) {
            char c = safe_account[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-'))
                safe_account[i] = '_';
        }
    }
    snprintf(path, path_len, "%s\\txn_%s.log", log_dir, safe_account);
}

static void history_load_to_view(const char *cfg_path)
{
    char history_path[640] = {0};
    char account[32] = {0};
    FILE *f;
    char line[512];
    char recent[HISTORY_VIEW_MAX][512];
    int seen = 0;
    int i;
    int start;

    if (!g_list_history) return;
    history_view_clear();
    if (g_require_login && !g_is_logged_in) return;

    if (g_hwnd)
        GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_FROM), account, sizeof(account));
    trim_tail(account);

    build_history_path(cfg_path, account, history_path, sizeof(history_path));
    f = fopen(history_path, "r");
    if (!f) return;

    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (line[0] == '\0' || !history_match_filter(line) || !history_match_time_filter(line)) continue;
        strncpy(recent[seen % HISTORY_VIEW_MAX], line,
                sizeof(recent[0]) - 1);
        recent[seen % HISTORY_VIEW_MAX][sizeof(recent[0]) - 1] = '\0';
        seen++;
    }
    fclose(f);

    start = seen > HISTORY_VIEW_MAX ? seen - HISTORY_VIEW_MAX : 0;
    for (i = seen - 1; i >= start; i--) {
        history_view_add_row(recent[i % HISTORY_VIEW_MAX]);
    }
    if (g_history_sort_col >= 0) {
        history_sort_view(g_history_sort_col, g_history_sort_asc);
    }
}

static void history_append_entry(const char *cfg_path, const char *account, const char *line)
{
    char history_path[640] = {0};
    FILE *f;
    if (!line || line[0] == '\0') return;

    build_history_path(cfg_path, account, history_path, sizeof(history_path));
    f = fopen(history_path, "a");
    if (!f) return;
    fprintf(f, "%s\n", line);
    fclose(f);
}

static const char *stage_text_from_id(int stage)
{
    switch (stage) {
    case 1: return "AS 认证阶段";
    case 2: return "TGS 票据阶段";
    case 3: return "V 服务阶段";
    default: return "本地处理";
    }
}

static void update_result_panel(void)
{
    ClientLastResult result;
    char text[768];

    if (!g_edit_result) return;
    if (g_require_login && !g_is_logged_in) {
        set_edit_text_utf8(g_edit_result,
                           "结果卡片\n状态: 待登录\n说明: 请先输入账户号和密码，登录后再发起转账。\n");
        return;
    }
    client_core_get_last_result(&result);

    if (result.summary[0] == '\0') {
        snprintf(text, sizeof(text),
                 "结果卡片\n"
                 "状态: 尚未开始\n"
                 "说明: 请先填写参数并执行转账。\n"
                 "这里会显示最近一次协议执行结果。\n");
    } else {
        snprintf(text, sizeof(text),
                 "结果卡片\n"
                 "状态: %s\n"
                 "阶段: %s\n"
                 "摘要: %s\n"
                 "细节: %s",
                 result.success ? "成功" : "失败",
                 stage_text_from_id(result.stage),
                 result.summary,
                 result.detail[0] ? result.detail : "无");
        if (result.server_error_code != 0) {
            snprintf(text + strlen(text), sizeof(text) - strlen(text),
                     "\n错误码: 0x%02X", result.server_error_code);
        }
        if (result.txn_result != 0) {
            snprintf(text + strlen(text), sizeof(text) - strlen(text),
                     "\n业务结果码: 0x%02X", result.txn_result);
        }
    }

    set_edit_text_utf8(g_edit_result, text);
}

static void build_accounts_path(const char *cfg_path, char *path, size_t path_len)
{
    char dir[520] = {0};
    if (!cfg_path || !path || path_len == 0) return;

    build_cfg_dir(cfg_path, dir, sizeof(dir));
    snprintf(path, path_len, "%s\\keys\\accounts.json", dir);
}

static int load_account_snapshot(const char *cfg_path,
                                 const char *target_account,
                                 double *target_balance,
                                 int *has_target,
                                 double *total_balance,
                                 int *account_count,
                                 char *target_balance_text,
                                 size_t target_balance_text_len)
{
    char accounts_path[640] = {0};
    FILE *f;
    char line[128];

    if (target_balance) *target_balance = 0.0;
    if (has_target) *has_target = 0;
    if (total_balance) *total_balance = 0.0;
    if (account_count) *account_count = 0;
    if (target_balance_text && target_balance_text_len > 0) {
        strncpy(target_balance_text, "未知", target_balance_text_len - 1);
    }

    build_accounts_path(cfg_path, accounts_path, sizeof(accounts_path));
    f = fopen(accounts_path, "r");
    if (!f) return 0;

    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        char *colon;
        char *nl;
        double value;

        p = (char *)skip_line_prefix(p);
        if (*p == '\n' || *p == '\0') continue;
        nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        colon = strchr(p, ':');
        if (!colon) continue;
        *colon = '\0';
        trim_tail(p);
        trim_tail(colon + 1);
        value = atof(colon + 1);

        if (total_balance) *total_balance += value;
        if (account_count) (*account_count)++;
        if (target_account && target_account[0] && strcmp(p, target_account) == 0) {
            if (target_balance) *target_balance = value;
            if (has_target) *has_target = 1;
            if (target_balance_text && target_balance_text_len > 0) {
                strncpy(target_balance_text, colon + 1, target_balance_text_len - 1);
            }
        }
    }
    fclose(f);
    return 1;
}

/* log格式: YYYY-MM-DD HH:MM:SS|type|cid|peer|signed_amount|balance_after
 * type: 支出 / 收入 / 失败
 * 竖线分隔，避免账号含空格时解析出错
 */
static void add_cashflow_entry(const char *cfg_path,
                               const char *type,
                               const char *cid,
                               const char *self_account,
                               const char *peer_account,
                               double amount,
                               int incoming,
                               double balance_after)
{
    SYSTEMTIME st;
    char line[512];
    char signed_amt[32];

    GetLocalTime(&st);
    snprintf(signed_amt, sizeof(signed_amt), incoming ? "+%.2f" : "-%.2f", amount);
    snprintf(line, sizeof(line),
             "%04u-%02u-%02u %02u:%02u:%02u|%s|%s|%s|%s|%.2f",
             (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
             (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
             type ? type : "支出",
             (cid && cid[0]) ? cid : "-",
             (peer_account && peer_account[0]) ? peer_account : "-",
             signed_amt,
             balance_after);

    history_append_entry(cfg_path, self_account, line);
    history_load_to_view(cfg_path);
}

static void poll_income_expense_events(const char *cfg_path)
{
    char current_account[32] = {0};
    char cid[32] = {0};
    double current_balance = 0.0;
    double total_balance = 0.0;
    int account_count = 0;
    int has_target = 0;
    double delta;

    if (!g_hwnd || !cfg_path || cfg_path[0] == '\0') return;
    if (g_require_login && !g_is_logged_in) return;
    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_FROM), current_account, sizeof(current_account));
    trim_tail(current_account);
    if (current_account[0] == '\0') {
        g_has_watch_balance = 0;
        return;
    }

    if (!load_account_snapshot(cfg_path,
                               current_account,
                               &current_balance,
                               &has_target,
                               &total_balance,
                               &account_count,
                               NULL,
                               0) || !has_target) {
        return;
    }

    if (!g_has_watch_balance || strcmp(g_watch_account, current_account) != 0) {
        strncpy(g_watch_account, current_account, sizeof(g_watch_account) - 1);
        g_watch_balance = current_balance;
        g_has_watch_balance = 1;
        return;
    }

    delta = current_balance - g_watch_balance;
    if (fabs(delta) < 0.005) return;

    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_CID), cid, sizeof(cid));
    trim_tail(cid);

    if (delta < -0.005 && g_has_suppress_outgoing &&
        strcmp(g_suppress_account, current_account) == 0 &&
        fabs((-delta) - g_suppress_outgoing_amount) < 0.01) {
        g_has_suppress_outgoing = 0;
    } else if (delta > 0.005) {
        add_cashflow_entry(cfg_path, "收入", cid, current_account, "外部入账", delta, 1, current_balance);
    } else {
        add_cashflow_entry(cfg_path, "支出", cid, current_account, "外部扣款", -delta, 0, current_balance);
    }

    g_watch_balance = current_balance;
}

static void update_accounts_panel(void)
{
    char cfg_path[512] = {0};
    char from[32] = {0};
    char amt[32] = {0};
    char from_balance[64] = "未知";
    char total_balance[64] = "0.00";
    char after_balance[64] = "未知";
    char text[1024];
    double total = 0.0;
    double from_value = 0.0;
    double amount_value = 0.0;
    int has_from_value = 0;
    int has_amount = 0;
    int account_count = 0;
    int snapshot_ok = 0;
    SYSTEMTIME st;

    if (!g_edit_accounts || !g_hwnd) return;
    if (g_require_login && !g_is_logged_in) {
        set_edit_text_utf8(g_edit_accounts,
                           "账户概览:\n  请先登录\n  登录后才会展示当前余额、预计转账后余额和账户总览。\n");
        return;
    }
    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_FROM), from, sizeof(from));
    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_AMT), amt, sizeof(amt));
    trim_tail(from);
    trim_tail(amt);
    if (sscanf(amt, "%lf", &amount_value) == 1 && amount_value >= 0.0) {
        has_amount = 1;
    }

    snapshot_ok = load_account_snapshot(cfg_path,
                                        from,
                                        &from_value,
                                        &has_from_value,
                                        &total,
                                        &account_count,
                                        from_balance,
                                        sizeof(from_balance));
    if (!snapshot_ok) {
        snprintf(text, sizeof(text),
                 "账户概览:\n"
                 "  %s\n"
                 "  当前余额: 未知\n"
                 "  预计转账后: 未知\n\n"
                 "账户数据文件不可读",
                 from[0] ? from : "我的账户");
        set_edit_text_utf8(g_edit_accounts, text);
        return;
    }

    if (has_from_value && has_amount) {
        snprintf(after_balance, sizeof(after_balance), "%.2f CNY", from_value - amount_value);
    }

    snprintf(total_balance, sizeof(total_balance), "%.2f", total);
    GetLocalTime(&st);
    snprintf(text, sizeof(text),
             "账户概览:\n"
             "  %s\n"
             "  当前余额: %s CNY\n"
             "  本次金额: %s CNY\n"
             "  预计转账后: %s\n\n"
             "  系统账户数: %d\n"
             "  系统总额: %s CNY\n"
             "  刷新时间: %02u:%02u:%02u",
             from[0] ? from : "我的账户",
             from_balance,
             amt[0] ? amt : "-",
             after_balance,
             account_count,
             total_balance,
             (unsigned)st.wHour,
             (unsigned)st.wMinute,
             (unsigned)st.wSecond);
    set_edit_text_utf8(g_edit_accounts, text);
}

static void update_status_panel(void)
{
    ClientCacheStatus status;
    char cid[32] = {0};
    char text[512];

    if (!g_edit_status || !g_hwnd) return;
    if (g_require_login && !g_is_logged_in) {
        set_edit_text_utf8(g_edit_status,
                           "客户端: -\n认证状态: 未登录\nTGT: 未获取\n服务票据(V): 未获取\n最近结果: 请先登录");
        return;
    }
    GetWindowTextA(GetDlgItem(g_hwnd, IDC_EDIT_CID), cid, sizeof(cid));
    client_core_get_cache_status(cid, "V", &status);

    snprintf(text, sizeof(text),
             "客户端: %s\n"
             "认证状态: %s\n"
             "TGT: %s\n"
             "服务票据(V): %s\n"
             "最近结果: %s",
             cid[0] ? cid : "-",
             status.tgt_valid ? "已登录，可复用凭据" : "尚未获取缓存凭据",
             status.tgt_valid ? "有效" : "未缓存/已过期",
             status.service_ticket_valid ? "有效" : "未缓存/已过期",
             g_last_result);
    if (status.tgt_valid) {
        snprintf(text + strlen(text), sizeof(text) - strlen(text),
                 "\nTGT 剩余: %u 秒", status.tgt_remaining_sec);
    }
    if (status.service_ticket_valid) {
        snprintf(text + strlen(text), sizeof(text) - strlen(text),
                 "\n服务票据剩余: %u 秒", status.service_ticket_remaining_sec);
    }
    set_edit_text_utf8(g_edit_status, text);
}

static void add_history_entry(int rc, const char *cfg_path)
{
    double out_amount = 0.0;
    double balance_after = 0.0;
    int has_bal = 0;
    int dummy_count = 0;

    if (!g_list_history || !g_has_last_request) return;
    if (rc == 0) {
        out_amount = atof(g_last_request.amt);
        load_account_snapshot(cfg_path, g_last_request.from,
                              &balance_after, &has_bal, NULL, &dummy_count, NULL, 0);
        add_cashflow_entry(cfg_path,
                           "支出",
                           g_last_request.cid,
                           g_last_request.from,
                           g_last_request.to,
                           out_amount,
                           0,
                           has_bal ? balance_after : 0.0);
        strncpy(g_suppress_account, g_last_request.from, sizeof(g_suppress_account) - 1);
        g_suppress_outgoing_amount = out_amount;
        g_has_suppress_outgoing = out_amount > 0.0 ? 1 : 0;
    } else {
        SYSTEMTIME st;
        char line[512];
        GetLocalTime(&st);
        snprintf(line, sizeof(line),
                 "%04u-%02u-%02u %02u:%02u:%02u|失败|%s|%s|-%.2f|0.00",
                 (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                 (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
                 g_last_request.cid,
                 g_last_request.to,
                 atof(g_last_request.amt));
        history_append_entry(cfg_path, g_last_request.from, line);
        history_load_to_view(cfg_path);
    }
}

/* ================================================================
 * 工作线程：执行转账，结束后发 WM_XFER_DONE
 * ================================================================ */
typedef struct {
    char cfg [512];
    char cid [32];
    char from[32];
    char to  [32];
    char amt [32];
    char pur [256];   /* protocol TransferPlain.purpose = 64B，留余量 */
} XferArgs;

static DWORD WINAPI xfer_thread(LPVOID param)
{
    XferArgs *a = (XferArgs *)param;
    client_core_set_trace(trace_cb);
    int rc = client_run_transfer(a->cfg, a->cid, "V",
                                 a->from, a->to, a->amt, a->pur);
    client_core_set_trace(NULL);
    HeapFree(GetProcessHeap(), 0, a);
    PostMessage(g_hwnd, WM_XFER_DONE, (WPARAM)rc, 0);
    return 0;
}

/* ================================================================
 * 辅助：从 cfg_path 推导 accounts.json 路径并显示当前余额
 * ================================================================ */
static void show_balances(const char *cfg_path)
{
    char path[640] = {0};
    char line[128];
    char msg[160];
    FILE *f;

    if (g_require_login && !g_is_logged_in) return;

    build_accounts_path(cfg_path, path, sizeof(path));
    f = fopen(path, "r");
    if (!f) {
        /* 静默失败——服务端未启动时 accounts.json 可能未初始化 */
        return;
    }

    append_trace("\n--- 当前账户余额 ---\n");
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        char *nl;
        char *colon;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\n' || *p == '\0') continue;
        nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        colon = strchr(p, ':');
        if (colon) {
            *colon = '\0';
            snprintf(msg, sizeof(msg), "  %-12s  %s CNY\n", p, colon + 1);
            append_trace(msg);
        }
    }
    fclose(f);
    append_trace("--------------------\n\n");
}

/* ================================================================
 * 辅助：创建控件（全部使用 Unicode W 版 API）
 * ================================================================ */
static HWND mk_lbl(HWND parent, LPCWSTR text, int x, int y, int w)
{
    return CreateWindowExW(0, L"STATIC", text,
                           WS_CHILD | WS_VISIBLE | SS_RIGHT,
                           x, y + 2, w, 22,
                           parent, NULL, NULL, NULL);
}

static HWND mk_edit(HWND parent, LPCWSTR def, int id,
                    int x, int y, int w)
{
    return CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", def,
                           WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                           x, y, w, 26,
                           parent, (HMENU)(intptr_t)id, NULL, NULL);
}

static void create_login_overlay(HWND hwnd)
{
    RECT owner = {0};
    int x;
    int y;

    if (!hwnd || g_login_panel) return;
    GetWindowRect(hwnd, &owner);
    x = owner.left + ((owner.right - owner.left) - 420) / 2;
    y = owner.top + ((owner.bottom - owner.top) - 220) / 2;
    if (x < 40) x = 40;
    if (y < 40) y = 40;

    g_login_panel = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        L"KerbBankLogin",
        L"账户登录",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        x, y, 420, 220,
        hwnd, NULL, g_hinst, NULL);
}

static LRESULT CALLBACK LoginWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        g_login_title = CreateWindowExW(0, L"STATIC", L"账户登录",
                                        WS_CHILD | WS_VISIBLE,
                                        24, 18, 120, 24,
                                        hwnd, NULL, NULL, NULL);
        g_login_hint = CreateWindowExW(0, L"STATIC",
                                       L"请先输入账户号和密码，登录成功后再进入客户端主界面。",
                                       WS_CHILD | WS_VISIBLE,
                                       24, 48, 340, 20,
                                       hwnd, NULL, NULL, NULL);
        CreateWindowExW(0, L"STATIC", L"账户:",
                        WS_CHILD | WS_VISIBLE,
                        24, 84, 60, 20,
                        hwnd, NULL, NULL, NULL);
        g_edit_login_account = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                               WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                               88, 80, 220, 26,
                                               hwnd, (HMENU)(intptr_t)IDC_LOGIN_ACCOUNT, NULL, NULL);
        CreateWindowExW(0, L"STATIC", L"密码:",
                        WS_CHILD | WS_VISIBLE,
                        24, 120, 60, 20,
                        hwnd, NULL, NULL, NULL);
        g_edit_login_password = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_PASSWORD,
                                                88, 116, 220, 26,
                                                hwnd, (HMENU)(intptr_t)IDC_LOGIN_PASSWORD, NULL, NULL);
        g_btn_login = CreateWindowExW(0, L"BUTTON", L"登录",
                                      WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                      320, 98, 72, 30,
                                      hwnd, (HMENU)(intptr_t)IDC_BTN_LOGIN, NULL, NULL);
        if (g_ui_font) {
            SendMessageW(hwnd, WM_SETFONT, (WPARAM)g_ui_font, TRUE);
            apply_ui_font_to_all_children(hwnd);
        }
        SetFocus(g_edit_login_account);
        return 0;

    case WM_COMMAND:
        if (LOWORD(wp) == IDC_BTN_LOGIN && HIWORD(wp) == BN_CLICKED) {
            perform_login();
            return 0;
        }
        break;

    case WM_CLOSE:
        if (g_require_login && !g_is_logged_in) {
            if (g_hwnd) DestroyWindow(g_hwnd);
            DestroyWindow(hwnd);
            return 0;
        }
        break;

    case WM_DESTROY:
        if (hwnd == g_login_panel) {
            g_login_panel = NULL;
            g_login_title = NULL;
            g_login_hint = NULL;
            g_edit_login_account = NULL;
            g_edit_login_password = NULL;
            g_btn_login = NULL;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ================================================================
 * 窗口过程
 * ================================================================ */
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg,
                                 WPARAM wp, LPARAM lp)
{
    switch (msg) {

    /* ---- WM_CREATE ---- */
    case WM_CREATE: {
        int dpi = get_system_dpi_x();
        int ui_h = -MulDiv(9, dpi, 72);
        int mono_h = -MulDiv(9, dpi, 72);

        g_ui_font = CreateFontW(ui_h, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei UI");
        /* 等宽字体 */
        g_mono = CreateFontW(mono_h, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                              CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              FIXED_PITCH | FF_MODERN, L"Consolas");
        if (!g_ui_font) g_ui_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        if (!g_mono) g_mono = g_ui_font;

        /* ── 第 1 行：配置文件 / 客户端 ID ── */
        mk_lbl (hwnd, L"配置文件:", 6, 10, 70);
        mk_edit(hwnd, L"system.cfg", IDC_EDIT_CFG, 80, 10, 400);
        mk_lbl (hwnd, L"客户端 ID:", 490, 10, 74);
        mk_edit(hwnd, g_def_cid,    IDC_EDIT_CID, 568, 10, 120);
        mk_lbl (hwnd, L"显示模式:", 694, 10, 74);
        g_cmb_mode = CreateWindowExW(
            0, L"COMBOBOX", L"",
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            772, 10, 120, 220,
            hwnd, (HMENU)IDC_MODE_FILTER, NULL, NULL);
        SendMessageW(g_cmb_mode, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessageW(g_cmb_mode, CB_ADDSTRING, 0, (LPARAM)L"普通模式");
        SendMessageW(g_cmb_mode, CB_ADDSTRING, 0, (LPARAM)L"专家模式");
        SendMessageW(g_cmb_mode, CB_SETCURSEL, 0, 0);

        /* ── 第 2 行：源/目标账户 ── */
        mk_lbl (hwnd, L"源账户:", 6, 42, 70);
        mk_edit(hwnd, g_def_from,   IDC_EDIT_FROM, 80, 42, 160);
        mk_lbl (hwnd, L"目标账户:", 250, 42, 70);
        mk_edit(hwnd, g_def_to,     IDC_EDIT_TO,   324, 42, 160);

        /* ── 第 3 行：金额 / 用途 ── */
        mk_lbl (hwnd, L"金额(CNY):", 6, 74, 74);
        mk_edit(hwnd, L"100.00",     IDC_EDIT_AMT,  84, 74, 110);
        mk_lbl (hwnd, L"用途:", 204, 74, 44);
        mk_edit(hwnd, L"test transfer", IDC_EDIT_PUR, 252, 74, 280);

        /* ── 第 4 行：按钮 ── */
        CreateWindowExW(0, L"BUTTON", L"执行转账",
                        WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                        6, 108, 110, 28, hwnd, (HMENU)IDC_BTN_RUN,
                        NULL, NULL);
        CreateWindowExW(0, L"BUTTON", L"清空日志",
                        WS_CHILD | WS_VISIBLE,
                        126, 108, 90, 28, hwnd, (HMENU)IDC_BTN_CLR,
                        NULL, NULL);
        g_btn_export = CreateWindowExW(0, L"BUTTON", L"导出CSV",
                           WS_CHILD | WS_VISIBLE,
                           226, 108, 100, 28, hwnd, (HMENU)IDC_BTN_EXPORT,
                           NULL, NULL);

        CreateWindowExW(0, L"STATIC", L"安全状态",
                        WS_CHILD | WS_VISIBLE,
                        6, 148, 100, 18, hwnd, NULL, NULL, NULL);
        g_edit_status = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            6, 170, 280, 104,
            hwnd, (HMENU)IDC_STATUS, NULL, NULL);
        SendMessage(g_edit_status, WM_SETFONT, (WPARAM)g_mono, TRUE);

        CreateWindowExW(0, L"STATIC", L"账户概览",
                        WS_CHILD | WS_VISIBLE,
                        6, 284, 100, 18, hwnd, NULL, NULL, NULL);
        g_edit_accounts = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            6, 306, 280, 152,
            hwnd, (HMENU)IDC_ACCOUNTS, NULL, NULL);
        SendMessage(g_edit_accounts, WM_SETFONT, (WPARAM)g_mono, TRUE);

        g_lbl_result = CreateWindowExW(0, L"STATIC", L"执行结果",
                           WS_CHILD | WS_VISIBLE,
                           296, 148, 100, 18, hwnd, NULL, NULL, NULL);
        g_edit_result = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            296, 170, 618, 96,
            hwnd, (HMENU)IDC_RESULT, NULL, NULL);
        SendMessage(g_edit_result, WM_SETFONT, (WPARAM)g_mono, TRUE);

        g_lbl_history = CreateWindowExW(0, L"STATIC", L"最近交易",
                                        WS_CHILD | WS_VISIBLE,
                                        6, 446, 100, 18, hwnd, NULL, NULL, NULL);
        g_lbl_history_time = CreateWindowExW(0, L"STATIC", L"时间:",
                                             WS_CHILD | WS_VISIBLE,
                                             32, 468, 48, 18, hwnd, NULL, NULL, NULL);
        g_lbl_history_type = CreateWindowExW(0, L"STATIC", L"类型:",
                                             WS_CHILD | WS_VISIBLE,
                                             134, 468, 48, 18, hwnd, NULL, NULL, NULL);
        g_cmb_history_filter = CreateWindowExW(
            0, L"COMBOBOX", L"",
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            188, 466, 86, 220,
            hwnd, (HMENU)IDC_HISTORY_FILTER, NULL, NULL);
        SendMessageW(g_cmb_history_filter, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessageW(g_cmb_history_filter, CB_ADDSTRING, 0, (LPARAM)L"全部");
        SendMessageW(g_cmb_history_filter, CB_ADDSTRING, 0, (LPARAM)L"收入");
        SendMessageW(g_cmb_history_filter, CB_ADDSTRING, 0, (LPARAM)L"支出");
        SendMessageW(g_cmb_history_filter, CB_ADDSTRING, 0, (LPARAM)L"失败");
        SendMessageW(g_cmb_history_filter, CB_SETCURSEL, 0, 0);

        g_cmb_history_time_filter = CreateWindowExW(
            0, L"COMBOBOX", L"",
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            84, 466, 96, 220,
            hwnd, (HMENU)IDC_HISTORY_TIME_FILTER, NULL, NULL);
        SendMessageW(g_cmb_history_time_filter, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessageW(g_cmb_history_time_filter, CB_ADDSTRING, 0, (LPARAM)L"全部时间");
        SendMessageW(g_cmb_history_time_filter, CB_ADDSTRING, 0, (LPARAM)L"今日");
        SendMessageW(g_cmb_history_time_filter, CB_ADDSTRING, 0, (LPARAM)L"近7天");
        SendMessageW(g_cmb_history_time_filter, CB_ADDSTRING, 0, (LPARAM)L"近30天");
        SendMessageW(g_cmb_history_time_filter, CB_SETCURSEL, 0, 0);

        g_list_history = CreateWindowExW(
            WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
            LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            6, 490, 280, 158,
            hwnd, (HMENU)IDC_HISTORY, NULL, NULL);
        SendMessage(g_list_history, WM_SETFONT, (WPARAM)g_mono, TRUE);
        ListView_SetExtendedListViewStyle(g_list_history,
            LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        history_view_init_columns();

        g_lbl_trace = CreateWindowExW(0, L"STATIC", L"协议日志",
                                      WS_CHILD | WS_VISIBLE,
                                      296, 430, 100, 18, hwnd, NULL, NULL, NULL);

        g_lbl_progress = CreateWindowExW(0, L"STATIC", L"执行进度",
                                         WS_CHILD | WS_VISIBLE,
                                         296, 276, 100, 18, hwnd, NULL, NULL, NULL);
        g_edit_progress = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            296, 298, 618, 120,
            hwnd, (HMENU)IDC_PROGRESS, NULL, NULL);
        SendMessage(g_edit_progress, WM_SETFONT, (WPARAM)g_mono, TRUE);

        /* ── Trace 编辑区 ── */
        g_edit_trace = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL |
            ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
            296, 452, 618, 196,
            hwnd, (HMENU)IDC_TRACE, NULL, NULL);
        SendMessage(g_edit_trace, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_edit_trace, EM_LIMITTEXT, 4 * 1024 * 1024, 0);

        if (g_require_login) {
            create_login_overlay(hwnd);
        }

        /* 先统一UI字体，再覆盖关键明细区为等宽字体，保证数字对齐可读 */
        apply_ui_font_to_all_children(hwnd);
        SendMessage(g_cmb_mode, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_cmb_history_filter, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_cmb_history_time_filter, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_edit_status, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_edit_accounts, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_edit_result, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_edit_progress, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_edit_trace, WM_SETFONT, (WPARAM)g_mono, TRUE);
        SendMessage(g_list_history, WM_SETFONT, (WPARAM)g_mono, TRUE);

        /* 欢迎提示（UTF-8 字面量，经 append_trace 转码后正确显示） */
        append_trace("=== Kerberos+RSA 银行转账协议演示（客户端）===\n");
        append_trace("填写参数后点击「执行转账」，下方将实时显示明文与密文信息。\n");
        append_trace("【AS 阶段】 Kc / Nonce_C1(明文) → Kctgs(解密后)  TGT(密文)\n");
        append_trace("【TGS阶段】 Authenticator(明文) → 密文  Kcv(解密后)  Ticket_v(密文)\n");
        append_trace("【V  阶段】 TransferPlain(明文) → RSA签名 → DES加密  TS_5+1验证\n");

        /* 显示初始账户余额（读配置框中的路径） */
        if (!g_require_login || g_is_logged_in) {
            char cfg8[512] = {0};
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg8, sizeof(cfg8));
            show_balances(cfg8);
            history_load_to_view(cfg8);
        }
        {
            RECT rc;
            GetClientRect(hwnd, &rc);
            apply_dynamic_layout(rc.right - rc.left, rc.bottom - rc.top);
        }

        update_status_panel();
        update_accounts_panel();
        update_result_panel();
        update_progress_panel();
        apply_login_state();
        SetTimer(hwnd, IDT_AUTO_REFRESH, AUTO_REFRESH_MS, NULL);
        return 0;
    }

    /* ---- WM_SIZE ---- */
    case WM_SIZE: {
        int w = LOWORD(lp), h = HIWORD(lp);
        apply_dynamic_layout(w, h);
        return 0;
    }

    /* ---- WM_COMMAND ---- */
    case WM_COMMAND: {
        int id = LOWORD(wp);
        int code = HIWORD(wp);

        if (id == IDC_BTN_LOGIN && code == BN_CLICKED) {
            perform_login();
            return 0;
        }

        if ((id == IDC_EDIT_CFG || id == IDC_EDIT_CID ||
             id == IDC_EDIT_FROM || id == IDC_EDIT_TO) && code == EN_CHANGE) {
            if (id == IDC_EDIT_CFG) {
                char cfg_path[512] = {0};
                GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
                history_load_to_view(cfg_path);
            }
            update_status_panel();
            update_accounts_panel();
            return 0;
        }
        if (id == IDC_HISTORY_FILTER && code == CBN_SELCHANGE) {
            char cfg_path[512] = {0};
            LRESULT sel = SendMessageW(g_cmb_history_filter, CB_GETCURSEL, 0, 0);
            g_history_filter = (sel >= 0 && sel <= 3) ? (int)sel : 0;
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
            history_load_to_view(cfg_path);
            return 0;
        }
        if (id == IDC_HISTORY_TIME_FILTER && code == CBN_SELCHANGE) {
            char cfg_path[512] = {0};
            LRESULT sel = SendMessageW(g_cmb_history_time_filter, CB_GETCURSEL, 0, 0);
            g_history_time_filter = (sel >= 0 && sel <= 3) ? (int)sel : 0;
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
            history_load_to_view(cfg_path);
            return 0;
        }
        if (id == IDC_MODE_FILTER && code == CBN_SELCHANGE) {
            LRESULT sel = SendMessageW(g_cmb_mode, CB_GETCURSEL, 0, 0);
            g_ui_mode = (sel == 1) ? 1 : 0;
            {
                RECT rc;
                GetClientRect(hwnd, &rc);
                apply_dynamic_layout(rc.right - rc.left, rc.bottom - rc.top);
            }
            update_progress_panel();
            return 0;
        }
        if (id == IDC_BTN_EXPORT) {
            char cfg_path[512] = {0};
            int exported_rows;
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
            exported_rows = history_export_current_view_csv(cfg_path);
            if (exported_rows >= 0) {
                wchar_t msg[128];
                swprintf(msg, sizeof(msg) / sizeof(msg[0]),
                         L"已导出 %d 条记录到 logs\\client_txn_history_export.csv", exported_rows);
                MessageBoxW(hwnd, msg, L"导出成功", MB_ICONINFORMATION);
            } else {
                MessageBoxW(hwnd, L"导出失败，请检查日志目录写权限。", L"导出失败", MB_ICONWARNING);
            }
            return 0;
        }
        if (id == IDC_BTN_CLR) {
            SetWindowTextW(g_edit_trace, L"");
            return 0;
        }
        if (id == IDC_BTN_RUN && !g_running) {
            XferArgs *a = (XferArgs *)HeapAlloc(
                GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(XferArgs));
            if (!a) return 0;
            if (g_require_login && !g_is_logged_in) {
                MessageBoxW(hwnd, L"请先登录后再执行转账。", L"尚未登录", MB_ICONWARNING);
                HeapFree(GetProcessHeap(), 0, a);
                return 0;
            }

            /* 输入框内容全为 ASCII，用 GetWindowTextA 直接取即可 */
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG),  a->cfg,  sizeof(a->cfg));
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CID),  a->cid,  sizeof(a->cid));
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_FROM), a->from, sizeof(a->from));
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_TO),   a->to,   sizeof(a->to));
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_AMT),  a->amt,  sizeof(a->amt));
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_PUR),  a->pur,  sizeof(a->pur));

            {
                wchar_t summary[768];
                swprintf(summary, sizeof(summary) / sizeof(summary[0]),
                         L"请确认本次转账信息：\n\n"
                         L"客户端：%hs\n"
                         L"转出账户：%hs\n"
                         L"转入账户：%hs\n"
                         L"金额：%hs CNY\n"
                         L"用途：%hs\n\n"
                         L"若本地 TGT 或服务票据仍有效，系统将自动复用缓存。",
                         a->cid, a->from, a->to, a->amt, a->pur);
                if (MessageBoxW(hwnd, summary, L"确认转账",
                                MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2) != IDOK) {
                    HeapFree(GetProcessHeap(), 0, a);
                    return 0;
                }
            }

            strncpy(g_last_request.cid,  a->cid,  sizeof(g_last_request.cid)  - 1);
            strncpy(g_last_request.from, a->from, sizeof(g_last_request.from) - 1);
            strncpy(g_last_request.to,   a->to,   sizeof(g_last_request.to)   - 1);
            strncpy(g_last_request.amt,  a->amt,  sizeof(g_last_request.amt)  - 1);
            strncpy(g_last_request.pur,  a->pur,  sizeof(g_last_request.pur)  - 1);
            g_has_last_request = TRUE;
            strncpy(g_last_result, "处理中", sizeof(g_last_result) - 1);
            g_last_result[sizeof(g_last_result) - 1] = '\0';

            /* 不清空日志——新一轮转账追加在已有内容后面 */
            append_trace("\n");   /* 与上次输出之间留一个空行 */
            g_running = TRUE;
            EnableWindow(GetDlgItem(hwnd, IDC_BTN_RUN), FALSE);
            progress_reset_running();
            update_status_panel();
            update_result_panel();

            HANDLE ht = CreateThread(NULL, 0, xfer_thread, a, 0, NULL);
            if (!ht) {
                HeapFree(GetProcessHeap(), 0, a);
                g_running = FALSE;
                strncpy(g_last_result, "启动失败", sizeof(g_last_result) - 1);
                g_last_result[sizeof(g_last_result) - 1] = '\0';
                EnableWindow(GetDlgItem(hwnd, IDC_BTN_RUN), TRUE);
                update_status_panel();
                update_result_panel();
            } else {
                CloseHandle(ht);
            }
        }
        return 0;
    }

    case WM_TIMER:
        if (wp == IDT_AUTO_REFRESH) {
            char cfg_path[512] = {0};
            if (g_require_login && !g_is_logged_in) return 0;
            GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
            update_status_panel();
            update_accounts_panel();
            poll_income_expense_events(cfg_path);
            return 0;
        }
        break;

    /* ---- ListView 列头点击排序 ---- */
    case WM_NOTIFY: {
        NMHDR *hdr = (NMHDR *)lp;
        if (hdr && hdr->idFrom == IDC_HISTORY && hdr->code == LVN_COLUMNCLICK) {
            NMLISTVIEW *lv = (NMLISTVIEW *)lp;
            int col = lv->iSubItem;
            if (col >= 0 && col < HISTORY_COL_COUNT) {
                if (g_history_sort_col == col) {
                    g_history_sort_asc = !g_history_sort_asc;
                } else {
                    g_history_sort_col = col;
                    g_history_sort_asc = 1;
                }
                history_sort_view(g_history_sort_col, g_history_sort_asc);
            }
            return 0;
        }
        break;
    }

    /* ---- trace 行到达 ---- */
    case WM_TRACE_LINE: {
        char *msg = (char *)lp;
        if (msg) {
            append_trace(msg);
            progress_update_from_trace(msg);
            HeapFree(GetProcessHeap(), 0, msg);
        }
        return 0;
    }

    /* ---- 转账完成 ---- */
    case WM_XFER_DONE: {
        int rc = (int)(intptr_t)wp;
        char cfg_path[512] = {0};
        g_running = FALSE;
        EnableWindow(GetDlgItem(hwnd, IDC_BTN_RUN), TRUE);
        if (rc == 0) {
            strncpy(g_last_result, "转账成功", sizeof(g_last_result) - 1);
            g_last_result[sizeof(g_last_result) - 1] = '\0';
            append_trace("\n>>> 转账成功 <<<\n");
        } else {
            strncpy(g_last_result, "转账失败", sizeof(g_last_result) - 1);
            g_last_result[sizeof(g_last_result) - 1] = '\0';
            append_trace("\n>>> 转账失败或协议错误 <<<\n");
        }

        GetWindowTextA(GetDlgItem(hwnd, IDC_EDIT_CFG), cfg_path, sizeof(cfg_path));
        add_history_entry(rc, cfg_path);
        progress_finalize_from_result();
        update_status_panel();
        update_accounts_panel();
        update_result_panel();

        /* 转账后刷新余额 */
        show_balances(cfg_path);

        MessageBoxW(hwnd,
                    rc == 0 ? L"转账执行成功！\n请查看下方协议追踪日志。"
                            : L"转账失败或协议出错。\n请检查服务端是否已启动。",
                    rc == 0 ? L"成功" : L"失败",
                    rc == 0 ? MB_ICONINFORMATION : MB_ICONWARNING);
        return 0;
    }

    /* ---- WM_DESTROY ---- */
    case WM_DESTROY:
        KillTimer(hwnd, IDT_AUTO_REFRESH);
        if (g_login_panel && IsWindow(g_login_panel)) DestroyWindow(g_login_panel);
        if (g_mono) DeleteObject(g_mono);
        if (g_ui_font) DeleteObject(g_ui_font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ================================================================
 * WinMain 入口
 * ================================================================ */
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev,
                   LPSTR lpCmd, int nShow)
{
    (void)hPrev; (void)lpCmd;

    g_hinst = hInst;

    enable_dpi_awareness();

    /* ---- 解析命令行参数设置各窗口默认值 ----
     * 用法：client_ui.exe  [CLIENT_ID  [FROM_ACCOUNT]]
     * 示例：client_ui.exe  CLIENT_B  ACC_B001
     */
    {
        int    argc = 0;
        LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv) {
            if (argc >= 4) {
                g_require_login = 0;
                g_is_logged_in = 1;
                if (argc >= 2) wcsncpy(g_def_cid,  argv[1], 31);
                if (argc >= 3) wcsncpy(g_def_from, argv[2], 31);
                if (argc >= 4) wcsncpy(g_def_to,   argv[3], 31);
            }
            LocalFree(argv);
        }
    }

    /* 注册 Unicode 窗口类 */
    WNDCLASSEXW wc = {0};
    wc.cbSize        = sizeof(wc);
    wc.style         = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"KerbBankUI";
    wc.hIcon         = LoadIcon(NULL, IDI_APPLICATION);
    RegisterClassExW(&wc);

    {
        WNDCLASSEXW lwc = {0};
        lwc.cbSize        = sizeof(lwc);
        lwc.style         = CS_HREDRAW | CS_VREDRAW;
        lwc.lpfnWndProc   = LoginWndProc;
        lwc.hInstance     = hInst;
        lwc.hCursor       = LoadCursor(NULL, IDC_ARROW);
        lwc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        lwc.lpszClassName = L"KerbBankLogin";
        lwc.hIcon         = LoadIcon(NULL, IDI_APPLICATION);
        RegisterClassExW(&lwc);
    }

    /* 创建主窗口 */
    {
        int dpi = get_system_dpi_x();
        int win_w = MulDiv(940, dpi, 96);
        int win_h = MulDiv(730, dpi, 96);
        g_hwnd = CreateWindowExW(
        0,
        L"KerbBankUI",
        L"Kerberos+RSA 银行转账系统 — 协议明密文演示（客户端）",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, win_w, win_h,
        NULL, NULL, hInst, NULL);
    }

    ShowWindow(g_hwnd, (g_require_login && !g_is_logged_in) ? SW_HIDE : nShow);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    return (int)msg.wParam;
}
