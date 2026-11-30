#include "portal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "blocklist.h"
#include "dns_server.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "filter.h"
#include "guard.h"
#include "health.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "mbedtls/pkcs5.h"
#include "nvs.h"
#include "wifi.h"

static const char *TAG = "nxb_portal";

static const char INDEX_HTML[] =
    "<!doctype html><html><head><meta charset=utf-8>"
    "<meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>nxblock</title><style>"
    "body{font-family:system-ui,sans-serif;max-width:34rem;margin:1.5rem auto;padding:0 1rem;color:#1d1d1f;background:#f5f5f7}"
    "h1{font-size:1.4rem;margin:.2rem 0}section{background:#fff;border-radius:12px;padding:1rem;margin:1rem 0;"
    "box-shadow:0 1px 3px #0001}h2{font-size:1rem;margin:0 0 .6rem}"
    "input,button{font:inherit;padding:.55rem .7rem;border-radius:8px;border:1px solid #ccc;width:100%;box-sizing:border-box;margin:.25rem 0}"
    "button{background:#1d1d1f;color:#fff;border:0;cursor:pointer}button.s{background:#e5e5ea;color:#1d1d1f}"
    ".net{display:flex;justify-content:space-between;padding:.45rem .3rem;border-bottom:1px solid #eee;cursor:pointer}"
    ".net:hover{background:#f0f0f5}.ok{color:#137333}.bad{color:#c5221f}.k{color:#666}"
    "table{width:100%;font-size:.9rem;border-collapse:collapse}td{padding:.2rem 0}td:last-child{text-align:right}"
    "</style></head><body>"
    "<h1>nxblock</h1><div class=k>Nintendo servers are blocked at all times. This cannot be turned off.</div>"
    "<section><h2>Status</h2><table id=st><tr><td>Loading&hellip;</td></tr></table></section>"
    "<section><h2>Upstream Wi-Fi</h2><button class=s onclick=scan()>Scan for networks</button>"
    "<div id=nets></div><input id=ssid placeholder='Network name (SSID)' maxlength=32>"
    "<input id=pass type=password placeholder='Password' maxlength=64>"
    "<button onclick=conn()>Connect</button><button class=s onclick=forget()>Forget network</button>"
    "<div id=cm class=k></div></section>"
    "<section><h2>Hotspot password (optional)</h2>"
    "<input id=ap type=password placeholder='8-63 characters, empty = open' maxlength=63>"
    "<button class=s onclick=appass()>Save hotspot password</button><div id=am class=k></div></section>"
    "<section><h2>Device health</h2><table id=hl></table></section>"
    "<section><h2>Admin page password</h2><div id=ad class=k></div>"
    "<input id=acur type=password placeholder='Current admin password' autocomplete=current-password>"
    "<input id=anew type=password placeholder='New password (6-64 characters, empty = no password)' maxlength=64 autocomplete=new-password>"
    "<input id=anew2 type=password placeholder='Repeat new password' maxlength=64 autocomplete=new-password>"
    "<button class=s onclick=adpass()>Save admin password</button>"
    "<button class=s id=lo onclick=logout()>Log out</button><div id=adm class=k></div></section>"
    "<script>"
    "const $=i=>document.getElementById(i);"
    "function esc(s){return String(s).replace(/[&<>\"']/g,c=>'&#'+c.charCodeAt(0)+';')}"
    "async function post(u,d){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},"
    "body:new URLSearchParams(d)});return r.text()}"
    "async function st(){try{const s=await (await fetch('/api/status')).json();"
    "const row=(a,b,c)=>'<tr><td>'+a+'</td><td class='+(c||'')+'>'+b+'</td></tr>';"
    "$('st').innerHTML=row('Internet',s.internet?'ON':'OFF &mdash; '+esc(s.reason),s.internet?'ok':'bad')"
    "+row('Nintendo blocking','ALWAYS ON','ok')"
    "+row('Upstream',s.uplink?esc(s.ssid)+' ('+s.rssi+' dBm)':(s.ssid?'connecting to '+esc(s.ssid)+'&hellip;':'not set'))"
    "+row('Hotspot clients',s.clients)"
    "+row('Verification cycles',s.cycles+' (failed checks: '+s.failed+')')"
    "+row('Last failed check',esc(s.last_failure||'none'))"
    "+row('Nintendo packets dropped',s.drop_nintendo+' out / '+s.inbound_nintendo+' in')"
    "+row('DNS bypass attempts dropped',s.drop_dns_bypass)"
    "+row('Nintendo lookups sinkholed',s.dns_blocked)"
    "+row('Live reachability tests blocked',s.reach_blocked+' / '+s.reach_tests)"
    "+row('Learned Nintendo IPs',s.learned);"
    "const up=s.uptime,ut=(up>=86400?Math.floor(up/86400)+'d ':'')+Math.floor(up%86400/3600)+'h '+Math.floor(up%3600/60)+'m';"
    "$('hl').innerHTML=row('Chip temperature',s.temp==null?'unavailable':s.temp+' &deg;C (min '+s.temp_min+', max '+s.temp_max+')',"
    "s.temp==null?'':(s.temp>s.temp_hot?'bad':(s.temp>70?'':'ok')))"
    "+row('Uptime',ut)"
    "+row('Free memory',Math.round(s.heap/1024)+' KB (lowest '+Math.round(s.heap_min/1024)+' KB)',s.heap_min<20480?'bad':'')"
    "+row('Last restart reason',esc(s.reset),s.reset_bad?'bad':'')"
    "+row('Boots / abnormal restarts',s.boots+' / '+s.abnormal+(s.abnormal?' (last: '+esc(s.last_abnormal)+')':''),s.abnormal?'':'ok');"
    "$('acur').style.display=$('lo').style.display=s.admin_pw?'':'none';"
    "$('ad').textContent=s.admin_pw?'This page is password protected.':'No password set: anyone on the hotspot can open this page.'"
    "}catch(e){}}"
    "async function scan(){$('nets').innerHTML='<div class=k>Scanning&hellip;</div>';"
    "const l=await (await fetch('/api/scan')).json();"
    "$('nets').innerHTML=l.map(n=>'<div class=net data-s=\"'+esc(n.ssid)+'\"><span>'+esc(n.ssid)+(n.open?'':' &#128274;')"
    "+'</span><span class=k>'+n.rssi+' dBm</span></div>').join('')||'<div class=k>No networks found</div>';"
    "document.querySelectorAll('.net').forEach(e=>e.onclick=()=>{$('ssid').value=e.dataset.s;$('pass').focus()})}"
    "async function conn(){$('cm').textContent=await post('/api/connect',{ssid:$('ssid').value,pass:$('pass').value})}"
    "async function forget(){$('cm').textContent=await post('/api/forget',{})}"
    "async function appass(){$('am').textContent=await post('/api/appass',{pass:$('ap').value})}"
    "async function adpass(){if($('anew').value!==$('anew2').value){$('adm').textContent='The new passwords do not match.';return}"
    "$('adm').textContent=await post('/api/adminpass',{cur:$('acur').value,pass:$('anew').value});"
    "$('acur').value=$('anew').value=$('anew2').value='';st()}"
    "async function logout(){await post('/api/logout',{});location.reload()}"
    "st();setInterval(st,2000)"
    "</script></body></html>";

static const char LOGIN_HTML[] =
    "<!doctype html><html><head><meta charset=utf-8>"
    "<meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>nxblock - log in</title><style>"
    "body{font-family:system-ui,sans-serif;max-width:24rem;margin:3rem auto;padding:0 1rem;color:#1d1d1f;background:#f5f5f7}"
    "h1{font-size:1.4rem}section{background:#fff;border-radius:12px;padding:1rem;box-shadow:0 1px 3px #0001}"
    "input,button{font:inherit;padding:.55rem .7rem;border-radius:8px;border:1px solid #ccc;width:100%;box-sizing:border-box;margin:.25rem 0}"
    "button{background:#1d1d1f;color:#fff;border:0;cursor:pointer}.k{color:#666}.bad{color:#c5221f}"
    "</style></head><body><h1>nxblock</h1><section>"
    "<form id=f><input id=p type=password placeholder='Admin password' autocomplete=current-password autofocus>"
    "<button>Log in</button></form><div id=m class=bad></div>"
    "<p class=k>Forgot it? Hold BOOT on the device for 5 seconds. That clears the admin password, the "
    "hotspot password and the saved Wi-Fi.</p></section><script>"
    "document.getElementById('f').onsubmit=async e=>{e.preventDefault();"
    "const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},"
    "body:new URLSearchParams({pass:document.getElementById('p').value})});"
    "if(r.ok)location.reload();else document.getElementById('m').textContent=await r.text()}"
    "</script></body></html>";

#define ADM_NS        "nxbadmin"
#define ADM_ITER      4000
#define ADM_SESSIONS  4
#define ADM_SESSION_S (12 * 3600)
#define ADM_MAX_FAILS 5
#define ADM_LOCK_S    30

static bool s_adm_set;
static uint8_t s_adm_salt[16];
static uint8_t s_adm_hash[32];
static struct {
    char tok[33];
    int64_t last_s;
} s_sess[ADM_SESSIONS];
static int s_fails;
static int64_t s_lock_until_s;

static int64_t now_s(void)
{
    return esp_timer_get_time() / 1000000;
}

static void adm_derive(const char *pass, const uint8_t *salt, uint8_t *out)
{
    mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)pass, strlen(pass), salt, 16, ADM_ITER,
                                  32, out);
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        d |= a[i] ^ b[i];
    }
    return d == 0;
}

static void adm_load(void)
{
    nvs_handle_t h;
    s_adm_set = false;
    if (nvs_open(ADM_NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    size_t ls = sizeof(s_adm_salt), lh = sizeof(s_adm_hash);
    s_adm_set = nvs_get_blob(h, "salt", s_adm_salt, &ls) == ESP_OK && ls == 16 &&
                nvs_get_blob(h, "hash", s_adm_hash, &lh) == ESP_OK && lh == 32;
    nvs_close(h);
}

static void sessions_clear(void)
{
    memset(s_sess, 0, sizeof(s_sess));
}

static esp_err_t adm_store(const char *pass)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open(ADM_NS, NVS_READWRITE, &h);
    if (e != ESP_OK) {
        return e;
    }
    if (pass[0]) {
        uint8_t salt[16], hash[32];
        esp_fill_random(salt, sizeof(salt));
        adm_derive(pass, salt, hash);
        e = nvs_set_blob(h, "salt", salt, sizeof(salt));
        if (e == ESP_OK) {
            e = nvs_set_blob(h, "hash", hash, sizeof(hash));
        }
    } else {
        e = nvs_erase_all(h);
    }
    if (e == ESP_OK) {
        e = nvs_commit(h);
    }
    nvs_close(h);
    adm_load();
    return e;
}

void nxb_portal_reset_admin(void)
{
    adm_store("");
    sessions_clear();
}

static bool adm_check(const char *pass)
{
    uint8_t hash[32];
    adm_derive(pass, s_adm_salt, hash);
    return ct_equal(hash, s_adm_hash, 32);
}

static bool session_valid(httpd_req_t *req)
{
    char tok[40];
    size_t l = sizeof(tok);
    if (httpd_req_get_cookie_val(req, "nxbs", tok, &l) != ESP_OK || strlen(tok) != 32) {
        return false;
    }
    int64_t t = now_s();
    for (int i = 0; i < ADM_SESSIONS; i++) {
        if (s_sess[i].tok[0] && t - s_sess[i].last_s < ADM_SESSION_S &&
            ct_equal((const uint8_t *)s_sess[i].tok, (const uint8_t *)tok, 32)) {
            s_sess[i].last_s = t;
            return true;
        }
    }
    return false;
}

static bool authorised(httpd_req_t *req)
{
    return !s_adm_set || session_valid(req);
}

static esp_err_t need_login(httpd_req_t *req)
{
    httpd_resp_set_status(req, "401 Unauthorized");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_sendstr(req, "Log in first.");
}

static void session_start(httpd_req_t *req)
{
    int slot = 0;
    for (int i = 0; i < ADM_SESSIONS; i++) {
        if (!s_sess[i].tok[0]) {
            slot = i;
            break;
        }
        if (s_sess[i].last_s < s_sess[slot].last_s) {
            slot = i;
        }
    }
    uint8_t r[16];
    esp_fill_random(r, sizeof(r));
    for (int i = 0; i < 16; i++) {
        snprintf(s_sess[slot].tok + i * 2, 3, "%02x", r[i]);
    }
    s_sess[slot].last_s = now_s();
    static char cookie[96];
    snprintf(cookie, sizeof(cookie), "nxbs=%s; Path=/; HttpOnly; SameSite=Strict", s_sess[slot].tok);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
}

static bool from_hotspot(httpd_req_t *req)
{
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_in local;
    socklen_t l = sizeof(local);
    if (fd < 0 || getsockname(fd, (struct sockaddr *)&local, &l) != 0 || local.sin_family != AF_INET) {
        return false;
    }
    return ntohl(local.sin_addr.s_addr) == NXB_AP_IP;
}

static esp_err_t refuse(httpd_req_t *req)
{
    httpd_resp_set_status(req, "403 Forbidden");
    return httpd_resp_send(req, "forbidden", HTTPD_RESP_USE_STRLEN);
}

static void url_decode(char *s)
{
    char *o = s;
    for (; *s; s++) {
        if (*s == '+') {
            *o++ = ' ';
        } else if (*s == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2])) {
            char h[3] = {s[1], s[2], 0};
            *o++ = (char)strtol(h, NULL, 16);
            s += 2;
        } else {
            *o++ = *s;
        }
    }
    *o = 0;
}

static bool form_field(const char *body, const char *key, char *out, size_t outlen)
{
    char raw[200];
    if (httpd_query_key_value(body, key, raw, sizeof(raw)) != ESP_OK) {
        out[0] = 0;
        return false;
    }
    url_decode(raw);
    if (strlen(raw) >= outlen) {
        out[0] = 0;
        return false;
    }
    strlcpy(out, raw, outlen);
    return true;
}

static int read_body(httpd_req_t *req, char *buf, size_t len)
{
    if (req->content_len >= len) {
        return -1;
    }
    size_t got = 0;
    while (got < req->content_len) {
        int r = httpd_req_recv(req, buf + got, req->content_len - got);
        if (r <= 0) {
            return -1;
        }
        got += r;
    }
    buf[got] = 0;
    return (int)got;
}

static int json_str(char *o, size_t n, const char *s)
{
    size_t k = 0;
    if (k < n) {
        o[k++] = '"';
    }
    for (; *s && k + 7 < n; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            o[k++] = '\\';
            o[k++] = c;
        } else if (c < 0x20) {
            k += snprintf(o + k, n - k, "\\u%04x", c);
        } else {
            o[k++] = c;
        }
    }
    if (k < n) {
        o[k++] = '"';
    }
    if (k < n) {
        o[k] = 0;
    }
    return (int)k;
}

static esp_err_t h_status(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (!authorised(req)) {
        return need_login(req);
    }
    nxb_guard_status_t g;
    nxb_filter_stats_t f;
    nxb_dns_stats_t d;
    nxb_guard_get_status(&g);
    nxb_filter_get_stats(&f);
    nxb_dns_get_stats(&d);

    char ssid[80], reason[200], lastf[200];
    json_str(ssid, sizeof(ssid), nxb_wifi_sta_ssid());
    json_str(reason, sizeof(reason), g.reason);
    json_str(lastf, sizeof(lastf), g.last_failure);

    nxb_health_t hl;
    nxb_health_get(&hl);
    char temp[16] = "null", tmin[16] = "null", tmax[16] = "null";
    if (hl.temp_ok) {
        snprintf(temp, sizeof(temp), "%.1f", (double)hl.temp_c);
        snprintf(tmin, sizeof(tmin), "%.1f", (double)hl.temp_min_c);
        snprintf(tmax, sizeof(tmax), "%.1f", (double)hl.temp_max_c);
    }

    static char out[1536];
    int o =
    snprintf(out, sizeof(out),
             "{\"internet\":%s,\"reason\":%s,\"uplink\":%s,\"ssid\":%s,\"rssi\":%d,\"clients\":%u,"
             "\"cycles\":%u,\"failed\":%u,\"last_failure\":%s,\"drop_nintendo\":%u,\"inbound_nintendo\":%u,"
             "\"drop_dns_bypass\":%u,\"dns_blocked\":%u,\"reach_tests\":%u,\"reach_blocked\":%u,\"learned\":%u,\"admin_pw\":%s",
             g.internet_allowed ? "true" : "false", reason, nxb_wifi_sta_connected() ? "true" : "false", ssid,
             nxb_wifi_sta_rssi(), (unsigned)nxb_wifi_ap_clients(), (unsigned)g.cycles, (unsigned)g.checks_failed,
             lastf, (unsigned)f.drop_nintendo, (unsigned)f.inbound_nintendo, (unsigned)f.drop_dns_bypass,
             (unsigned)(d.blocked_queries + d.blocked_responses), (unsigned)g.reach_tests,
             (unsigned)g.reach_blocked, (unsigned)g.learned_ips, s_adm_set ? "true" : "false");
    if (o < 0 || o >= (int)sizeof(out) - 1) {
        o = 0;
        out[0] = '\0';
    }
    snprintf(out + o, sizeof(out) - o,
             ",\"temp\":%s,\"temp_min\":%s,\"temp_max\":%s,\"temp_hot\":%.0f,\"uptime\":%lu,"
             "\"heap\":%lu,\"heap_min\":%lu,\"reset\":\"%s\",\"reset_bad\":%s,\"boots\":%lu,"
             "\"abnormal\":%lu,\"last_abnormal\":\"%s\"}",
             temp, tmin, tmax, (double)NXB_TEMP_HOT_C, (unsigned long)hl.uptime_s, (unsigned long)hl.heap_free,
             (unsigned long)hl.heap_min, hl.reset_reason, hl.reset_abnormal ? "true" : "false",
             (unsigned long)hl.boots, (unsigned long)hl.abnormal_resets, hl.last_abnormal);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, out, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t h_scan(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (!authorised(req)) {
        return need_login(req);
    }
    uint16_t n = 0;
    wifi_ap_record_t *r = nxb_wifi_scan(&n);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr_chunk(req, "[");
    char line[160], ss[80];
    int sent = 0;
    for (int i = 0; i < n; i++) {
        if (!r[i].ssid[0]) {
            continue;
        }
        bool dup = false;
        for (int j = 0; j < i; j++) {
            if (!strcmp((char *)r[j].ssid, (char *)r[i].ssid)) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }
        json_str(ss, sizeof(ss), (char *)r[i].ssid);
        snprintf(line, sizeof(line), "%s{\"ssid\":%s,\"rssi\":%d,\"open\":%s}", sent++ ? "," : "", ss, r[i].rssi,
                 r[i].authmode == WIFI_AUTH_OPEN ? "true" : "false");
        httpd_resp_sendstr_chunk(req, line);
    }
    free(r);
    httpd_resp_sendstr_chunk(req, "]");
    return httpd_resp_sendstr_chunk(req, NULL);
}

static esp_err_t h_connect(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (!authorised(req)) {
        return need_login(req);
    }
    char body[400], ssid[33], pass[65];
    if (read_body(req, body, sizeof(body)) < 0 || !form_field(body, "ssid", ssid, sizeof(ssid)) || !ssid[0]) {
        return httpd_resp_sendstr(req, "Enter a network name.");
    }
    form_field(body, "pass", pass, sizeof(pass));
    esp_err_t e = nxb_wifi_connect(ssid, pass);
    memset(pass, 0, sizeof(pass));
    memset(body, 0, sizeof(body));
    if (e == ESP_ERR_INVALID_ARG) {
        return httpd_resp_sendstr(req, "Password must be empty or 8-64 characters.");
    }
    return httpd_resp_sendstr(req, e == ESP_OK ? "Saved. Connecting - internet comes on once all checks pass."
                                               : "Could not save the network.");
}

static esp_err_t h_forget(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (!authorised(req)) {
        return need_login(req);
    }
    nxb_wifi_forget();
    return httpd_resp_sendstr(req, "Upstream network forgotten.");
}

static esp_err_t h_appass(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (!authorised(req)) {
        return need_login(req);
    }
    char body[200], pass[64];
    if (read_body(req, body, sizeof(body)) < 0) {
        return httpd_resp_sendstr(req, "Bad request.");
    }
    form_field(body, "pass", pass, sizeof(pass));
    esp_err_t e = nxb_wifi_set_ap_password(pass);
    memset(pass, 0, sizeof(pass));
    if (e == ESP_ERR_INVALID_ARG) {
        return httpd_resp_sendstr(req, "Password must be empty or 8-63 characters.");
    }
    return httpd_resp_sendstr(req, e == ESP_OK ? "Saved. Rejoin the hotspot with the new password."
                                               : "Could not save.");
}

static esp_err_t h_login(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    if (!s_adm_set) {
        return httpd_resp_sendstr(req, "ok");
    }
    int64_t t = now_s();
    if (t < s_lock_until_s) {
        httpd_resp_set_status(req, "429 Too Many Requests");
        char m[80];
        snprintf(m, sizeof(m), "Too many wrong passwords. Try again in %d s.", (int)(s_lock_until_s - t));
        return httpd_resp_sendstr(req, m);
    }
    char body[200], pass[65];
    if (read_body(req, body, sizeof(body)) < 0) {
        httpd_resp_set_status(req, "400 Bad Request");
        return httpd_resp_sendstr(req, "Bad request.");
    }
    form_field(body, "pass", pass, sizeof(pass));
    bool ok = adm_check(pass);
    memset(pass, 0, sizeof(pass));
    memset(body, 0, sizeof(body));
    if (!ok) {
        if (++s_fails >= ADM_MAX_FAILS) {
            s_fails = 0;
            s_lock_until_s = t + ADM_LOCK_S;
            ESP_LOGW(TAG, "admin login locked for %d s after repeated wrong passwords", ADM_LOCK_S);
        }
        httpd_resp_set_status(req, "401 Unauthorized");
        return httpd_resp_sendstr(req, "Wrong password.");
    }
    s_fails = 0;
    session_start(req);
    return httpd_resp_sendstr(req, "ok");
}

static esp_err_t h_logout(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    char tok[40];
    size_t l = sizeof(tok);
    if (httpd_req_get_cookie_val(req, "nxbs", tok, &l) == ESP_OK) {
        for (int i = 0; i < ADM_SESSIONS; i++) {
            if (s_sess[i].tok[0] && strcmp(s_sess[i].tok, tok) == 0) {
                memset(&s_sess[i], 0, sizeof(s_sess[i]));
            }
        }
    }
    httpd_resp_set_hdr(req, "Set-Cookie", "nxbs=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    return httpd_resp_sendstr(req, "Logged out.");
}

static esp_err_t h_adminpass(httpd_req_t *req)
{
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (!authorised(req)) {
        return need_login(req);
    }
    char body[400], cur[65], pass[65];
    if (read_body(req, body, sizeof(body)) < 0) {
        return httpd_resp_sendstr(req, "Bad request.");
    }
    form_field(body, "cur", cur, sizeof(cur));
    bool have_new = form_field(body, "pass", pass, sizeof(pass));
    memset(body, 0, sizeof(body));
    esp_err_t e = ESP_OK;
    const char *msg;
    if (s_adm_set && now_s() < s_lock_until_s) {
        msg = "Too many wrong passwords. Try again shortly.";
    } else if (s_adm_set && !adm_check(cur)) {
        if (++s_fails >= ADM_MAX_FAILS) {
            s_fails = 0;
            s_lock_until_s = now_s() + ADM_LOCK_S;
        }
        msg = "Current admin password is wrong.";
    } else if (!have_new || (pass[0] && (strlen(pass) < 6 || strlen(pass) > 64))) {
        msg = "New password must be 6-64 characters (or empty to remove it).";
    } else {
        s_fails = 0;
        e = adm_store(pass);
        sessions_clear();
        if (e != ESP_OK) {
            msg = "Could not save.";
        } else if (pass[0]) {
            session_start(req);
            msg = "Admin password saved.";
        } else {
            msg = "Admin password removed. Anyone on the hotspot can open this page.";
        }
        ESP_LOGW(TAG, "admin password %s", pass[0] ? "changed" : "removed");
    }
    memset(cur, 0, sizeof(cur));
    memset(pass, 0, sizeof(pass));
    return httpd_resp_sendstr(req, msg);
}

static esp_err_t h_any(httpd_req_t *req)
{
    char host[96] = "";
    httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host));
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = 0;
    }
    char norm[96];
    if (!nxb_normalise_name(host, norm, sizeof(norm))) {
        norm[0] = 0;
    }

    if (norm[0] && nxb_domain_is_conntest(norm)) {
        httpd_resp_set_type(req, strcmp(norm, "conntest.nintendowifi.net") == 0 ? "text/html" : "text/plain");
        httpd_resp_set_hdr(req, "X-Organization", "Nintendo");
        return httpd_resp_send(req, "ok", 2);
    }
    if (!from_hotspot(req)) {
        return refuse(req);
    }
    if (strcmp(norm, "192.168.4.1") != 0 || strcmp(req->uri, "/") != 0) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        return httpd_resp_send(req, NULL, 0);
    }
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    if (!authorised(req)) {
        return httpd_resp_send(req, LOGIN_HTML, sizeof(LOGIN_HTML) - 1);
    }
    return httpd_resp_send(req, INDEX_HTML, sizeof(INDEX_HTML) - 1);
}

esp_err_t nxb_portal_start(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 14;
    cfg.uri_match_fn = httpd_uri_match_wildcard;
    cfg.lru_purge_enable = true;
    cfg.max_open_sockets = 6;
    cfg.stack_size = 6144;
    adm_load();
    httpd_handle_t h = NULL;
    esp_err_t e = httpd_start(&h, &cfg);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start: %s", esp_err_to_name(e));
        return e;
    }
    const httpd_uri_t uris[] = {
        {.uri = "/api/status", .method = HTTP_GET, .handler = h_status},
        {.uri = "/api/scan", .method = HTTP_GET, .handler = h_scan},
        {.uri = "/api/connect", .method = HTTP_POST, .handler = h_connect},
        {.uri = "/api/forget", .method = HTTP_POST, .handler = h_forget},
        {.uri = "/api/appass", .method = HTTP_POST, .handler = h_appass},
        {.uri = "/api/login", .method = HTTP_POST, .handler = h_login},
        {.uri = "/api/logout", .method = HTTP_POST, .handler = h_logout},
        {.uri = "/api/adminpass", .method = HTTP_POST, .handler = h_adminpass},
        {.uri = "/*", .method = HTTP_GET, .handler = h_any},
        {.uri = "/*", .method = HTTP_HEAD, .handler = h_any},
        {.uri = "/*", .method = HTTP_POST, .handler = h_any},
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        httpd_register_uri_handler(h, &uris[i]);
    }
    return ESP_OK;
}
