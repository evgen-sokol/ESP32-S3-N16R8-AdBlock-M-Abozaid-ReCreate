// S3 AdBlock — DNS sinkhole + web dashboard for the ESP32-S3 SuperMini.
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://s3adblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <ESPmDNS.h>
#include <WebServer.h>
#include <Update.h>            // firmware OTA
#include <HTTPClient.h>        // remote blocklist fetch
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "secrets.h"   // defines WIFI_SSID / WIFI_PASS — copy secrets.example.h and fill in

// ---- WiFi config (runtime, overrides secrets.h) ----
String cfgSsid = "";
String cfgPass = "";
bool cfgDhcp = true;
IPAddress cfgIp, cfgGw, cfgSubnet, cfgDns;
String lastGoodSsid = "", lastGoodPass = "";

static void saveWifiConfig();
static void loadWifiConfig() {
  File f = LittleFS.open("/wifi.cfg", "r"); if (!f) { Serial.println("[wifi] no config"); return; }
  cfgSsid = f.readStringUntil('\n'); cfgSsid.trim();
  cfgPass = f.readStringUntil('\n'); cfgPass.trim();
  cfgDhcp = f.readStringUntil('\n').toInt() != 0;
  if (!cfgDhcp) {
    cfgIp.fromString(f.readStringUntil('\n'));
    cfgGw.fromString(f.readStringUntil('\n'));
    cfgSubnet.fromString(f.readStringUntil('\n'));
    cfgDns.fromString(f.readStringUntil('\n'));
  }
  f.close();
  if (!cfgDhcp && cfgIp[3] == 0) {
    Serial.println("[wifi] .0 in saved config, forcing DHCP");
    cfgDhcp = true; saveWifiConfig();
  }
}
static void saveWifiConfig() {
  File f = LittleFS.open("/wifi.cfg", "w"); if (!f) return;
  f.println(cfgSsid); f.println(cfgPass);
  f.println(cfgDhcp ? "1" : "0");
  if (!cfgDhcp) {
    f.println(cfgIp.toString()); f.println(cfgGw.toString());
    f.println(cfgSubnet.toString()); f.println(cfgDns.toString());
  }
  f.close();
  Serial.printf("[wifi] saved: dhcp=%d", cfgDhcp);
  if (!cfgDhcp) Serial.printf(" ip=%s", cfgIp.toString().c_str());
  Serial.printf("\n");
}
static void saveLastGoodWifi() {
  File f = LittleFS.open("/lastwifi.cfg", "w"); if (!f) return;
  f.println(WiFi.SSID()); f.println(WiFi.psk());
  f.close();
}
static bool loadLastGoodWifi() {
  File f = LittleFS.open("/lastwifi.cfg", "r"); if (!f) return false;
  lastGoodSsid = f.readStringUntil('\n'); lastGoodSsid.trim();
  lastGoodPass = f.readStringUntil('\n'); lastGoodPass.trim();
  f.close();
  return lastGoodSsid.length() > 0;
}
static bool tryConnect(const String& ssid, const String& pass, int timeoutSec) {
  if (ssid.length() == 0) return false;
  WiFi.disconnect(); delay(100);
  WiFi.mode(WIFI_STA); WiFi.setSleep(false);
  if (cfgDhcp) {
    WiFi.config(0u, 0u, 0u);
  } else {
    WiFi.config(cfgIp, cfgGw, cfgSubnet, cfgDns);
  }
  WiFi.begin(ssid.c_str(), pass.c_str());
  int tries = 0;
  while (WiFi.status() != WL_CONNECTED && tries < timeoutSec * 4) {
    delay(250); tries++;
  }
  if (WiFi.status() == WL_CONNECTED && !cfgDhcp && WiFi.localIP()[3] == 0) {
    Serial.println("[wifi] got .0 with static, switching to DHCP");
    cfgDhcp = true; saveWifiConfig();
    WiFi.disconnect(); delay(200);
    WiFi.config((uint32_t)0, (uint32_t)0, (uint32_t)0);
    WiFi.begin(ssid.c_str(), pass.c_str());
    tries = 0;
    while (WiFi.status() != WL_CONNECTED && tries < timeoutSec * 4) { delay(250); tries++; }
  }
  return WiFi.status() == WL_CONNECTED;
}

// ---- config ----
static const IPAddress UPSTREAM(9, 9, 9, 9);     // Quad9
static const uint16_t DNS_PORT = 53;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
uint8_t buf[600];

struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned; String label; };
static const int MAX_CLIENTS = 96;
Dev clients[MAX_CLIENTS]; int numClients = 0;

static const int MAX_CUSTOM = 200;
String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
String updateUrl = "";              // URL of a prebuilt blocklist.bin (e.g. GitHub release asset)
uint32_t updateIntervalH = 24;      // hours between auto-fetches
uint32_t lastCheckMs = 0;
String updateStatus = "never";

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static bool inFlash(uint64_t h) {
  int32_t lo = 0, hi = (int32_t)numHashes - 1; uint8_t b[HASH_BYTES];
  while (lo <= hi) {
    int32_t mid = (lo + hi) >> 1;
    blocklist.seek((uint32_t)mid * HASH_BYTES); blocklist.read(b, HASH_BYTES);
    uint64_t v = 0; for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
    if (v < h) lo = mid + 1; else if (v > h) hi = mid - 1; else return true;
  }
  return false;
}
static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }
static bool isBlocked(const char* domain) {
  const char* p = domain;
  while (p && *p) {
    uint64_t h = fnv40(p, strlen(p));
    if (inFlash(h) || inCustom(h)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}

// ---------- persistence ----------
static void loadCustom() {
  numCustom = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustom; i++) f.println(customDom[i]); f.close(); }
static bool addCustom(String d) {
  d.trim(); d.toLowerCase(); if (d.startsWith("www.")) d = d.substring(4);
  if (!d.length() || d.indexOf('.') < 0 || numCustom >= MAX_CUSTOM) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d; customHash[numCustom] = fnv40(d.c_str(), d.length()); numCustom++; saveCustom(); return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--; saveCustom(); return;
  }
}
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
static void saveBanned() {
  numBanned = 0;
  for (int i = 0; i < numClients && numBanned < MAX_BAN; i++) if (clients[i].banned) bannedIP[numBanned++] = clients[i].ip;
  File f = LittleFS.open("/banned.txt", "w"); if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6); ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
}
static Dev* getClient(uint32_t ip) {
  for (int i = 0; i < numClients; i++) if (clients[i].ip == ip) { clients[i].lastSeen = millis(); return &clients[i]; }
  if (numClients < MAX_CLIENTS) {
    Dev* c = &clients[numClients++];
    c->ip = ip; c->blocked = c->allowed = 0; c->lastSeen = millis(); c->banned = isBannedIP(ip); c->label = "";
    getMac(ip, c->mac); return c;
  }
  return nullptr;
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]); }
  out[o] = 0; if (i + 4 > len) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}
static int buildBlocked(int qend, uint16_t qtype) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
static int forwardUpstream(int qlen) {
  upstreamCli.beginPacket(UPSTREAM, 53); upstreamCli.write(buf, qlen); upstreamCli.endPacket();
  uint32_t t0 = millis();
  while (millis() - t0 < 1000) { int sz = upstreamCli.parsePacket(); if (sz > 0) return upstreamCli.read(buf, sizeof(buf)); delay(1); }
  return 0;
}
static void handleDns() {
  int sz = dnsServer.parsePacket(); if (sz <= 0) return;
  IPAddress cip = dnsServer.remoteIP(); uint16_t cport = dnsServer.remotePort();
  int qlen = dnsServer.read(buf, sizeof(buf)); if (qlen < 13) return;
  char domain[256]; uint16_t qtype = 0; int qend = qlen;
  size_t dl = parseQuery(buf, qlen, domain, &qtype, &qend);
  Dev* c = getClient((uint32_t)cip);
  bool ban = c && c->banned;
  bool blocked = ban || (dl && numHashes && isBlocked(domain));
  int rlen;
  if (blocked) { rlen = buildBlocked(qend, qtype); totalBlocked++; if (c) c->blocked++; }
  else         { rlen = forwardUpstream(qlen);     totalAllowed++; if (c) c->allowed++; }
  if (rlen > 0) { dnsServer.beginPacket(cip, cport); dnsServer.write(buf, rlen); dnsServer.endPacket(); }
}

// ---------- web ----------
static String macStr(const uint8_t* m) { char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); return String(s); }
static String jesc(const String& s) { String o; for (char ch : s) { if (ch == '"' || ch == '\\') o += '\\'; o += ch; } return o; }

const char PAGE[] PROGMEM = R"HTML(<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>S3 AdBlock</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font:14px -apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;min-height:100vh;background:linear-gradient(135deg,#e8f5e9 0%,#c8e6c9 25%,#a5d6a7 50%,#81c784 75%,#66bb6a 100%);color:#1b5e20}header{background:linear-gradient(135deg,#2e7d32,#1b5e20);padding:16px 20px;box-shadow:0 2px 12px rgba(0,0,0,.15);position:sticky;top:0;z-index:10}h1{margin:0;font-size:20px;font-weight:600;color:#fff;text-shadow:0 1px 3px rgba(0,0,0,.2)}h1 span{color:#a5d6a7;font-weight:300}.wrap{padding:20px;max-width:1000px;margin:auto}.cards{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:20px}.card{background:rgba(255,255,255,.88);backdrop-filter:blur(10px);border:1px solid rgba(255,255,255,.5);border-radius:14px;padding:14px 18px;flex:1;min-width:130px;box-shadow:0 2px 8px rgba(0,0,0,.06);transition:all .25s ease}.card:hover{transform:translateY(-3px);box-shadow:0 6px 20px rgba(46,125,50,.15)}.card .v{font-size:24px;font-weight:700;color:#1b5e20}.card .v.b{color:#c62828}.card .v.a{color:#2e7d32}.card .l{color:#558b2f;font-size:11px;text-transform:uppercase;letter-spacing:.6px;margin-top:2px;font-weight:500}h2{font-size:13px;color:#2e7d32;margin:22px 0 10px;text-transform:uppercase;letter-spacing:.8px;font-weight:600}table{width:100%;border-collapse:separate;border-spacing:0;background:rgba(255,255,255,.8);backdrop-filter:blur(8px);border-radius:12px;overflow:hidden;margin-bottom:18px;box-shadow:0 1px 4px rgba(0,0,0,.06)}th,td{padding:10px 12px;text-align:left;border-bottom:1px solid rgba(0,0,0,.06);font-size:13px}th{background:linear-gradient(135deg,#2e7d32,#388e3c);color:#fff;font-weight:500;text-transform:uppercase;letter-spacing:.5px;font-size:11px}tr:last-child td{border-bottom:none}tr:hover td{background:rgba(200,230,201,.4)}.b{color:#c62828;font-weight:600}.a{color:#2e7d32;font-weight:600}.tag{background:#e8f5e9;color:#2e7d32;border-radius:4px;padding:2px 7px;font-size:10px;font-weight:600}button{background:linear-gradient(135deg,#66bb6a,#43a047);color:#fff;border:none;border-radius:6px;padding:6px 12px;cursor:pointer;font-size:12px;font-weight:500;transition:all .2s}button:hover{background:linear-gradient(135deg,#43a047,#2e7d32);box-shadow:0 2px 8px rgba(46,125,50,.25)}button.ban{background:linear-gradient(135deg,#e53935,#c62828)}button.ban:hover{background:linear-gradient(135deg,#c62828,#b71c1c)}button.sec{background:rgba(255,255,255,.7);color:#2e7d32;border:1px solid #a5d6a7}button.sec:hover{background:#e8f5e9;box-shadow:none}input,select{background:rgba(255,255,255,.8);border:1px solid #c8e6c9;color:#1b5e20;border-radius:8px;padding:7px 10px;font-size:13px;outline:none;transition:border-color .2s}input:focus{border-color:#43a047;box-shadow:0 0 0 3px rgba(67,160,71,.15)}.inp-group{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}.hint{color:#558b2f;font-size:11px;margin-bottom:16px;opacity:.8}@keyframes fadeIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}.card,table{animation:fadeIn .4s ease}label{font-size:12px;font-weight:600;min-width:70px}</style></head><body><header><h1>S3 AdBlock <span id=host></span></h1></header><div class=wrap><div class=cards id=sys></div><h2>CLIENTS</h2><table id=ct><thead><tr><th>Client</th><th>MAC</th><th>Blocked</th><th>Allowed</th><th></th></tr></thead><tbody></tbody></table><h2>WIFI NETWORK</h2><div style=background:rgba(255,255,255,.8);backdrop-filter:blur(8px);border-radius:12px;padding:14px;margin-bottom:12px;box-shadow:0 1px 4px rgba(0,0,0,.06)><div class=inp-group><label>SSID</label><input id=wSsid placeholder="Network name" size=30></div><div class=inp-group><label>Password</label><input id=wPass type=password placeholder="WiFi password" size=30></div><div class=inp-group style=margin-top:8px><button id=saveWifiBtn onclick=saveWifi()>Save &amp; Reboot</button> <span id=wMsg class=hint></span></div><div class=hint>changes SSID/password and reboots, fallback on failure</div></div><h2>IP CONFIGURATION</h2><div style=background:rgba(255,255,255,.8);backdrop-filter:blur(8px);border-radius:12px;padding:14px;margin-bottom:18px;box-shadow:0 1px 4px rgba(0,0,0,.06)><div class=inp-group><label>IP mode</label><select id=wDhcp style=flex:1;max-width:200px><option value=1>DHCP</option><option value=0>Static IP</option></select></div><div id=wStatic style=display:none><div class=inp-group><label>IP</label><input id=wIp placeholder="192.168.1.100" size=16></div><div class=inp-group><label>Gateway</label><input id=wGw placeholder="192.168.1.1" size=16></div><div class=inp-group><label>Subnet</label><input id=wSn placeholder="255.255.255.0" size=16></div><div class=inp-group><label>DNS</label><input id=wDns placeholder="8.8.8.8" size=16></div></div><div class=inp-group style=margin-top:8px><button onclick=saveIp()>Save IP</button> <span id=ipMsg class=hint></span></div><div class=hint>applies immediately, no reboot needed</div></div><h2>REBOOT</h2><div class=inp-group><button onclick=doReboot()>Reboot device</button> <span id=rMsg class=hint></span></div><h2>CUSTOM BLOCKED DOMAINS</h2><div class=inp-group><input id=dom placeholder="ads.example.com" size=30><button onclick=addDom()>Block domain</button></div><table id=cl><tbody></tbody></table><h2>BLOCKLIST &mdash; UPLOAD</h2><form id=upf class=inp-group style=margin-bottom:4px><input type=file id=blf accept=.bin><button>Upload blocklist</button> <span id=upmsg class=hint></span></form><div class=hint>build blocklist.bin with tools/build_blocklist.py, then upload here &mdash; no USB</div><h2>BLOCKLIST &mdash; REMOTE AUTO-UPDATE</h2><div class=inp-group><input id=uurl placeholder="https://host/blocklist.bin" size=40> every <input id=uiv size=2 value=24 style=width:50px>h<button onclick=saveUpd()>Save</button> <button class=sec onclick=fetchNow()>Fetch now</button></div><div class=hint>device pulls a prebuilt blocklist.bin on a schedule. last: <span id=ustat>&mdash;</span></div><h2>FIRMWARE &mdash; OTA UPDATE</h2><form id=fwf class=inp-group style=margin-bottom:4px><input type=file id=fwb accept=.bin><button>Flash firmware</button> <span id=fwmsg class=hint></span></form><div class=hint>upload .pio/build/esp32-s3/firmware.bin &mdash; device verifies and reboots</div></div><script>function fmt(n){return n.toLocaleString()}async function load(){let s=await(await fetch('/stats.json')).json();host.textContent='@ '+s.ip;sys.innerHTML=[['Total blocked',fmt(s.blocked),'b'],['Total allowed',fmt(s.allowed),'a'],['Blocklist',fmt(s.domains)+' domains',''],['Clients',s.clients.length,''],['WiFi',s.rssi+' dBm',''],['Free RAM',Math.round(s.heap/1024)+' KB',''],['Uptime',s.uptime,'']].map(function(c){return '<div class=card><div class="v '+c[2]+'">'+c[1]+'</div><div class=l>'+c[0]+'</div></div>';}).join('');ct.tBodies[0].innerHTML=s.clients.sort(function(a,b){return (b.blocked+b.allowed)-(a.blocked+a.allowed);}).map(function(c){return '<tr><td>'+c.ip+(c.banned?' <span class=tag>BANNED</span>':'')+'</td><td>'+c.mac+'</td><td class=b>'+fmt(c.blocked)+'</td><td class=a>'+fmt(c.allowed)+'</td><td><button class=ban onclick="fetch(\'/ban?ip='+c.ip+'\').then(load)">'+(c.banned?'Unban':'Ban')+'</button></td></tr>';}).join('');cl.tBodies[0].innerHTML=s.custom.map(function(d){return '<tr><td>'+d+'</td><td style=text-align:right><button onclick="fetch(\'/unblock?d='+encodeURIComponent(d)+'\').then(load)">remove</button></td></tr>';}).join('')||'<tr><td style=color:#558b2f>none yet</td></tr>';if(document.activeElement!=uurl)uurl.value=s.upurl||'';if(document.activeElement!=uiv)uiv.value=s.upiv||24;ustat.textContent=s.upstat||'&mdash;';if(document.activeElement!=wSsid)wSsid.value=s.ssid||'';wDhcp.value=s.dhcp?'1':'0';wDhcp.onchange();if(!s.dhcp&&s.ip){wIp.value=s.ip;wGw.value=s.gw||'';wSn.value=s.subnet||'';wDns.value=s.dns||'';}}function addDom(){var d=dom.value.trim();if(d){fetch('/addblock?d='+encodeURIComponent(d)).then(function(){dom.value='';load();});}}function saveUpd(){fetch('/setupdate?u='+encodeURIComponent(uurl.value.trim())+'&h='+(parseInt(uiv.value)||24)).then(load);}function fetchNow(){ustat.textContent='fetching...';fetch('/fetchnow').then(function(r){return r.text();}).then(function(t){ustat.textContent=t;load();});}function saveIp(){var b=event.target;b.disabled=true;ipMsg.textContent='saving IP...';var p=new URLSearchParams();p.set('dhcp',wDhcp.value);if(wDhcp.value=='0'){p.set('ip',wIp.value.trim());p.set('gw',wGw.value.trim());p.set('subnet',wSn.value.trim());p.set('dns',wDns.value.trim());}fetch('/ipcfg',{method:'POST',body:p}).then(function(r){return r.text();}).then(function(t){ipMsg.textContent=t;setTimeout(function(){b.disabled=false;},2000);}).catch(function(){ipMsg.textContent='error';b.disabled=false;});}function saveWifi(){var b=saveWifiBtn;b.disabled=true;wMsg.textContent='saving and trying new WiFi...';var p=new URLSearchParams();p.set('ssid',wSsid.value.trim());p.set('pass',wPass.value);p.set('dhcp',wDhcp.value);if(wDhcp.value=='0'){p.set('ip',wIp.value.trim());p.set('gw',wGw.value.trim());p.set('subnet',wSn.value.trim());p.set('dns',wDns.value.trim());}fetch('/wificfg',{method:'POST',body:p}).then(function(r){return r.text();}).then(function(t){wMsg.textContent=t;setTimeout(function(){b.disabled=false;},3000);}).catch(function(){wMsg.textContent='error - check connection';b.disabled=false;});}function doReboot(){rMsg.textContent='rebooting...';fetch('/reboot').then(function(r){return r.text();}).then(function(t){rMsg.textContent=t+', page will reload...';setTimeout(function(){location.reload();},5000);});}var refreshTimer = setInterval(load,3000);wDhcp.onchange=function(){wStatic.style.display=this.value=='0'?'block':'none';if(this.value=='0'){clearInterval(refreshTimer);refreshTimer=null;document.getElementById('ipMsg').textContent='auto-refresh paused - click Save IP when done';}else if(!refreshTimer){refreshTimer=setInterval(load,3000);}};load();</script></body></html>)HTML";

static void handleStats() {
  uint32_t up = millis() / 1000;
  char ut[24]; snprintf(ut, sizeof(ut), "%lud %luh %lum", up/86400, (up%86400)/3600, (up%3600)/60);
  String j = "{\"ip\":\"" + WiFi.localIP().toString() + "\",\"ssid\":\"" + jesc(WiFi.SSID()) + "\",\"dhcp\":" + (cfgDhcp ? "true" : "false") + ",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed +
             ",\"domains\":" + numHashes + ",\"rssi\":" + WiFi.RSSI() +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"uptime\":\"" + ut + "\"" +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH + ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"clients\":[";
  for (int i = 0; i < numClients; i++) { Dev& c = clients[i]; IPAddress ip(c.ip);
    j += (i ? "," : ""); j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) + "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed + ",\"banned\":" + (c.banned?"true":"false") + "}"; }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; }
  j += "]}";
  web.send(200, "application/json", j);
}
static void handleBan() {
  IPAddress ip; if (ip.fromString(web.arg("ip"))) { Dev* c = getClient((uint32_t)ip); if (c) { c->banned = !c->banned; saveBanned(); } }
  web.send(200, "text/plain", "ok");
}

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// The partition holds one list, so we free the old one before writing the new.
// While swapping, numHashes=0 -> device fail-opens (forwards, no blocking).
static void reopenBlocklist() {
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
}
static void beginBlocklistSwap() {
  if (blocklist) blocklist.close();
  numHashes = 0;
  LittleFS.remove(BLOCKLIST_PATH);
  LittleFS.remove("/blocklist.new");
}
static bool commitNewBlocklist() {                  // /blocklist.new -> live (validated)
  File f = LittleFS.open("/blocklist.new", "r");
  size_t sz = f ? f.size() : 0; if (f) f.close();
  bool ok = sz > 0 && (sz % HASH_BYTES) == 0;       // sorted hash blob -> 5-byte multiple
  if (ok) LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
  else    LittleFS.remove("/blocklist.new");
  reopenBlocklist();
  return ok;
}

// ---------- OTA blocklist update (browser upload) ----------
static bool upOk = false;
static File upFile;
static void handleUploadDone() {
  web.send(upOk ? 200 : 500, "text/plain",
           upOk ? "ok" : "rejected: empty or size not a multiple of 5 (not a blocklist.bin?)");
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      upOk = false; beginBlocklistSwap();
      upFile = LittleFS.open("/blocklist.new", "w");
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upFile) upFile.write(u.buf, u.currentSize);
      break;
    case UPLOAD_FILE_END:
      if (upFile) upFile.close();
      upOk = commitNewBlocklist();
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (upFile) upFile.close();
      LittleFS.remove("/blocklist.new"); reopenBlocklist();
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  f.close(); if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}
static bool fetchBlocklist(String url) {
  url.trim(); if (!url.length()) { updateStatus = "no url set"; return false; }
  Serial.printf("[remote] GET %s\n", url.c_str());
  WiFiClientSecure cs; cs.setInsecure();            // blocklist isn't secret -> skip cert pinning
  WiFiClient cl;
  HTTPClient http; http.setTimeout(20000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);  // GitHub release -> CDN redirect
  bool https = url.startsWith("https");
  if (!(https ? http.begin(cs, url) : http.begin(cl, url))) { updateStatus = "begin failed"; return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) { http.end(); updateStatus = "HTTP " + String(code); Serial.printf("[remote] %s\n", updateStatus.c_str()); return false; }
  beginBlocklistSwap();
  File f = LittleFS.open("/blocklist.new", "w");
  if (!f) { http.end(); updateStatus = "fs open failed"; reopenBlocklist(); return false; }
  WiFiClient* stream = http.getStreamPtr();
  int len = http.getSize(); uint8_t b[1024]; size_t total = 0; uint32_t idle = millis();
  while (http.connected() && (len < 0 || (int)total < len)) {
    size_t avail = stream->available();
    if (avail) { int n = stream->readBytes(b, avail > sizeof(b) ? sizeof(b) : avail); if (n > 0) { f.write(b, n); total += n; idle = millis(); } }
    else { if (millis() - idle > 15000) break; delay(2); }
  }
  f.close(); http.end();
  bool ok = commitNewBlocklist();
  updateStatus = ok ? ("ok: " + String(numHashes) + " domains") : ("bad data (" + String(total) + "B)");
  Serial.printf("[remote] %s\n", updateStatus.c_str());
  return ok;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static void handleFwUpdateDone() {
  bool ok = !Update.hasError();
  web.send(ok ? 200 : 500, "text/plain", ok ? "ok, rebooting" : "firmware update failed");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (Update.end(true)) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    Update.abort(); Serial.println("[fw-ota] aborted");
  }
}

void setup() {
  Serial.begin(115200); delay(300);
  Serial.println("\n[s3-adblock] booting");
  if (!LittleFS.begin(true)) Serial.println("LittleFS FAILED");
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  if (blocklist) { numHashes = blocklist.size() / HASH_BYTES; Serial.printf("blocklist: %u domains\n", numHashes); }
  loadCustom(); loadBanned(); loadUpdateCfg();
  Serial.printf("custom: %d, banned: %d\n", numCustom, numBanned);

  loadWifiConfig();
  if (cfgSsid.length() > 0) {
    Serial.printf("[wifi] connecting to %s (dhcp=%d)\n", cfgSsid.c_str(), cfgDhcp);
    if (!tryConnect(cfgSsid, cfgPass, 15)) {
      Serial.println("[wifi] failed, trying last good");
      if (loadLastGoodWifi()) tryConnect(lastGoodSsid, lastGoodPass, 15);
    }
  } else {
    cfgSsid = WIFI_SSID; cfgPass = WIFI_PASS; cfgDhcp = true;
    WiFi.disconnect(); delay(50);
    WiFi.mode(WIFI_STA); WiFi.setSleep(false);
    WiFi.begin(WIFI_SSID, WIFI_PASS);
  }
  if (WiFi.status() != WL_CONNECTED) {
    Serial.print("WiFi"); while (WiFi.status() != WL_CONNECTED) { delay(300); Serial.print("."); }
  }
  saveLastGoodWifi();
  Serial.printf("\nWiFi up: %s\n", WiFi.localIP().toString().c_str());
  MDNS.begin("s3adblock"); MDNS.addService("http", "tcp", 80);

  dnsServer.begin(DNS_PORT); upstreamCli.begin(0);
  web.on("/", []() { web.send_P(200, "text/html", PAGE); });
  web.on("/stats.json", handleStats);
  web.on("/ban", handleBan);
  web.on("/addblock", []() { addCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/unblock", []() { removeCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA
  web.on("/fetchnow", []() { fetchBlocklist(updateUrl); web.send(200, "text/plain", updateStatus); });
  web.on("/wificfg", []() {
    if (web.method() == HTTP_POST) {
      String ns = web.arg("ssid"); ns.trim();
      cfgSsid = ns; cfgPass = web.arg("pass");
      cfgDhcp = ns != WiFi.SSID() || web.arg("dhcp") != "0";
      if (!cfgDhcp) {
        cfgIp.fromString(web.arg("ip")); cfgGw.fromString(web.arg("gw"));
        cfgSubnet.fromString(web.arg("subnet")); cfgDns.fromString(web.arg("dns"));
        if (cfgIp[3] == 0) { web.send(200, "text/plain", "error: IP ends with .0"); return; }
      }
      saveWifiConfig();
      web.send(200, "text/plain", "saved, rebooting...");
      delay(100);
      tryConnect(cfgSsid, cfgPass, 20);
      saveLastGoodWifi();
      delay(300); ESP.restart();
    } else {
      String j = "{\"ssid\":\"" + jesc(cfgSsid) + "\",\"dhcp\":" + (cfgDhcp ? "true" : "false");
      if (!cfgDhcp) j += ",\"ip\":\"" + cfgIp.toString() + "\",\"gw\":\"" + cfgGw.toString() + "\",\"subnet\":\"" + cfgSubnet.toString() + "\",\"dns\":\"" + cfgDns.toString() + "\"";
      j += "}";
      web.send(200, "application/json", j);
    }
  });
  web.on("/ipcfg", []() {
    if (web.method() == HTTP_POST) {
      cfgDhcp = web.arg("dhcp") != "0";
      if (!cfgDhcp) {
        cfgIp.fromString(web.arg("ip")); cfgGw.fromString(web.arg("gw"));
        cfgSubnet.fromString(web.arg("subnet")); cfgDns.fromString(web.arg("dns"));
        if (cfgIp[3] == 0) { web.send(200, "text/plain", "error: IP ends with .0"); return; }
      }
      saveWifiConfig();
      web.send(200, "text/plain", cfgDhcp ? "saved (DHCP)" : ("saved: " + cfgIp.toString()));
      delay(100);
      String ssid = WiFi.SSID(); String pass = WiFi.psk();
      WiFi.disconnect(); delay(200);
      WiFi.mode(WIFI_STA); WiFi.setSleep(false);
      if (cfgDhcp) WiFi.config((uint32_t)0, (uint32_t)0, (uint32_t)0);
      else WiFi.config(cfgIp, cfgGw, cfgSubnet, cfgDns);
      WiFi.begin(ssid.c_str(), pass.c_str());
      int w = 0; while (WiFi.status() != WL_CONNECTED && w < 120) { delay(500); w++; }
      if (WiFi.status() == WL_CONNECTED) {
        Serial.printf("[ipcfg] reconnect IP: %s\n", WiFi.localIP().toString().c_str());
      }
    }
  });
  web.on("/reboot", []() { web.send(200, "text/plain", "rebooting"); delay(300); ESP.restart(); });
  web.on("/setupdate", []() {
    if (web.hasArg("u")) updateUrl = web.arg("u");
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    saveUpdateCfg(); web.send(200, "text/plain", "ok");
  });
  web.begin();
  ArduinoOTA.setHostname("s3adblock");   // pio run -t upload --upload-port s3adblock.local
  ArduinoOTA.begin();
  Serial.println("DNS :53 + dashboard :80 + OTA up");
}

void loop() {
  ArduinoOTA.handle();
  web.handleClient();
  handleDns();
  if (updateUrl.length()) {               // periodic remote blocklist auto-update
    uint32_t now = millis();
    if (lastCheckMs == 0) lastCheckMs = now;   // skip an immediate fetch on boot
    else if (now - lastCheckMs >= updateIntervalH * 3600000UL) { lastCheckMs = now; fetchBlocklist(updateUrl); }
  }
  delay(1);
}
