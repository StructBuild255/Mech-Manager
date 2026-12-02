module http_server;

import core.stdc.errno : errno, EINTR;
import core.sync.condition : Condition;
import core.sync.mutex : Mutex;
import core.sys.posix.fcntl : fcntl, F_GETFD, F_SETFD, FD_CLOEXEC;
import core.sys.posix.netinet.in_ : sockaddr, sockaddr_in, AF_INET, ntohl;
import core.sys.posix.unistd : gethostname;
import core.thread : Thread;
import core.time : dur, MonoTime;
import std.algorithm : min, max, canFind;
import std.array : appender, split, join;
import std.conv : to;
import std.file : exists, readText;
import std.format : format;
import std.json;
import std.path : buildPath;
import std.socket;
import std.stdio : stderr;
import std.string : strip, toLower, toUpper, indexOf, startsWith, endsWith, replace, fromStringz;
import std.uri : decodeComponent;

import db;
import fleet_client;

extern(C) {
    private struct ifaddrs {
        ifaddrs* ifa_next;
        char* ifa_name;
        uint ifa_flags;
        sockaddr* ifa_addr;
        sockaddr* ifa_netmask;
        void* ifa_ifu;
        void* ifa_data;
    }
    private int getifaddrs(ifaddrs** ifap) nothrow @nogc;
    private void freeifaddrs(ifaddrs* ifa) nothrow @nogc;
}

struct MgrSession {
    long expiresMonoSec;
    long lastUsedMonoSec;
}

struct MgrLoginAttempt {
    int failCount = 0;
    long windowStartMonoSec = 0;
    long lockedUntilMonoSec = 0;
}

enum size_t MAX_MGR_SESSIONS = 256;
enum size_t MAX_HTTP_HEADER_BYTES = 32 * 1024;           // 32 KB -> 431
enum size_t MAX_HTTP_BODY_BYTES   = 16 * 1024 * 1024;    // 16 MB -> 413
enum size_t HTTP_WORKER_POOL_SIZE = 16;
enum size_t HTTP_ACCEPT_QUEUE_CAP = 128;

__gshared Mutex g_mgr_sessions_mutex;
__gshared MgrSession[string] g_mgr_sessions;
__gshared MgrLoginAttempt[string] g_mgr_login_attempts;
__gshared string[] g_allowed_hosts;

private void ensureMgrSessionsMutex() {
    if (g_mgr_sessions_mutex is null) {
        synchronized {
            if (g_mgr_sessions_mutex is null) {
                g_mgr_sessions_mutex = new Mutex();
            }
        }
    }
}

private string extractHostFromUrl(string rawUrl) {
    string u = rawUrl.strip().toLower();
    if (u.startsWith("http://")) u = u[7 .. $];
    else if (u.startsWith("https://")) u = u[8 .. $];
    auto slash = u.indexOf("/");
    if (slash >= 0) u = u[0 .. slash];
    if (u.startsWith("[")) {
        auto rb = u.indexOf("]");
        if (rb > 0) return u[0 .. rb + 1];
    }
    auto colon = u.indexOf(":");
    if (colon > 0) u = u[0 .. colon];
    return u.strip();
}

private void initAllowedHosts() {
    string[] hosts = ["localhost", "127.0.0.1", "[::1]"];

    try {
        char[256] hbuf = 0;
        if (gethostname(hbuf.ptr, hbuf.length - 1) == 0) {
            string hn = fromStringz(hbuf.ptr).idup.strip().toLower();
            if (hn.length > 0) {
                if (!hosts.canFind(hn)) hosts ~= hn;
                string hnLocal = hn ~ ".local";
                if (!hosts.canFind(hnLocal)) hosts ~= hnLocal;
            }
        }
    } catch (Exception) {}

    try {
        ifaddrs* ifap = null;
        if (getifaddrs(&ifap) == 0 && ifap !is null) {
            scope(exit) freeifaddrs(ifap);
            for (ifaddrs* cur = ifap; cur !is null; cur = cur.ifa_next) {
                if (cur.ifa_addr is null) continue;
                if (cur.ifa_addr.sa_family == AF_INET) {
                    auto sin = cast(sockaddr_in*)cur.ifa_addr;
                    uint ip = ntohl(sin.sin_addr.s_addr);
                    string ipStr = format("%d.%d.%d.%d",
                        (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
                    if (!hosts.canFind(ipStr)) {
                        hosts ~= ipStr;
                    }
                }
            }
        }
    } catch (Exception) {}

    string mgrHost = extractHostFromUrl(getManagerUrl());
    if (mgrHost.length > 0 && !hosts.canFind(mgrHost)) {
        hosts ~= mgrHost;
    }

    g_allowed_hosts = hosts;
}

// Strict Host header allowlist to prevent DNS rebinding against 0.0.0.0:12010 ([CRIT-04])
private bool isAllowedHostHeader(ref HttpRequest req) {
    auto p = "host" in req.headers;
    if (p is null) return false;
    string raw = (*p).strip().toLower();
    if (raw.length == 0 || raw.length > 255) return false;

    string hostOnly = "";
    string portPart = "";
    if (raw.startsWith("[")) {
        auto rb = raw.indexOf("]");
        if (rb < 0) return false;
        hostOnly = raw[0 .. rb + 1];
        if (rb + 1 < raw.length) {
            if (raw[rb + 1] != ':') return false;
            portPart = raw[rb + 2 .. $];
        }
    } else {
        auto colon = raw.indexOf(":");
        if (colon >= 0) {
            hostOnly = raw[0 .. colon];
            portPart = raw[colon + 1 .. $];
            if (portPart.indexOf(":") >= 0) return false;
        } else {
            hostOnly = raw;
        }
    }

    if (portPart.length > 0) {
        try {
            long prt = to!long(portPart);
            if (!isValidPort(prt)) return false;
        } catch (Exception) {
            return false;
        }
    }

    if (hostOnly.length == 0) return false;
    if (g_allowed_hosts.canFind(hostOnly)) return true;

    string dynMgrHost = extractHostFromUrl(getManagerUrl());
    if (dynMgrHost.length > 0 && hostOnly == dynMgrHost) return true;

    return false;
}

private bool isLoopbackClient(string ip) pure nothrow @safe {
    return ip == "127.0.0.1" || ip == "::1" || ip == "[::1]" || ip == "::ffff:127.0.0.1";
}

private void setSocketCloexec(Socket s) nothrow {
    if (s is null) return;
    try {
        int fd = cast(int)s.handle();
        if (fd >= 0) {
            int fl = fcntl(fd, F_GETFD);
            if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        }
    } catch (Exception) {}
}

private string sanitizeAttachmentFilename(string raw) {
    auto outBuf = appender!string();
    foreach (char c; raw) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            outBuf.put(c);
        } else {
            outBuf.put('_');
        }
    }
    string res = outBuf.data;
    while (res.length > 0 && res[0] == '.') res = res[1 .. $];
    if (res.length == 0) res = "snapshot";
    if (res.length > 128) res = res[0 .. 128];
    return res;
}

private string extractMgrCookie(ref HttpRequest req, string name) {
    auto p = "cookie" in req.headers;
    if (p is null) return "";
    foreach (part; (*p).split(";")) {
        string kv = part.strip();
        auto eq = kv.indexOf("=");
        if (eq > 0 && kv[0 .. eq].strip() == name) {
            return kv[eq + 1 .. $].strip();
        }
    }
    return "";
}

private string extractMgrTokenHeader(ref HttpRequest req) {
    foreach (hdr; ["x-mech-manager-token", "x-mech-token", "x-mech-api-key"]) {
        if (auto p = hdr in req.headers) {
            string v = (*p).strip();
            if (v.length > 0) return v;
        }
    }
    if (auto p = "authorization" in req.headers) {
        string v = (*p).strip();
        if (v.toLower().startsWith("bearer ")) {
            return v[7 .. $].strip();
        }
    }
    return "";
}

// Strict CSRF & same-origin verifier ([MED-02]):
// - Rejects Origin: null
// - Requires Origin == Host whenever Origin is present
// - Requires Sec-Fetch-Site == same-origin on /api/* mutations (and rejects cross-site/same-site on all /api/*)
private bool isCrossOriginRequest(ref HttpRequest req, bool isMutation = false) {
    bool isApi = req.path.startsWith("/api/");
    string hostHdr = ("host" in req.headers) ? req.headers["host"].strip().toLower() : "";
    bool hasExactOriginMatch = false;
    bool hasSameOriginFetchSite = false;

    if (auto orig = "origin" in req.headers) {
        string o = (*orig).strip().toLower();
        if (o == "null" || o.length == 0) {
            return true;
        }
        if (o.startsWith("http://")) o = o[7 .. $];
        else if (o.startsWith("https://")) o = o[8 .. $];
        auto slash = o.indexOf("/");
        if (slash >= 0) o = o[0 .. slash];
        if (hostHdr.length == 0 || o != hostHdr) {
            return true;
        }
        hasExactOriginMatch = true;
    }

    if (auto sfs = "sec-fetch-site" in req.headers) {
        string v = (*sfs).strip().toLower();
        if (v == "same-origin") {
            hasSameOriginFetchSite = true;
        } else if (v == "none") {
            // Top-level navigation allowed for GET (e.g. /, /api/vault/export), never for POST/mutations
            if (isMutation || req.method != "GET") return true;
        } else {
            // Reject cross-site and same-site on API endpoints; allow top-level GET / navigation
            if (isApi || isMutation || req.method != "GET") return true;
        }
    }

    if (isApi && (isMutation || req.method != "GET")) {
        if (!hasSameOriginFetchSite && !hasExactOriginMatch) {
            return true;
        }
    }
    return false;
}

private bool isHttpsForwardedMgrRequest(ref const(HttpRequest) req) pure {
    if (auto p = "x-forwarded-proto" in req.headers) {
        string v = (*p).strip().toLower();
        auto comma = v.indexOf(",");
        if (comma >= 0) v = v[0 .. comma].strip();
        return v == "https";
    }
    return false;
}

private string mintMgrSessionCookie(out string sidOut, bool secureAttr = false) {
    ensureMgrSessionsMutex();
    sidOut = generateHexToken(64);
    long nowM = monoSec();
    long expM = nowM + 7 * 86400;
    synchronized (g_mgr_sessions_mutex) {
        // Prune expired sessions first
        string[] expiredKeys;
        foreach (k, v; g_mgr_sessions) {
            if (v.expiresMonoSec <= nowM) expiredKeys ~= k;
        }
        foreach (k; expiredKeys) g_mgr_sessions.remove(k);

        // Enforce 256-entry LRU cap ([MED-01])
        while (g_mgr_sessions.length >= MAX_MGR_SESSIONS) {
            string oldestKey = "";
            long oldestUsed = long.max;
            foreach (k, v; g_mgr_sessions) {
                if (v.lastUsedMonoSec < oldestUsed) {
                    oldestUsed = v.lastUsedMonoSec;
                    oldestKey = k;
                }
            }
            if (oldestKey.length == 0) break;
            g_mgr_sessions.remove(oldestKey);
        }

        g_mgr_sessions[sidOut] = MgrSession(expM, nowM);
    }
    string sec = secureAttr ? "; Secure" : "";
    return format("mech_mgr_sid=%s; HttpOnly; SameSite=Strict; Path=/%s", sidOut, sec);
}

private void destroyMgrSession(string sid) {
    if (sid.length == 0) return;
    ensureMgrSessionsMutex();
    synchronized (g_mgr_sessions_mutex) {
        string matchedKey = "";
        foreach (k, _; g_mgr_sessions) {
            if (constantTimeEquals(k, sid)) {
                matchedKey = k;
            }
        }
        if (matchedKey.length > 0) {
            g_mgr_sessions.remove(matchedKey);
        }
    }
}

private bool hasValidMgrSession(ref HttpRequest req) {
    ensureMgrSessionsMutex();
    string sid = extractMgrCookie(req, "mech_mgr_sid");
    if (sid.length < 32) return false;
    long nowM = monoSec();
    synchronized (g_mgr_sessions_mutex) {
        string matchedKey = "";
        string[] expiredKeys;
        foreach (k, v; g_mgr_sessions) {
            if (v.expiresMonoSec <= nowM) {
                expiredKeys ~= k;
                continue;
            }
            if (constantTimeEquals(k, sid)) {
                matchedKey = k;
            }
        }
        foreach (ek; expiredKeys) g_mgr_sessions.remove(ek);
        if (matchedKey.length > 0) {
            g_mgr_sessions[matchedKey].lastUsedMonoSec = nowM;
            return true;
        }
    }
    return false;
}

private bool checkLoginRateLimit(string clientIp) {
    ensureMgrSessionsMutex();
    long nowM = monoSec();
    synchronized (g_mgr_sessions_mutex) {
        if (auto p = clientIp in g_mgr_login_attempts) {
            if (p.lockedUntilMonoSec > nowM) return false;
            if (nowM - p.windowStartMonoSec > 60) {
                p.failCount = 0;
                p.windowStartMonoSec = nowM;
            }
        }
    }
    return true;
}

private void recordLoginAttempt(string clientIp, bool success) {
    ensureMgrSessionsMutex();
    long nowM = monoSec();
    synchronized (g_mgr_sessions_mutex) {
        if (success) {
            g_mgr_login_attempts.remove(clientIp);
            return;
        }
        if (g_mgr_login_attempts.length >= 512) {
            g_mgr_login_attempts.clear();
        }
        auto entry = (clientIp in g_mgr_login_attempts) ? g_mgr_login_attempts[clientIp] : MgrLoginAttempt(0, nowM, 0);
        if (nowM - entry.windowStartMonoSec > 60) {
            entry.failCount = 1;
            entry.windowStartMonoSec = nowM;
        } else {
            entry.failCount++;
        }
        if (entry.failCount >= 8) {
            entry.lockedUntilMonoSec = nowM + 60;
        }
        g_mgr_login_attempts[clientIp] = entry;
    }
}

private bool isAuthorizedManagerRequest(
    ref HttpRequest req,
    bool allowNodeToken,
    out int statusOut,
    out string errOut,
    out string newCookieHeader,
    out string matchedNodeUuid
) {
    statusOut = 200;
    errOut = "";
    newCookieHeader = "";
    matchedNodeUuid = "";

    string tok = extractMgrTokenHeader(req);
    string mgrTok = getManagerToken();
    if (tok.length >= 16) {
        if (mgrTok.length >= 16 && constantTimeEquals(tok, mgrTok)) {
            return true;
        }
        // Scope node tokens (local_api_token or per-node HMAC token) strictly to POST /api/fleet/heartbeat
        // for APPROVED nodes only — NEVER grant node tokens admin access, and immediately reject REVOKED nodes ([HIGH-05])
        if (allowNodeToken && req.method == "POST") {
            FleetNodeRecord matchedRec;
            bool foundMatch = false;
            foreach (n; listFleetNodes()) {
                string nodeHmac = deriveNodeManagerToken(n.node_uuid);
                bool matchLocal = (n.local_api_token.length >= 16 && constantTimeEquals(n.local_api_token, tok));
                bool matchHmac  = (nodeHmac.length >= 16 && constantTimeEquals(nodeHmac, tok));
                if (matchLocal || matchHmac) {
                    matchedRec = n;
                    foundMatch = true;
                }
            }
            if (foundMatch) {
                if (matchedRec.approval_status.strip().toUpper() != "APPROVED" || !matchedRec.authorized_peer) {
                    statusOut = 403;
                    errOut = "Forbidden: Heartbeat rejected for non-APPROVED or REVOKED node";
                    return false;
                }
                matchedNodeUuid = matchedRec.node_uuid;
                return true;
            }
        }
    }

    bool isMutation = (req.method != "GET" && req.method != "HEAD" && req.method != "OPTIONS");
    if (isCrossOriginRequest(req, isMutation)) {
        statusOut = 403;
        errOut = "Forbidden: Cross-origin or null-Origin CSRF request blocked";
        return false;
    }

    if (hasValidMgrSession(req)) {
        return true;
    }

    // Loopback-only frictionless UI session bootstrap when require_ui_login == 0 ([CRIT-04], [MED-01]).
    // Non-loopback LAN clients ALWAYS require PBKDF2 admin login or master X-Mech-Manager-Token.
    if (req.method == "GET" &&
        isLoopbackClient(req.clientIp) &&
        (req.path == "/api/state" || req.path == "/api/auth/status") &&
        getSetting("require_ui_login", "0") != "1") {
        string sfs = ("sec-fetch-site" in req.headers) ? req.headers["sec-fetch-site"].strip().toLower() : "";
        string orig = ("origin" in req.headers) ? req.headers["origin"].strip().toLower() : "";
        if ((sfs == "same-origin" || sfs.length == 0) && orig != "null") {
            string sid;
            newCookieHeader = mintMgrSessionCookie(sid, isHttpsForwardedMgrRequest(req));
            return true;
        }
    }

    statusOut = 401;
    errOut = "Unauthorized: valid X-Mech-Manager-Token or administrator login required";
    return false;
}

struct HttpRequest {
    string method;
    string path;
    string queryString;
    string[string] queryParams;
    string[string] headers;
    string bodyStr;
    string clientIp;
}

struct HttpResponse {
    int status = 200;
    string contentType = "application/json; charset=utf-8";
    string bodyStr = "";
    string extraHeaderName = "";
    string extraHeaderVal = "";

    static HttpResponse json(string s, int code = 200) {
        return HttpResponse(code, "application/json; charset=utf-8", s);
    }

    static HttpResponse jsonVal(JSONValue j, int code = 200) {
        return HttpResponse(code, "application/json; charset=utf-8", j.toString());
    }

    static HttpResponse html(string s, int code = 200) {
        return HttpResponse(code, "text/html; charset=utf-8", s);
    }

    static HttpResponse css(string s, int code = 200) {
        return HttpResponse(code, "text/css; charset=utf-8", s);
    }

    static HttpResponse js(string s, int code = 200) {
        return HttpResponse(code, "application/javascript; charset=utf-8", s);
    }
}

private string statusReason(int code) {
    switch (code) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default: return "OK";
    }
}

private JSONValue parseBodyJson(ref HttpRequest req) {
    if (req.bodyStr.strip().length == 0) return parseJSON("{}");
    try {
        return parseJSON(req.bodyStr);
    } catch (Exception) {
        return parseJSON("{}");
    }
}

JSONValue buildManagerFullState() {
    auto nodes = listFleetNodes();
    JSONValue[] nodesArr;
    JSONValue[] pubGlobals;
    JSONValue[] pubRpcBlocks;
    JSONValue[] topoLinks;

    long onlineCount = 0;
    long enrolledCount = 0;
    long approvedWgCount = 0;
    long runningPlcCount = 0;
    string referenceCommit = "";
    long driftedNodesCount = 0;

    // Build lookup map of hostname/ip -> wg_ip & ip_address
    string[string] hostToWgIp;
    string[string] hostToPhysIp;
    foreach (n; nodes) {
        string k = n.hostname.strip().toLower();
        hostToWgIp[k] = n.wg_ip;
        hostToPhysIp[k] = n.ip_address;
    }

    foreach (n; nodes) {
        if (n.online) onlineCount++;
        if (n.enrolled) enrolledCount++;
        if (n.approval_status.toUpper() != "REVOKED") approvedWgCount++;
        if (n.online && n.plc_running) runningPlcCount++;
        if (referenceCommit.length == 0 && n.git_commit.length > 0) {
            referenceCommit = n.git_commit;
        }
        if (referenceCommit.length > 0 && n.git_commit.length > 0 && n.git_commit != referenceCommit) {
            driftedNodesCount++;
        }

        auto nj = fleetNodeToJson(n);
        nj["blackbox_recent_faults"] = getCachedBlackboxSummary(n.node_uuid);
        nodesArr ~= nj;

        if ("exposed_globals" in nj && nj["exposed_globals"].type == JSONType.array) {
            foreach (g; nj["exposed_globals"].array) {
                JSONValue fg = parseJSON("{}");
                fg["node_uuid"] = JSONValue(n.node_uuid);
                fg["hostname"] = JSONValue(n.hostname);
                fg["ip_address"] = JSONValue(n.ip_address);
                fg["wg_ip"] = JSONValue(n.wg_ip);
                fg["online"] = JSONValue(n.online);
                fg["key"] = JSONValue(jStr(g, "key"));
                fg["family"] = JSONValue(jStr(g, "family", "GENERAL"));
                fg["name"] = JSONValue(jStr(g, "name"));
                fg["var_type"] = JSONValue(jStr(g, "var_type", "str"));
                fg["value"] = JSONValue(jStr(g, "value"));
                fg["access_scope"] = JSONValue(jStr(g, "access_scope", "read_only"));
                fg["quality"] = JSONValue(jStr(g, "quality", "GOOD"));
                fg["updated_at"] = JSONValue(jStr(g, "updated_at"));
                fg["description"] = JSONValue(jStr(g, "description"));
                pubGlobals ~= fg;
            }
        }

        if ("rpc_blocks" in nj && nj["rpc_blocks"].type == JSONType.array) {
            foreach (b; nj["rpc_blocks"].array) {
                JSONValue fb = parseJSON("{}");
                fb["node_uuid"] = JSONValue(n.node_uuid);
                fb["hostname"] = JSONValue(n.hostname);
                fb["ip_address"] = JSONValue(n.ip_address);
                fb["wg_ip"] = JSONValue(n.wg_ip);
                fb["online"] = JSONValue(n.online);
                fb["name"] = JSONValue(jStr(b, "name"));
                fb["family"] = JSONValue(jStr(b, "family", "GENERAL"));
                fb["block_type"] = JSONValue(jStr(b, "block_type", "DLANG"));
                fb["last_status"] = JSONValue(jStr(b, "last_status", "OK"));
                fb["last_duration_ms"] = JSONValue(jDouble(b, "last_duration_ms", 0.0));
                fb["last_run"] = JSONValue(jStr(b, "last_run"));
                fb["run_count"] = JSONValue(jLong(b, "run_count", 0));
                fb["description"] = JSONValue(jStr(b, "description"));
                pubRpcBlocks ~= fb;
            }
        }

        if ("topology_links" in nj && nj["topology_links"].type == JSONType.array) {
            foreach (lk; nj["topology_links"].array) {
                if (lk.type != JSONType.object) continue;
                JSONValue item = parseJSON("{}");
                string prodNode = jStr(lk, "producer_node", jStr(lk, "source_node", n.hostname));
                string pBlk = jStr(lk, "producer_block", "");
                string pTag = pBlk.length > 0
                    ? (pBlk.endsWith(")") ? pBlk : pBlk ~ "()")
                    : jStr(lk, "producer_tag", jStr(lk, "process_id", jStr(lk, "source_tag", "mapper_flow")));
                string consRaw = jStr(lk, "consumer_node", jStr(lk, "target_node", jStr(lk, "station", "")));
                string consKey = consRaw.strip().toLower();
                string consWg = (consKey in hostToWgIp) ? hostToWgIp[consKey] : "10.77.0.x";
                string consIp = (consKey in hostToPhysIp) ? hostToPhysIp[consKey] : "";
                string consDisplay = consRaw.length ? consRaw : "Fleet Peer";
                foreach (other; nodes) {
                    if (other.hostname.toLower() == consKey || other.ip_address == consRaw || other.wg_ip == consRaw) {
                        consDisplay = other.hostname;
                        consWg = other.wg_ip;
                        consIp = other.ip_address;
                        break;
                    }
                }
                item["producer_node"] = JSONValue(prodNode);
                item["producer_ip"] = JSONValue(n.ip_address);
                item["producer_wg_ip"] = JSONValue(n.wg_ip);
                item["producer_tag"] = JSONValue(pTag);
                item["consumer_node"] = JSONValue(consDisplay);
                item["consumer_ip"] = JSONValue(consIp);
                item["consumer_wg_ip"] = JSONValue(consWg);
                item["consumer_target"] = JSONValue(jStr(lk, "consumer_target", jStr(lk, "target", jStr(lk, "step", ""))));
                item["operation"] = JSONValue(jStr(lk, "operation", pBlk.length > 0 ? "RPC_SET_GLOBAL" : "MAPPER_FLOW"));
                item["transport"] = JSONValue("mech0 (" ~ n.wg_ip ~ " ➔ " ~ consWg ~ ")");
                item["encryption_mode"] = JSONValue(n.encryption_mode);
                topoLinks ~= item;
            }
        }
    }

    // Dynamically include published RO broadcast streams in topology links for any node with RO globals (no hardcoded hostnames)
    foreach (idx, n; nodes) {
        auto nj = nodesArr[idx];
        if (!("exposed_globals" in nj) || nj["exposed_globals"].type != JSONType.array) continue;
        string[] roKeys;
        foreach (g; nj["exposed_globals"].array) {
            if (jStr(g, "access_scope", "private").toLower() == "read_only") {
                roKeys ~= jStr(g, "key");
            }
        }
        if (roKeys.length > 0) {
            string sampleTags = roKeys.length <= 4
                ? roKeys.join(", ")
                : (roKeys[0 .. 4].join(", ") ~ format(" (+%d more)", roKeys.length - 4));
            JSONValue item = parseJSON("{}");
            item["producer_node"] = JSONValue(n.hostname);
            item["producer_ip"] = JSONValue(n.ip_address);
            item["producer_wg_ip"] = JSONValue(n.wg_ip);
            item["producer_tag"] = JSONValue(sampleTags);
            item["consumer_node"] = JSONValue("Approved mech0 Fleet Peers");
            item["consumer_ip"] = JSONValue(getLanSubnet() ~ "0/24");
            item["consumer_wg_ip"] = JSONValue(getWgSubnet());
            item["consumer_target"] = JSONValue("External Read-Only Broadcast (RO)");
            item["operation"] = JSONValue("GVL_RO_STREAM");
            item["transport"] = JSONValue("mech0 (" ~ n.wg_ip ~ " ➔ " ~ getWgSubnet() ~ ")");
            item["encryption_mode"] = JSONValue(n.encryption_mode);
            topoLinks ~= item;
        }
    }

    auto snaps = listSnapshotsMeta();
    auto otaJobs = listOtaJobs(40);
    auto audits = listAuditEvents(60);

    string mgrTok = getManagerToken();
    JSONValue st = parseJSON("{}");
    st["ok"] = JSONValue(true);
    st["manager_uuid"] = JSONValue(getManagerUuid());
    st["manager_url"] = JSONValue(getManagerUrl());
    st["manager_token_preview"] = JSONValue(mgrTok.length >= 12 ? (mgrTok[0 .. 12] ~ "••••••••") : "••••");
    st["forgejo_url"] = JSONValue(getForgejoUrl());
    st["lan_subnet"] = JSONValue(getLanSubnet());
    st["detected_lan_subnet"] = JSONValue(detectHostPrimaryLanPrefix24());
    st["wg_subnet"] = JSONValue(getWgSubnet());
    st["wg_auto_host_prefix"] = JSONValue(getWgAutoHostPrefix());
    st["auto_sync_peers"] = JSONValue(getAutoSyncPeers());
    st["require_ui_login"] = JSONValue(getSetting("require_ui_login", "0") == "1");
    st["password_configured"] = JSONValue(getSetting("admin_password_hash", "").length > 0);

    JSONValue kpi = parseJSON("{}");
    kpi["total_nodes"] = JSONValue(cast(long)nodes.length);
    kpi["online_nodes"] = JSONValue(onlineCount);
    kpi["enrolled_nodes"] = JSONValue(enrolledCount);
    kpi["approved_wg_nodes"] = JSONValue(approvedWgCount);
    kpi["running_plc_nodes"] = JSONValue(runningPlcCount);
    kpi["published_globals_count"] = JSONValue(cast(long)pubGlobals.length);
    kpi["published_rpc_count"] = JSONValue(cast(long)pubRpcBlocks.length);
    kpi["topology_links_count"] = JSONValue(cast(long)topoLinks.length);
    kpi["snapshots_count"] = JSONValue(cast(long)snaps.length);
    kpi["reference_commit"] = JSONValue(referenceCommit);
    kpi["drifted_nodes_count"] = JSONValue(driftedNodesCount);
    st["kpi"] = kpi;

    st["nodes"] = JSONValue(nodesArr);
    st["published_globals"] = JSONValue(pubGlobals);
    st["published_rpc_blocks"] = JSONValue(pubRpcBlocks);
    st["topology_links"] = JSONValue(topoLinks);
    st["snapshots"] = JSONValue(snaps);
    st["ota_jobs"] = JSONValue(otaJobs);
    st["audit_events"] = JSONValue(audits);
    return st;
}

private bool loadSnapshotOrLiveForDiff(string spec, out JSONValue snapOut, out JSONValue metaOut, out string errOut) {
    errOut = "";
    string s = spec.strip();
    if (s.startsWith("live:")) {
        string nodeKey = s[5 .. $].strip();
        FleetNodeRecord n;
        if (!getFleetNodeByUuidOrIp(nodeKey, n)) {
            errOut = "Unknown live node: " ~ nodeKey;
            return false;
        }
        string rawJson;
        if (!fetchLiveNodeCartridge(n, snapOut, rawJson, errOut)) {
            return false;
        }
        metaOut = parseJSON("{}");
        metaOut["label"] = JSONValue("LIVE: " ~ n.hostname ~ " (" ~ n.ip_address ~ ")");
        metaOut["hostname"] = JSONValue(n.hostname);
        metaOut["cartridge_sha256"] = JSONValue(jStr(snapOut, "cartridge_sha256", n.cartridge_sha256));
        metaOut["git_commit"] = JSONValue(jStr(snapOut, "git_commit", n.git_commit));
        metaOut["created_at"] = JSONValue("LIVE NOW");
        return true;
    }

    if (s.startsWith("snap:")) s = s[5 .. $].strip();
    long snapId = 0;
    try {
        snapId = to!long(s);
    } catch (Exception) {
        errOut = "Invalid snapshot identifier: " ~ spec;
        return false;
    }

    string payloadStr;
    if (!getSnapshotById(snapId, metaOut, payloadStr)) {
        errOut = "Snapshot #" ~ to!string(snapId) ~ " not found";
        return false;
    }
    try {
        snapOut = parseJSON(payloadStr);
        metaOut["label"] = JSONValue(format("#%d %s (%s)", snapId, jStr(metaOut, "snapshot_tag"), jStr(metaOut, "hostname")));
        return true;
    } catch (Exception e) {
        errOut = "Corrupt snapshot JSON: " ~ e.msg;
        return false;
    }
}

HttpResponse routeHttpRequest(ref HttpRequest req) {
    bool isLoopback = isLoopbackClient(req.clientIp);
    bool isHttpsProxy = isHttpsForwardedMgrRequest(req);
    string uiRoot = buildPath(managerRootDir(), "ui");

    // Static UI assets (auto-bootstrap SameSite=Strict session cookie ONLY from loopback when require_ui_login == 0)
    if (req.path == "/" || req.path == "/index.html") {
        string p = buildPath(uiRoot, "index.html");
        if (exists(p)) {
            auto resp = HttpResponse.html(readText(p));
            string sfs = ("sec-fetch-site" in req.headers) ? req.headers["sec-fetch-site"].strip().toLower() : "";
            string orig = ("origin" in req.headers) ? req.headers["origin"].strip().toLower() : "";
            bool safeNav = (orig != "null") && (sfs.length == 0 || sfs == "same-origin" || sfs == "none");
            if (isLoopback && safeNav && !isCrossOriginRequest(req, false) && !hasValidMgrSession(req) && getSetting("require_ui_login", "0") != "1") {
                string sid;
                resp.extraHeaderName = "Set-Cookie";
                resp.extraHeaderVal = mintMgrSessionCookie(sid, isHttpsProxy);
            }
            return resp;
        }
        return HttpResponse.html("<h1>Mech-Manager UI missing</h1>", 404);
    }
    if (req.path == "/style.css" || req.path == "/app/style.css") {
        string p = buildPath(uiRoot, "style.css");
        if (exists(p)) return HttpResponse.css(readText(p));
        return HttpResponse.css("", 404);
    }
    if (req.path == "/app.js" || req.path == "/app/app.js") {
        string p = buildPath(uiRoot, "app.js");
        if (exists(p)) {
            auto resp = HttpResponse.js(readText(p));
            string sfs = ("sec-fetch-site" in req.headers) ? req.headers["sec-fetch-site"].strip().toLower() : "";
            string orig = ("origin" in req.headers) ? req.headers["origin"].strip().toLower() : "";
            if (isLoopback && sfs == "same-origin" && orig != "null" && !isCrossOriginRequest(req, false) && !hasValidMgrSession(req) && getSetting("require_ui_login", "0") != "1") {
                string sid;
                resp.extraHeaderName = "Set-Cookie";
                resp.extraHeaderVal = mintMgrSessionCookie(sid, isHttpsProxy);
            }
            return resp;
        }
        return HttpResponse.js("", 404);
    }
    if (req.path == "/favicon.ico") {
        return HttpResponse(204, "image/x-icon", "");
    }

    // Auth status probe (unauthenticated — reports whether login modal is needed)
    if (req.path == "/api/auth/status" && req.method == "GET") {
        bool reqLogin = getSetting("require_ui_login", "0") == "1";
        bool hasPass = getSetting("admin_password_hash", "").length > 0;
        bool validSess = hasValidMgrSession(req);
        string cookieHdr = "";
        if (!validSess && isLoopback && !reqLogin && !isCrossOriginRequest(req, false)) {
            string sfs = ("sec-fetch-site" in req.headers) ? req.headers["sec-fetch-site"].strip().toLower() : "";
            string orig = ("origin" in req.headers) ? req.headers["origin"].strip().toLower() : "";
            if ((sfs == "same-origin" || sfs.length == 0) && orig != "null") {
                string sid;
                cookieHdr = mintMgrSessionCookie(sid, isHttpsProxy);
                validSess = true;
            }
        }
        JSONValue aj = parseJSON("{}");
        aj["ok"] = JSONValue(true);
        aj["authenticated"] = JSONValue(validSess);
        aj["require_ui_login"] = JSONValue(reqLogin || !isLoopback);
        aj["loopback_client"] = JSONValue(isLoopback);
        aj["password_configured"] = JSONValue(hasPass);
        auto resp = HttpResponse.jsonVal(aj);
        if (cookieHdr.length > 0) {
            resp.extraHeaderName = "Set-Cookie";
            resp.extraHeaderVal = cookieHdr;
        }
        return resp;
    }

    // Administrator Password Login ([CRIT-04], [MED-01])
    if (req.path == "/api/auth/login" && req.method == "POST") {
        if (isCrossOriginRequest(req, true)) {
            return HttpResponse.json(`{"ok":false,"error":"Cross-origin request blocked"}`, 403);
        }
        if (!checkLoginRateLimit(req.clientIp)) {
            return HttpResponse.json(`{"ok":false,"error":"Too many failed login attempts. Try again in 60 seconds."}`, 429);
        }
        string expectedHash = getSetting("admin_password_hash", "").strip();
        if (expectedHash.length == 0) {
            return HttpResponse.json(`{"ok":false,"error":"Administrator password has not been configured yet (open http://localhost:12010 locally to set one)"}`, 403);
        }
        auto p = parseBodyJson(req);
        string pass = jStr(p, "password", "");
        string legacySalt = getSetting("admin_password_salt", "");
        bool needsUpgrade = false;
        if (!verifyAdminPassword(pass, expectedHash, legacySalt, needsUpgrade)) {
            recordLoginAttempt(req.clientIp, false);
            logAuditEvent("AUTH", req.clientIp, "Failed administrator UI login attempt", req.clientIp);
            return HttpResponse.json(`{"ok":false,"error":"Invalid administrator password"}`, 401);
        }
        recordLoginAttempt(req.clientIp, true);
        if (needsUpgrade) {
            setSetting("admin_password_hash", hashAdminPasswordPbkdf2(pass));
            setSetting("admin_password_salt", "");
        }
        logAuditEvent("AUTH", req.clientIp, "Administrator UI session authenticated", "admin");
        string sid;
        string cookieHdr = mintMgrSessionCookie(sid, isHttpsProxy);
        auto resp = HttpResponse.json(`{"ok":true,"authenticated":true}`);
        resp.extraHeaderName = "Set-Cookie";
        resp.extraHeaderVal = cookieHdr;
        return resp;
    }

    // Administrator Logout — deletes session server-side and clears cookie ([MED-01])
    if (req.path == "/api/auth/logout" && req.method == "POST") {
        if (isCrossOriginRequest(req, true)) {
            return HttpResponse.json(`{"ok":false,"error":"Cross-origin request blocked"}`, 403);
        }
        string sid = extractMgrCookie(req, "mech_mgr_sid");
        destroyMgrSession(sid);
        auto resp = HttpResponse.json(`{"ok":true,"authenticated":false}`);
        resp.extraHeaderName = "Set-Cookie";
        resp.extraHeaderVal = "mech_mgr_sid=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/" ~ (isHttpsProxy ? "; Secure" : "");
        return resp;
    }

    // Enforce authentication and CSRF protection on all /api/* routes
    bool isHeartbeatRoute = (req.path == "/api/fleet/heartbeat" || req.path == "/api/fleet/report" || req.path == "/api/manager/heartbeat");
    int authStatus = 200;
    string authErr = "";
    string autoCookie = "";
    string matchedNodeUuid = "";
    if (!isAuthorizedManagerRequest(req, isHeartbeatRoute, authStatus, authErr, autoCookie, matchedNodeUuid)) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["auth_required"] = JSONValue(authStatus == 401);
        err["error"] = JSONValue(authErr);
        return HttpResponse.jsonVal(err, authStatus);
    }

    // Complete Dashboard State
    if (req.path == "/api/state" && req.method == "GET") {
        auto resp = HttpResponse.jsonVal(buildManagerFullState());
        if (autoCookie.length > 0) {
            resp.extraHeaderName = "Set-Cookie";
            resp.extraHeaderVal = autoCookie;
        }
        return resp;
    }

    // Receive 10s Heartbeat from enrolled APPROVED Mech Studio nodes ([CRIT-02], [HIGH-05])
    if (isHeartbeatRoute) {
        if (req.method != "POST") {
            return HttpResponse.json(`{"ok":false,"error":"Method Not Allowed: heartbeat requires POST"}`, 405);
        }
        auto p = parseBodyJson(req);
        FleetNodeRecord rec;
        bool found = false;

        if (matchedNodeUuid.length > 0) {
            // Node-scoped credential: strictly bind update to the authenticated APPROVED node only
            found = getFleetNodeByUuidOrIp(matchedNodeUuid, rec);
            if (!found) {
                return HttpResponse.json(`{"ok":false,"error":"Authenticated node record not found"}`, 404);
            }
            if (rec.approval_status.strip().toUpper() != "APPROVED" || !rec.authorized_peer) {
                return HttpResponse.json(`{"ok":false,"error":"Heartbeat rejected for REVOKED or unapproved node"}`, 403);
            }
            // Populate or refresh LAN IPv4 when pre-approved DHCP edge nodes report in
            string hbIp = jStr(p, "ip_address", jStr(p, "node_ip", req.clientIp)).strip();
            if ((hbIp == "127.0.0.1" || hbIp.length == 0) && isValidIpv4(req.clientIp, false)) {
                hbIp = req.clientIp;
            }
            if (isValidIpv4(hbIp, false)) {
                rec.ip_address = hbIp;
            }
        } else {
            string uuid = jStr(p, "node_uuid").strip();
            string ip = jStr(p, "ip_address", jStr(p, "node_ip", req.clientIp)).strip();
            if ((ip == "127.0.0.1" || ip.length == 0) && isValidIpv4(req.clientIp, false)) {
                ip = req.clientIp;
            }
            found = getFleetNodeByUuidOrIp(uuid.length ? uuid : ip, rec);
            if (!found) {
                if (!isValidIpv4(ip, false)) {
                    return HttpResponse.json(`{"ok":false,"error":"Invalid node IPv4 address in heartbeat"}`, 400);
                }
                rec.node_uuid = uuid.length ? uuid : ("node-" ~ ip.replace(".", "-"));
                rec.ip_address = ip;
                rec.port = 12000;
                rec.hmi_port = 12001;
                rec.wg_ip = allocateNextWgIp(jStr(p, "hostname", "Node"), ip, rec.node_uuid);
                rec.approval_status = "PENDING";
                rec.authorized_peer = false;
                rec.enrolled = false;
            } else if (rec.approval_status.strip().toUpper() == "REVOKED" || !rec.authorized_peer) {
                return HttpResponse.json(`{"ok":false,"error":"Heartbeat rejected for REVOKED node"}`, 403);
            }
        }

        string hn = jStr(p, "hostname", rec.hostname).strip();
        if (hn.length > 0) rec.hostname = hn;
        rec.hal_profile = jStr(p, "hal_profile", rec.hal_profile);
        rec.git_commit = jStr(p, "git_commit", jStr(p, "git_hash", rec.git_commit));
        rec.cartridge_sha256 = jStr(p, "cartridge_sha256", rec.cartridge_sha256);
        rec.plc_running = jBool(p, "plc_running", rec.plc_running);
        rec.loop_ticks = jLong(p, "loop_ticks", rec.loop_ticks);
        rec.scan_time_us = jLong(p, "scan_time_us", rec.scan_time_us);
        rec.blocks_count = jLong(p, "blocks_count", rec.blocks_count);
        rec.globals_count = jLong(p, "globals_count", rec.globals_count);
        rec.devices_count = jLong(p, "devices_count", rec.devices_count);
        rec.uptime_sec = jDouble(p, "uptime_sec", rec.uptime_sec);
        string wgPub = jStr(p, "wg_public_key", "").strip();
        if (isValidWgPublicKey(wgPub)) rec.wg_public_key = wgPub;
        long wlp = jLong(p, "wg_listen_port", rec.wg_listen_port);
        if (isValidPort(wlp)) rec.wg_listen_port = cast(int)wlp;
        rec.online = true;
        if (found && rec.enrolled) rec.enrolled = true;
        rec.last_seen_ts = nowUnixSec();
        rec.last_seen_str = nowIsoStr();

        // Telemetry-only update for existing nodes so approval_status, wg_ip, encryption_mode, nic_roles_json, and notes are NEVER overwritten
        if (found) {
            updateFleetNodeTelemetry(rec);
        } else {
            upsertFleetNode(rec);
        }

        return HttpResponse.json(`{"ok":true}`);
    }

    // Trigger immediate poll of all nodes (POST-only state mutation — [MED-02])
    if (req.path == "/api/fleet/poll") {
        if (req.method != "POST") {
            return HttpResponse.json(`{"ok":false,"error":"Method Not Allowed: /api/fleet/poll requires POST"}`, 405);
        }
        pollAllFleetNodes(true);
        return HttpResponse.jsonVal(buildManagerFullState());
    }

    // Remote PLC Keyswitch Control (RUN / PAUSE / RESTART)
    if (req.path == "/api/fleet/plc_control" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", jStr(p, "ip_address")));
        string action = jStr(p, "action", "run");
        auto res = controlNodePlc(target, action);
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res, jBool(res, "ok", false) ? 200 : 502);
    }

    // 1-Click LAN Scanner (POST-only state mutation — [CRIT-04], [HIGH-02])
    if (req.path == "/api/fleet/scan") {
        if (req.method != "POST") {
            return HttpResponse.json(`{"ok":false,"error":"Method Not Allowed: /api/fleet/scan requires POST"}`, 405);
        }
        auto p = parseBodyJson(req);
        string curSubnet = getLanSubnet();
        string subnet = jStr(p, "subnet", curSubnet).strip();
        int port = cast(int)jLong(p, "port", 12000);
        if (!isValidPort(port)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid TCP scan port (expected 1..65535)"}`, 400);
        }
        bool autoEnroll = jBool(p, "auto_enroll", false);

        auto scanRes = scanLanSubnet(subnet, port);
        if (!jBool(scanRes, "ok", false)) {
            return HttpResponse.jsonVal(scanRes, 400);
        }
        if (subnet.length > 0 && subnet != curSubnet) {
            setLanSubnet(subnet);
        }
        if (autoEnroll) {
            auto nodes = listFleetNodes();
            foreach (n; nodes) {
                if (n.online && !n.enrolled) {
                    enrollFleetNode(n.node_uuid, n.fleet_role, false);
                }
            }
            if (getAutoSyncPeers()) {
                syncAllFleetPeers();
            }
        }
        scanRes["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(scanRes);
    }

    // Add or update a node manually ([HIGH-04])
    if (req.path == "/api/fleet/node/add" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string ip = jStr(p, "ip_address", jStr(p, "ip")).strip();
        if (!isValidIpv4(ip, false)) {
            return HttpResponse.json(`{"ok":false,"error":"Valid non-loopback IPv4 address is required"}`, 400);
        }
        long prt = jLong(p, "port", 12000);
        if (!isValidPort(prt)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid port (expected 1..65535)"}`, 400);
        }
        long hmiPrt = jLong(p, "hmi_port", 12001);
        if (!isValidPort(hmiPrt)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid hmi_port (expected 1..65535)"}`, 400);
        }
        string role = jStr(p, "fleet_role", "edge_node").strip().toLower();
        if (role.length > 0 && !isValidFleetRole(role)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid fleet_role"}`, 400);
        }
        string wgIp = jStr(p, "wg_ip", "").strip();
        if (wgIp.length > 0 && !isValidWgIp(wgIp)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid wg_ip (expected 10.77.0.1..254)"}`, 400);
        }
        string wgPub = jStr(p, "wg_public_key", "").strip();
        if (wgPub.length > 0 && !isValidWgPublicKey(wgPub)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid Curve25519 wg_public_key (expected 44-char base64 decoding to 32 bytes)"}`, 400);
        }
        long wgListenPort = jLong(p, "wg_listen_port", 51820);
        if (!isValidPort(wgListenPort)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid wg_listen_port (expected 1..65535)"}`, 400);
        }
        string encMode = jStr(p, "encryption_mode", "ENABLED").strip().toUpper();
        if (!isValidEncryptionMode(encMode)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid encryption_mode (expected ENABLED or BENCH_BYPASS)"}`, 400);
        }
        string notes = jStr(p, "notes", "").strip();
        string fallbackTok = jStr(p, "local_api_token", "").strip();
        bool doEnroll = jBool(p, "enroll", true);

        FleetNodeRecord rec;
        bool existed = getFleetNodeByUuidOrIp(ip, rec);
        if (wgIp.length > 0 && isWgIpTaken(wgIp, existed ? rec.node_uuid : "", ip)) {
            return HttpResponse.json(`{"ok":false,"error":"Duplicate wg_ip: tunnel IP is already assigned to another fleet node"}`, 409);
        }
        if (wgPub.length > 0 && isWgPubKeyTaken(wgPub, existed ? rec.node_uuid : "", ip)) {
            return HttpResponse.json(`{"ok":false,"error":"Duplicate wg_public_key: Curve25519 key is already assigned to another fleet node"}`, 409);
        }

        if (!existed) {
            rec.ip_address = ip;
            rec.port = cast(int)prt;
            rec.hmi_port = cast(int)hmiPrt;
            rec.hostname = jStr(p, "hostname", "Node-" ~ ip.split(".")[$ - 1]).strip();
            rec.node_uuid = "node-" ~ ip.replace(".", "-");
            rec.wg_ip = wgIp.length ? wgIp : allocateNextWgIp(rec.hostname, ip, rec.node_uuid);
            rec.wg_public_key = wgPub;
            rec.wg_listen_port = cast(int)wgListenPort;
            rec.encryption_mode = encMode;
            rec.enrolled = false;
            rec.authorized_peer = false;
            rec.approval_status = "PENDING";
        } else {
            rec.port = cast(int)prt;
            rec.hmi_port = cast(int)hmiPrt;
            if ("wg_listen_port" in p) rec.wg_listen_port = cast(int)wgListenPort;
            if ("encryption_mode" in p) rec.encryption_mode = encMode;
            if (wgPub.length > 0) rec.wg_public_key = wgPub;
        }
        if (role.length > 0) rec.fleet_role = role;
        if (wgIp.length > 0) rec.wg_ip = wgIp;
        if (notes.length > 0) rec.notes = notes;
        if (fallbackTok.length >= 16) rec.local_api_token = fallbackTok;
        upsertFleetNode(rec);

        if (doEnroll) {
            auto enr = enrollFleetNode(ip, role, true, fallbackTok);
            enr["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(enr, jBool(enr, "ok", false) ? 200 : 502);
        } else {
            pollSingleNode(rec, true);
            return HttpResponse.jsonVal(buildManagerFullState());
        }
    }

    // Update node role / WireGuard (mech0) settings / NIC port roles / notes ([HIGH-04])
    // Also handles dedicated POST /api/fleet/nic_roles pushing to target PLC BEFORE DB commit
    if ((req.path == "/api/fleet/node/update" || req.path == "/api/fleet/nic_roles") && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", jStr(p, "ip_address")));
        FleetNodeRecord rec;
        if (!getFleetNodeByUuidOrIp(target, rec)) {
            return HttpResponse.json(`{"ok":false,"error":"Fleet node not found"}`, 404);
        }
        bool pushNeeded = false;
        if ("ip_address" in p) {
            string newIp = jStr(p, "ip_address", rec.ip_address).strip();
            if (!isValidIpv4(newIp, false)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid IPv4 address"}`, 400);
            }
            rec.ip_address = newIp;
        }
        if ("port" in p) {
            long newPrt = jLong(p, "port", rec.port);
            if (!isValidPort(newPrt)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid port (expected 1..65535)"}`, 400);
            }
            rec.port = cast(int)newPrt;
        }
        if ("fleet_role" in p) {
            string newRole = jStr(p, "fleet_role", rec.fleet_role).strip().toLower();
            if (!isValidFleetRole(newRole)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid fleet_role"}`, 400);
            }
            rec.fleet_role = newRole;
        }
        if ("wg_ip" in p) {
            string newWgIp = jStr(p, "wg_ip", rec.wg_ip).strip();
            if (!isValidWgIp(newWgIp)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid wg_ip (expected 10.77.0.1..254)"}`, 400);
            }
            if (isWgIpTaken(newWgIp, rec.node_uuid, rec.ip_address)) {
                return HttpResponse.json(`{"ok":false,"error":"Duplicate wg_ip: tunnel IP is already assigned to another fleet node"}`, 409);
            }
            if (newWgIp != rec.wg_ip) pushNeeded = true;
            rec.wg_ip = newWgIp;
        }
        if ("wg_listen_port" in p) {
            long newWlp = jLong(p, "wg_listen_port", rec.wg_listen_port);
            if (!isValidPort(newWlp)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid wg_listen_port (expected 1..65535)"}`, 400);
            }
            rec.wg_listen_port = cast(int)newWlp;
        }
        if ("wg_public_key" in p) {
            string newPub = jStr(p, "wg_public_key", "").strip();
            if (newPub.length > 0 && !isValidWgPublicKey(newPub)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid Curve25519 wg_public_key (expected 44-char base64 decoding to 32 bytes)"}`, 400);
            }
            if (newPub.length > 0 && isWgPubKeyTaken(newPub, rec.node_uuid, rec.ip_address)) {
                return HttpResponse.json(`{"ok":false,"error":"Duplicate wg_public_key: Curve25519 key is already assigned to another fleet node"}`, 409);
            }
            rec.wg_public_key = newPub;
        }
        if ("encryption_mode" in p) {
            string newEnc = jStr(p, "encryption_mode", rec.encryption_mode).strip().toUpper();
            if (!isValidEncryptionMode(newEnc)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid encryption_mode (expected ENABLED or BENCH_BYPASS)"}`, 400);
            }
            if (newEnc != rec.encryption_mode) pushNeeded = true;
            rec.encryption_mode = newEnc;
        }
        if ("approval_status" in p) {
            string newApp = jStr(p, "approval_status", rec.approval_status).strip().toUpper();
            if (!isValidApprovalStatus(newApp)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid approval_status (expected APPROVED, REVOKED, or PENDING)"}`, 400);
            }
            rec.approval_status = newApp;
            rec.authorized_peer = (rec.approval_status == "APPROVED");
        }
        if ("authorized_peer" in p) {
            rec.authorized_peer = jBool(p, "authorized_peer", rec.authorized_peer);
            rec.approval_status = rec.authorized_peer ? "APPROVED" : "REVOKED";
        }
        if ("notes" in p) rec.notes = jStr(p, "notes", rec.notes);

        JSONValue rolesMap = parseJSON("{}");
        try {
            if (rec.nic_roles_json.length > 0) rolesMap = parseJSON(rec.nic_roles_json);
            if (rolesMap.type != JSONType.object) rolesMap = parseJSON("{}");
        } catch (Exception) {
            rolesMap = parseJSON("{}");
        }

        bool nicRoleChanged = false;
        // Accept full object map (`nic_roles` or `roles`)
        foreach (mapKey; ["nic_roles", "roles"]) {
            if (mapKey in p) {
                if (p[mapKey].type != JSONType.object) {
                    return HttpResponse.json(`{"ok":false,"error":"nic_roles must be a JSON object mapping interface name to port_role"}`, 400);
                }
                foreach (nicK, nicV; p[mapKey].object) {
                    if (!isValidNicName(nicK) || nicV.type != JSONType.string || !isValidNicPortRole(nicV.str)) {
                        return HttpResponse.json(`{"ok":false,"error":"Invalid NIC interface name or port_role (expected MESH_CARRIER, FIELD_IO_RAW, or UPSTREAM_WAN)"}`, 400);
                    }
                    rolesMap[nicK.strip()] = JSONValue(nicV.str.strip().toUpper());
                    nicRoleChanged = true;
                }
            }
        }
        // Accept single `nic_name` + `port_role`
        if ("nic_name" in p || "port_role" in p) {
            string nicName = jStr(p, "nic_name").strip();
            string portRole = jStr(p, "port_role", "").strip().toUpper();
            if (!isValidNicName(nicName) || !isValidNicPortRole(portRole)) {
                return HttpResponse.json(`{"ok":false,"error":"Invalid nic_name or port_role (expected MESH_CARRIER, FIELD_IO_RAW, or UPSTREAM_WAN)"}`, 400);
            }
            rolesMap[nicName] = JSONValue(portRole);
            nicRoleChanged = true;
        }

        // Push NIC roles / WG config to the target Mech Studio node BEFORE committing DB state
        if (nicRoleChanged || (pushNeeded && req.path == "/api/fleet/nic_roles") || (nicRoleChanged && rec.online)) {
            if (!rec.online) {
                if (req.path == "/api/fleet/nic_roles") {
                    return HttpResponse.json(`{"ok":false,"error":"Target PLC node is offline; cannot push NIC port roles"}`, 502);
                }
            } else {
                string pushErr;
                if (!pushNodeNicRolesAndWgConfig(rec, rolesMap, rec.wg_ip, rec.encryption_mode, pushErr)) {
                    JSONValue errObj = parseJSON("{}");
                    errObj["ok"] = JSONValue(false);
                    errObj["error"] = JSONValue(pushErr.length ? pushErr : "Target PLC rejected NIC role assignment");
                    return HttpResponse.jsonVal(errObj, 400);
                }
            }
        } else if (pushNeeded && rec.online && rec.enrolled) {
            string pushErr;
            pushNodeNicRolesAndWgConfig(rec, rolesMap, rec.wg_ip, rec.encryption_mode, pushErr);
        }

        if (nicRoleChanged) {
            rec.nic_roles_json = rolesMap.toString();
            try {
                auto nicsArr = parseJSON(rec.nics_json);
                if (nicsArr.type == JSONType.array) {
                    JSONValue[] updatedNics;
                    foreach (nic; nicsArr.array) {
                        string nm = jStr(nic, "name");
                        if (nm.length > 0 && nm in rolesMap && rolesMap[nm].type == JSONType.string) {
                            nic["port_role"] = JSONValue(rolesMap[nm].str);
                        }
                        updatedNics ~= nic;
                    }
                    rec.nics_json = JSONValue(updatedNics).toString();
                }
            } catch (Exception) {}

            logAuditEvent("HARDWARE_NIC", rec.hostname, format("Pushed & committed NIC roles on %s: %s", rec.hostname, rec.nic_roles_json), "admin");
        }

        upsertFleetNode(rec);
        if (getAutoSyncPeers()) {
            syncAllFleetPeers();
        }
        auto fullSt = buildManagerFullState();
        return HttpResponse.jsonVal(fullSt);
    }

    // Delete a node from Mech-Manager
    if (req.path == "/api/fleet/node/delete" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", jStr(p, "ip_address")));
        deleteFleetNode(target);
        logAuditEvent("SYSTEM", target, "Removed node from Mech-Manager inventory", "admin");
        return HttpResponse.jsonVal(buildManagerFullState());
    }

    // Pre-register & pre-approve offline stamped edge node (e.g. edge-01..edge-36)
    if (req.path == "/api/fleet/preapprove" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string hostname = jStr(p, "hostname", "").strip();
        if (hostname.length == 0 || hostname.length > 64) {
            return HttpResponse.json(`{"ok":false,"error":"Valid hostname is required"}`, 400);
        }
        string nodeUuid = jStr(p, "node_uuid", "").strip();
        if (!nodeUuid.startsWith("mech-") || nodeUuid.length < 10 || nodeUuid.length > 96) {
            return HttpResponse.json(`{"ok":false,"error":"Valid node_uuid starting with 'mech-' (>= 10 chars) is required"}`, 400);
        }
        string ip = jStr(p, "ip_address", jStr(p, "ip", "")).strip();
        if (ip.toUpper() == "DHCP" || ip == "0.0.0.0") ip = "";
        if (ip.length > 0 && !isValidIpv4(ip, false)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid IPv4 address (leave empty for DHCP pre-approval)"}`, 400);
        }
        string wgIp = jStr(p, "wg_ip", "").strip();
        auto slashIdx = wgIp.indexOf("/");
        if (slashIdx > 0) wgIp = wgIp[0 .. slashIdx].strip();
        if (wgIp.length == 0) {
            wgIp = allocateNextWgIp(hostname, ip, nodeUuid);
        }
        if (!isValidWgIp(wgIp)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid wg_ip (expected 10.77.0.1..254)"}`, 400);
        }
        string wgPub = jStr(p, "wg_public_key", "").strip();
        if (!isValidWgPublicKey(wgPub)) {
            return HttpResponse.json(`{"ok":false,"error":"Valid Curve25519 wg_public_key (44-char base64) is required"}`, 400);
        }
        long prt = jLong(p, "port", 12000);
        long hmiPrt = jLong(p, "hmi_port", 12001);
        long wgListenPort = jLong(p, "wg_listen_port", 51820);
        if (!isValidPort(prt) || !isValidPort(hmiPrt) || !isValidPort(wgListenPort)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid port or wg_listen_port"}`, 400);
        }
        string role = jStr(p, "fleet_role", "edge_node").strip().toLower();
        if (!isValidFleetRole(role)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid fleet_role"}`, 400);
        }
        string encMode = jStr(p, "encryption_mode", "ENABLED").strip().toUpper();
        if (!isValidEncryptionMode(encMode)) {
            return HttpResponse.json(`{"ok":false,"error":"Invalid encryption_mode"}`, 400);
        }
        string halProf = jStr(p, "hal_profile", "DELL_GATEWAY_3001").strip();
        string localTok = jStr(p, "local_api_token", "").strip();
        string notes = jStr(p, "notes", format("Pre-approved edge node (%s)", halProf)).strip();
        bool doSyncPeers = jBool(p, "sync_peers", true);

        FleetNodeRecord rec;
        bool existed = getFleetNodeByUuidOrIp(nodeUuid, rec);
        if (!existed) {
            FleetNodeRecord byHost;
            if (getFleetNodeByUuidOrIp(hostname, byHost) && !byHost.online) {
                rec = byHost;
                existed = true;
            }
        }
        string exUuid = existed ? rec.node_uuid : nodeUuid;
        if (isWgIpTaken(wgIp, exUuid, ip)) {
            return HttpResponse.json(`{"ok":false,"error":"Duplicate wg_ip: tunnel IP is already assigned to another fleet node"}`, 409);
        }
        if (isWgPubKeyTaken(wgPub, exUuid, ip)) {
            return HttpResponse.json(`{"ok":false,"error":"Duplicate wg_public_key: Curve25519 key is already assigned to another fleet node"}`, 409);
        }

        rec.node_uuid = nodeUuid;
        rec.hostname = hostname;
        if (ip.length > 0 || !existed) {
            rec.ip_address = ip;
        }
        rec.port = cast(int)prt;
        rec.hmi_port = cast(int)hmiPrt;
        rec.fleet_role = role;
        if (halProf.length > 0) rec.hal_profile = halProf;
        if (localTok.length >= 16) rec.local_api_token = localTok;
        rec.wg_ip = wgIp;
        rec.wg_listen_port = cast(int)wgListenPort;
        rec.wg_public_key = wgPub;
        rec.encryption_mode = encMode;
        rec.enrolled = true;
        rec.authorized_peer = true;
        rec.approval_status = "APPROVED";
        if (notes.length > 0) rec.notes = notes;

        upsertFleetNode(rec);
        logAuditEvent(
            "PRE_APPROVE",
            rec.hostname,
            format("Pre-approved %s (%s) on mech0 %s (%s)", rec.hostname, rec.node_uuid, rec.wg_ip, rec.hal_profile),
            "provisioner"
        );

        JSONValue syncRes = parseJSON(`{"ok":true,"skipped":true}`);
        if (doSyncPeers) {
            syncRes = syncAllFleetPeers();
        }
        getFleetNodeByUuidOrIp(rec.node_uuid, rec);

        JSONValue res = parseJSON("{}");
        res["ok"] = JSONValue(true);
        res["node_uuid"] = JSONValue(rec.node_uuid);
        res["hostname"] = JSONValue(rec.hostname);
        res["wg_ip"] = JSONValue(rec.wg_ip);
        res["wg_listen_port"] = JSONValue(rec.wg_listen_port);
        res["wg_subnet"] = JSONValue(getWgSubnet());
        res["manager_url"] = JSONValue(getManagerUrl());
        res["manager_token"] = JSONValue(deriveNodeManagerToken(rec.node_uuid));
        res["peers"] = JSONValue(buildApprovedPeerRosterForNode(rec.node_uuid));
        res["peer_sync"] = syncRes;
        res["node"] = fleetNodeToJson(rec);
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res);
    }

    // Enroll one or all nodes
    if (req.path == "/api/fleet/enroll" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", jStr(p, "ip_address", "ALL"))).strip();
        string role = jStr(p, "fleet_role", "").strip();

        if (target.toUpper() == "ALL") {
            auto nodes = listFleetNodes();
            JSONValue[] enrolledResults;
            foreach (n; nodes) {
                enrolledResults ~= enrollFleetNode(n.node_uuid, n.fleet_role, false);
            }
            auto syncRes = syncAllFleetPeers();
            JSONValue r = parseJSON("{}");
            r["ok"] = JSONValue(true);
            r["results"] = JSONValue(enrolledResults);
            r["peer_sync"] = syncRes;
            r["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(r);
        } else {
            auto res = enrollFleetNode(target, role, true);
            res["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(res, jBool(res, "ok", false) ? 200 : 502);
        }
    }

    // Broadcast Approved WireGuard & Peer Mesh (POST /api/fleet/sync_peers)
    if (req.path == "/api/fleet/sync_peers" && req.method == "POST") {
        auto res = syncAllFleetPeers();
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res);
    }

    // Rotate Fleet Master Token & atomically re-enroll all online approved nodes using previous per-node HMAC fallback
    if (req.path == "/api/fleet/rotate_token" && req.method == "POST") {
        string previousMgrToken = getManagerToken();
        setManagerToken(generateHexToken(64));
        logAuditEvent("TRUST_MESH", "Trust Broker", "Rotated Fleet Master Token and re-enrolling online APPROVED nodes with new per-node HMAC tokens", "admin");

        auto nodes = listFleetNodes();
        JSONValue[] enrollResults;
        foreach (n; nodes) {
            if (n.online && n.approval_status.strip().toUpper() == "APPROVED" && n.authorized_peer) {
                string prevNodeHmac = deriveNodeManagerTokenForMaster(previousMgrToken, n.node_uuid);
                enrollResults ~= enrollFleetNode(n.node_uuid, n.fleet_role, false, prevNodeHmac);
            }
        }
        auto syncRes = syncAllFleetPeers();
        JSONValue r = parseJSON("{}");
        r["ok"] = JSONValue(true);
        r["enrolled"] = JSONValue(enrollResults);
        r["peer_sync"] = syncRes;
        r["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(r);
    }

    // Update Manager Settings (/api/settings/save and /api/settings/update — [CRIT-05], [MED-01])
    if ((req.path == "/api/settings/save" || req.path == "/api/settings/update") && req.method == "POST") {
        auto p = parseBodyJson(req);
        string newPass = ("admin_password" in p) ? jStr(p, "admin_password", "") : "";
        if (newPass.length > 0 && newPass.length < 10) {
            return HttpResponse.json(`{"ok":false,"error":"Administrator password must be at least 10 characters"}`, 400);
        }

        bool curReqLogin = getSetting("require_ui_login", "0") == "1";
        bool targetReqLogin = curReqLogin;
        if ("require_ui_login" in p) {
            if (p["require_ui_login"].type == JSONType.string) {
                string sv = p["require_ui_login"].str.strip().toLower();
                targetReqLogin = (sv == "1" || sv == "true" || sv == "yes");
            } else {
                targetReqLogin = jBool(p, "require_ui_login", false);
            }
        }

        string existingHash = getSetting("admin_password_hash", "");
        if (targetReqLogin && existingHash.length == 0 && newPass.length < 10) {
            return HttpResponse.json(`{"ok":false,"error":"Cannot enable require_ui_login without configuring an administrator password (>= 10 characters)"}`, 400);
        }

        if ("manager_url" in p) {
            setManagerUrl(jStr(p, "manager_url", getManagerUrl()).strip());
        }
        if ("forgejo_url" in p) {
            setForgejoUrl(jStr(p, "forgejo_url", getForgejoUrl()).strip());
        }
        if ("lan_subnet" in p) {
            setLanSubnet(jStr(p, "lan_subnet", getLanSubnet()).strip());
        }
        if ("wg_auto_host_prefix" in p) {
            setWgAutoHostPrefix(jStr(p, "wg_auto_host_prefix", getWgAutoHostPrefix()).strip());
        }
        if ("auto_sync_peers" in p) {
            setAutoSyncPeers(jBool(p, "auto_sync_peers", getAutoSyncPeers()));
        }
        if (newPass.length >= 10) {
            setSetting("admin_password_hash", hashAdminPasswordPbkdf2(newPass));
            setSetting("admin_password_salt", "");
            logAuditEvent("AUTH", "Control Plane", "Updated administrator password (PBKDF2-HMAC-SHA256, 100k rounds)", "admin");
        }
        if ("require_ui_login" in p) {
            setSetting("require_ui_login", targetReqLogin ? "1" : "0");
            logAuditEvent("AUTH", "Control Plane", format("Set require_ui_login = %s", targetReqLogin ? "1" : "0"), "admin");
        }

        auto fullSt = buildManagerFullState();
        // Ensure administrator stays authenticated immediately when enabling require_ui_login
        auto resp = HttpResponse.jsonVal(fullSt);
        if (!hasValidMgrSession(req)) {
            string sid;
            resp.extraHeaderName = "Set-Cookie";
            resp.extraHeaderVal = mintMgrSessionCookie(sid, isHttpsProxy);
        }
        return resp;
    }

    // Fetch post-mortem /dev/shm/mech_blackbox Flight Recorder entries from a node
    if (req.path == "/api/fleet/blackbox" && req.method == "GET") {
        string target = ("target" in req.queryParams) ? req.queryParams["target"].strip() : "";
        if (target.length == 0 && "node_uuid" in req.queryParams) target = req.queryParams["node_uuid"].strip();
        int limit = 60;
        if ("limit" in req.queryParams) {
            try { limit = to!int(req.queryParams["limit"]); } catch (Exception) { limit = 60; }
        }
        auto res = fetchNodeBlackbox(target, limit);
        return HttpResponse.jsonVal(res, jBool(res, "ok", false) ? 200 : 502);
    }

    // Commissioning Test Write for RW global
    if (req.path == "/api/fleet/rpc/gvl" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", jStr(p, "hostname")));
        string gkey = jStr(p, "key", jStr(p, "name"));
        string val = jStr(p, "value");
        auto res = brokerSetGlobal(target, gkey, val);
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res);
    }

    // Commissioning Test Call for RPC Function Block ([HIGH-03])
    if (req.path == "/api/fleet/rpc/call" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", jStr(p, "hostname")));
        string block = jStr(p, "block", jStr(p, "name"));
        string args = "";
        if ("args" in p && (p["args"].type == JSONType.object || p["args"].type == JSONType.array)) {
            args = p["args"].toString();
        } else if ("test_args" in p && (p["test_args"].type == JSONType.object || p["test_args"].type == JSONType.array)) {
            args = p["test_args"].toString();
        } else {
            args = jStr(p, "args", jStr(p, "test_args", ""));
        }
        auto res = brokerCallRpc(target, block, args);
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res);
    }

    // Pull Cartridge Snapshot from one node or ALL online nodes
    if (req.path == "/api/snapshots/pull" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", jStr(p, "node_uuid", "ALL")).strip();
        string tag = jStr(p, "tag", jStr(p, "snapshot_tag", "")).strip();
        string notes = jStr(p, "notes", "").strip();

        if (target.toUpper() == "ALL") {
            auto nodes = listFleetNodes();
            JSONValue[] pulled;
            foreach (n; nodes) {
                if (!n.online) continue;
                string nodeTag = tag.length > 0 ? (tag ~ "-" ~ n.hostname.toLower()) : "";
                pulled ~= pullNodeSnapshot(n.node_uuid, nodeTag, notes);
            }
            JSONValue r = parseJSON("{}");
            r["ok"] = JSONValue(true);
            r["pulled"] = JSONValue(pulled);
            r["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(r);
        } else {
            auto r = pullNodeSnapshot(target, tag, notes);
            r["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(r, jBool(r, "ok", false) ? 200 : 502);
        }
    }

    // Get/Download full snapshot JSON by id (/api/snapshots/get and /api/vault/export — [HIGH-09], [MED-07])
    if ((req.path == "/api/snapshots/get" || req.path == "/api/vault/export") && req.method == "GET") {
        long id = 0;
        if ("id" in req.queryParams) {
            try { id = to!long(req.queryParams["id"]); } catch (Exception) {}
        }
        JSONValue meta;
        string payload;
        if (!getSnapshotById(id, meta, payload)) {
            return HttpResponse.json(`{"ok":false,"error":"Snapshot not found"}`, 404);
        }
        bool asAttachment = (req.path == "/api/vault/export") || ("download" in req.queryParams && req.queryParams["download"] == "1");
        if (asAttachment) {
            string safePayload = payload;
            try {
                safePayload = redactSnapshotSecrets(parseJSON(payload)).toString();
            } catch (Exception) {}
            string safeFname = sanitizeAttachmentFilename(format("snapshot_%d_%s.json", id, jStr(meta, "snapshot_tag", "cartridge")));
            HttpResponse dl = HttpResponse.json(safePayload, 200);
            dl.extraHeaderName = "Content-Disposition";
            dl.extraHeaderVal = format(`attachment; filename="%s"`, safeFname);
            return dl;
        }
        JSONValue r = parseJSON("{}");
        r["ok"] = JSONValue(true);
        r["meta"] = meta;
        try {
            r["payload"] = redactSnapshotSecrets(parseJSON(payload));
        } catch (Exception) {
            r["payload_raw"] = JSONValue(payload);
        }
        return HttpResponse.jsonVal(r);
    }

    // Delete snapshot
    if (req.path == "/api/snapshots/delete" && req.method == "POST") {
        auto p = parseBodyJson(req);
        long id = jLong(p, "id", 0);
        deleteSnapshotById(id);
        logAuditEvent("SNAPSHOT", "Vault", format("Deleted snapshot #%d from vault", id), "admin");
        return HttpResponse.jsonVal(buildManagerFullState());
    }

    // Visual Diff between two snapshots (or between a snapshot and a live node)
    if (req.path == "/api/snapshots/diff" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string leftSpec = jStr(p, "left", jStr(p, "left_id"));
        string rightSpec = jStr(p, "right", jStr(p, "right_id"));

        JSONValue snapA, snapB, metaA, metaB;
        string errA, errB;
        if (!loadSnapshotOrLiveForDiff(leftSpec, snapA, metaA, errA)) {
            return HttpResponse.jsonVal(parseJSON(format(`{"ok":false,"error":%s}`, JSONValue(errA).toString())), 400);
        }
        if (!loadSnapshotOrLiveForDiff(rightSpec, snapB, metaB, errB)) {
            return HttpResponse.jsonVal(parseJSON(format(`{"ok":false,"error":%s}`, JSONValue(errB).toString())), 400);
        }

        auto diffRes = computeCartridgeDiff(snapA, snapB, metaA, metaB);
        return HttpResponse.jsonVal(diffRes);
    }

    // Deploy / Rollback snapshot to target node(s)
    if (req.path == "/api/snapshots/deploy" && req.method == "POST") {
        auto p = parseBodyJson(req);
        long snapId = jLong(p, "snapshot_id", jLong(p, "id", 0));
        bool autoBackup = jBool(p, "auto_backup", true);
        string[] targets;

        if ("targets" in p && p["targets"].type == JSONType.array) {
            foreach (t; p["targets"].array) {
                if (t.type == JSONType.string && t.str.strip().length > 0) {
                    targets ~= t.str.strip();
                }
            }
        } else {
            string singleTarget = jStr(p, "target", "").strip();
            if (singleTarget.length > 0) targets ~= singleTarget;
        }

        if (targets.length == 0) {
            return HttpResponse.json(`{"ok":false,"error":"At least one target node is required"}`, 400);
        }

        auto res = deploySnapshotToTargets(snapId, targets, autoBackup);
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res, jBool(res, "ok", false) ? 200 : 502);
    }

    // Check Fleet Git Alignment against Forgejo origin/main (POST-only state mutation — [MED-02])
    if (req.path == "/api/ota/check") {
        if (req.method != "POST") {
            return HttpResponse.json(`{"ok":false,"error":"Method Not Allowed: /api/ota/check requires POST"}`, 405);
        }
        auto res = checkFleetGitAlignment();
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res);
    }

    // Trigger Single-Node or Rolling Fleet-Wide OTA Rebuild
    if (req.path == "/api/ota/trigger" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string target = jStr(p, "target", "ALL").strip();

        if (target.toUpper() == "ALL") {
            auto nodes = listFleetNodes();
            JSONValue[] results;
            bool allPass = true;
            foreach (n; nodes) {
                if (!n.online) continue;
                auto nr = triggerNodeOta(n.node_uuid);
                if (!jBool(nr, "ok", false)) allPass = false;
                results ~= nr;
            }
            JSONValue r = parseJSON("{}");
            r["ok"] = JSONValue(allPass);
            r["rolling"] = JSONValue(true);
            r["results"] = JSONValue(results);
            r["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(r);
        } else {
            auto nr = triggerNodeOta(target);
            nr["state"] = buildManagerFullState();
            return HttpResponse.jsonVal(nr, jBool(nr, "ok", false) ? 200 : 502);
        }
    }

    // Fleet Debian APT Direction & Upgrade (enroll | status | upgrade via mech-fleet-apt)
    if (req.path == "/api/fleet/apt" && req.method == "POST") {
        auto p = parseBodyJson(req);
        string act      = jStr(p, "action", "status").strip();
        string target   = jStr(p, "target", "").strip();
        string pkgs     = jStr(p, "packages", "").strip();
        string sshUser  = jStr(p, "ssh_user", "").strip();
        string suite    = jStr(p, "suite", "").strip();
        bool   dryRun   = jBool(p, "dry_run", false);

        auto res = runFleetAptAction(act, target, pkgs, sshUser, suite, dryRun);
        res["state"] = buildManagerFullState();
        return HttpResponse.jsonVal(res, jBool(res, "ok", false) ? 200 : 502);
    }

    return HttpResponse.json(`{"ok":false,"error":"Not found"}`, 404);
}

private void safeCloseClient(Socket s) nothrow {
    if (s is null) return;
    try {
        s.shutdown(SocketShutdown.BOTH);
    } catch (Exception) {}
    try {
        s.close();
    } catch (Exception) {}
}

private void sendQuickJsonStatus(Socket s, int status, string errMsg) nothrow {
    if (s is null) return;
    try {
        string bodyStr = `{"ok":false,"error":"` ~ errMsg ~ `"}`;
        string wire = format(
            "HTTP/1.1 %d %s\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
            status, statusReason(status), bodyStr.length, bodyStr
        );
        size_t sent = 0;
        while (sent < wire.length) {
            ptrdiff_t n = s.send(cast(const(void)[])wire[sent .. $], cast(SocketFlags)LINUX_MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            sent += cast(size_t)n;
        }
    } catch (Exception) {}
}

private void handleClientConnection(Socket clientSock) {
    scope(exit) safeCloseClient(clientSock);

    try {
        setSocketCloexec(clientSock);
        MonoTime reqStart = MonoTime.currTime;
        enum long REQ_DEADLINE_MS = 15_000;

        clientSock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(5000));
        clientSock.setOption(SocketOptionLevel.SOCKET, SocketOption.SNDTIMEO, dur!"msecs"(10000));

        string clientIp = "127.0.0.1";
        try {
            auto rem = cast(InternetAddress)clientSock.remoteAddress();
            if (rem !is null) clientIp = rem.toAddrString();
        } catch (Exception) {}

        auto buf = appender!(char[])();
        char[8192] tmp;
        ptrdiff_t hdrEnd = -1;
        size_t contentLength = 0;
        bool parsedHeaders = false;

        while (true) {
            long elapsedMs = (MonoTime.currTime - reqStart).total!"msecs";
            if (elapsedMs >= REQ_DEADLINE_MS) {
                return;
            }
            long remMs = max(200L, min(5000L, REQ_DEADLINE_MS - elapsedMs));
            clientSock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(remMs));

            ptrdiff_t n = clientSock.receive(tmp[]);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            buf.put(tmp[0 .. cast(size_t)n]);

            if (!parsedHeaders) {
                string cur = cast(string)buf.data;
                hdrEnd = cur.indexOf("\r\n\r\n");
                if (hdrEnd < 0) {
                    if (buf.data.length > MAX_HTTP_HEADER_BYTES) {
                        sendQuickJsonStatus(clientSock, 431, "Request headers exceed 32 KB limit");
                        return;
                    }
                } else {
                    if (cast(size_t)hdrEnd > MAX_HTTP_HEADER_BYTES) {
                        sendQuickJsonStatus(clientSock, 431, "Request headers exceed 32 KB limit");
                        return;
                    }
                    parsedHeaders = true;
                    string hdrBlock = cur[0 .. hdrEnd];
                    foreach (line; hdrBlock.split("\r\n")) {
                        auto cl = line.indexOf(":");
                        if (cl > 0) {
                            string k = line[0 .. cl].strip().toLower();
                            string v = line[cl + 1 .. $].strip();
                            if (k == "content-length") {
                                long parsedLen = 0;
                                try {
                                    parsedLen = to!long(v);
                                } catch (Exception) {
                                    sendQuickJsonStatus(clientSock, 400, "Malformed Content-Length header");
                                    return;
                                }
                                if (parsedLen < 0 || cast(size_t)parsedLen > MAX_HTTP_BODY_BYTES) {
                                    sendQuickJsonStatus(clientSock, 413, "Payload exceeds 16 MB limit");
                                    return;
                                }
                                contentLength = cast(size_t)parsedLen;
                            }
                        }
                    }
                }
            }

            if (parsedHeaders) {
                size_t totalNeeded = cast(size_t)hdrEnd + 4 + contentLength;
                if (buf.data.length > MAX_HTTP_HEADER_BYTES + 4 + MAX_HTTP_BODY_BYTES) {
                    sendQuickJsonStatus(clientSock, 413, "Payload exceeds 16 MB limit");
                    return;
                }
                if (buf.data.length >= totalNeeded) break;
            }
        }

        string rawReq = cast(string)buf.data;
        if (rawReq.length == 0 || hdrEnd < 0) return;

        string hdrPart = rawReq[0 .. hdrEnd];
        string bodyPart = rawReq[hdrEnd + 4 .. $];
        if (bodyPart.length < contentLength) {
            sendQuickJsonStatus(clientSock, 400, "Incomplete HTTP request body");
            return;
        }
        if (bodyPart.length > contentLength) {
            bodyPart = bodyPart[0 .. contentLength];
        }

        auto lines = hdrPart.split("\r\n");
        if (lines.length == 0) return;
        auto reqLineParts = lines[0].split(" ");
        if (reqLineParts.length < 2) return;

        HttpRequest req;
        req.method = reqLineParts[0].strip().toUpper();
        string fullUri = reqLineParts[1].strip();
        req.clientIp = clientIp;
        req.bodyStr = bodyPart;

        auto qIdx = fullUri.indexOf("?");
        if (qIdx >= 0) {
            req.path = fullUri[0 .. qIdx];
            req.queryString = fullUri[qIdx + 1 .. $];
            foreach (kv; req.queryString.split("&")) {
                auto eq = kv.indexOf("=");
                if (eq > 0) {
                    try {
                        req.queryParams[decodeComponent(kv[0 .. eq])] = decodeComponent(kv[eq + 1 .. $]);
                    } catch (Exception) {
                        req.queryParams[kv[0 .. eq]] = kv[eq + 1 .. $];
                    }
                }
            }
        } else {
            req.path = fullUri;
        }

        foreach (line; lines[1 .. $]) {
            auto cl = line.indexOf(":");
            if (cl > 0) {
                req.headers[line[0 .. cl].strip().toLower()] = line[cl + 1 .. $].strip();
            }
        }

        // Strict Host header allowlist check to block DNS rebinding ([CRIT-04])
        if (!isAllowedHostHeader(req)) {
            sendQuickJsonStatus(clientSock, 403, "Forbidden: Disallowed Host header (DNS rebinding protection)");
            return;
        }

        HttpResponse resp;
        if (req.method == "OPTIONS") {
            resp = HttpResponse(204, "text/plain", "");
        } else {
            try {
                resp = routeHttpRequest(req);
            } catch (Exception e) {
                JSONValue err = parseJSON("{}");
                err["ok"] = JSONValue(false);
                err["error"] = JSONValue("Server exception: " ~ e.msg);
                resp = HttpResponse.jsonVal(err, 500);
            }
        }

        auto outBuf = appender!string();
        outBuf.put(format("HTTP/1.1 %d %s\r\n", resp.status, statusReason(resp.status)));
        outBuf.put(format("Content-Type: %s\r\n", resp.contentType));
        outBuf.put(format("Content-Length: %d\r\n", resp.bodyStr.length));
        outBuf.put("X-Frame-Options: SAMEORIGIN\r\n");
        outBuf.put("X-Content-Type-Options: nosniff\r\n");
        outBuf.put("Cache-Control: no-store, no-cache, must-revalidate\r\n");
        if (resp.extraHeaderName.length > 0) {
            outBuf.put(format("%s: %s\r\n", resp.extraHeaderName, resp.extraHeaderVal));
        }
        outBuf.put("Connection: close\r\n\r\n");
        outBuf.put(resp.bodyStr);

        string wire = outBuf.data;
        size_t sent = 0;
        while (sent < wire.length) {
            ptrdiff_t n = clientSock.send(cast(const(void)[])wire[sent .. $], cast(SocketFlags)LINUX_MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            sent += cast(size_t)n;
        }
    } catch (Exception e) {
        stderr.writefln("[HTTP CONN ERROR] %s", e.msg);
        stderr.flush();
    }
}

// Bounded 64-worker socket pool ([HIGH-02])
private __gshared Mutex g_http_pool_mutex;
private __gshared Condition g_http_pool_cond;
private __gshared Socket[] g_http_accept_queue;

private void httpWorkerLoop() {
    while (true) {
        Socket client = null;
        try {
            synchronized (g_http_pool_mutex) {
                while (g_http_accept_queue.length == 0) {
                    g_http_pool_cond.wait();
                }
                client = g_http_accept_queue[0];
                g_http_accept_queue = g_http_accept_queue[1 .. $];
            }
            if (client !is null) {
                handleClientConnection(client);
            }
        } catch (Exception e) {
            stderr.writefln("[HTTP WORKER ERROR] %s", e.msg);
            stderr.flush();
            if (client !is null) safeCloseClient(client);
        }
    }
}

void startHttpServer(ushort port = 12010) {
    initAllowedHosts();
    g_http_pool_mutex = new Mutex();
    g_http_pool_cond = new Condition(g_http_pool_mutex);

    foreach (i; 0 .. HTTP_WORKER_POOL_SIZE) {
        auto worker = new Thread(&httpWorkerLoop);
        worker.isDaemon = true;
        worker.start();
    }

    auto listener = new TcpSocket(AddressFamily.INET);
    setSocketCloexec(listener);
    listener.setOption(SocketOptionLevel.SOCKET, SocketOption.REUSEADDR, true);
    listener.bind(new InternetAddress("0.0.0.0", port));
    listener.listen(128);

    while (true) {
        try {
            Socket client = listener.accept();
            setSocketCloexec(client);
            bool queued = false;
            synchronized (g_http_pool_mutex) {
                if (g_http_accept_queue.length < HTTP_ACCEPT_QUEUE_CAP) {
                    g_http_accept_queue ~= client;
                    queued = true;
                    g_http_pool_cond.notify();
                }
            }
            if (!queued) {
                sendQuickJsonStatus(client, 503, "Server busy: worker queue full");
                safeCloseClient(client);
            }
        } catch (Exception e) {
            stderr.writefln("[HTTP ACCEPT ERROR] %s", e.msg);
            stderr.flush();
            Thread.sleep(dur!"msecs"(20));
        }
    }
}
