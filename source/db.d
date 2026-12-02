module db;

import core.sync.mutex : Mutex;
import core.sys.posix.sys.stat : chmod;
import core.time : MonoTime;
import std.algorithm : sort, canFind, min, max;
import std.array : join, split;
import std.base64 : Base64;
import std.conv : to, octal;
import std.datetime : Clock;
import std.digest.hmac : HMAC;
import std.digest.sha : SHA256, sha256Of, toHexString;
import std.file : exists, thisExePath, readText;
import std.format : format;
import std.json;
import std.path : dirName, buildPath;
import std.process : environment;
import std.stdio : File;
import std.string : strip, toLower, toUpper, toStringz, fromStringz, indexOf, lastIndexOf, replace, startsWith, endsWith;
import core.sys.posix.netinet.in_ : sockaddr_in, AF_INET;
import core.sys.posix.sys.socket : sockaddr;
import core.sys.posix.arpa.inet : inet_ntop;

extern(C) nothrow @nogc {
    private struct ifaddrs {
        ifaddrs* ifa_next;
        char* ifa_name;
        uint ifa_flags;
        sockaddr* ifa_addr;
        sockaddr* ifa_netmask;
        void* ifa_ifu;
        void* ifa_data;
    }
    private int getifaddrs(ifaddrs** ifap);
    private void freeifaddrs(ifaddrs* ifa);
}

enum string MECH_MANAGER_VERSION      = "1.2.1";
enum string DEFAULT_MANAGER_CONF_PATH = "/etc/mech/manager.conf";

__gshared string g_exec_root_override = "";
__gshared string g_forgejo_apt_url    = "https://apt.example.invalid/mech/debian";
__gshared string g_apt_suite          = "trixie";

string managerRootDir() nothrow {
    if (g_exec_root_override.length > 0) return g_exec_root_override;
    try {
        string envRoot = environment.get("MECH_MANAGER_EXEC_ROOT", "").strip();
        if (envRoot.length > 0 && exists(envRoot)) return envRoot;
    } catch (Exception) {}
    try {
        return dirName(thisExePath());
    } catch (Exception) {
        return ".";
    }
}

bool parseManagerConfigFile(string confPath, ref ushort portOut, ref string dbPathOut) nothrow {
    try {
        if (confPath.length == 0 || !exists(confPath)) return false;
        string raw = readText(confPath);
        foreach (line; raw.split("\n")) {
            string s = line.strip();
            if (s.length == 0 || s[0] == '#' || s[0] == ';') continue;
            auto eq = s.indexOf("=");
            if (eq <= 0) continue;
            string k = s[0 .. eq].strip().toLower();
            string v = s[eq + 1 .. $].strip();
            if (v.length >= 2 && ((v[0] == '"' && v[$ - 1] == '"') || (v[0] == '\'' && v[$ - 1] == '\''))) {
                v = v[1 .. $ - 1].strip();
            }
            if (v.length == 0) continue;
            switch (k) {
                case "mech_manager_exec_root":
                case "exec_root":
                    g_exec_root_override = v;
                    break;
                case "mech_manager_db":
                case "db_path":
                case "database":
                    dbPathOut = v;
                    break;
                case "mech_manager_port":
                case "port":
                    try { portOut = to!ushort(v); } catch (Exception) {}
                    break;
                case "forgejo_apt_url":
                case "apt_url":
                    g_forgejo_apt_url = v;
                    break;
                case "mech_apt_suite":
                case "apt_suite":
                    g_apt_suite = v;
                    break;
                default:
                    break;
            }
        }
        return true;
    } catch (Throwable) {
        return false;
    }
}

// Dynamically detect the host's primary active LAN /24 prefix (e.g. "A.B.C.") from /proc/net/route + getifaddrs
string detectHostPrimaryLanPrefix24() nothrow {
    string defaultDev = "";
    try {
        if (exists("/proc/net/route")) {
            foreach (line; readText("/proc/net/route").split("\n")) {
                auto cols = line.strip().split();
                if (cols.length >= 2 && cols[1] == "00000000") {
                    string ifn = cols[0].strip();
                    if (ifn != "lo" && ifn != "mech0" && !ifn.startsWith("wg") &&
                        !ifn.startsWith("docker") && !ifn.startsWith("br-") && !ifn.startsWith("virbr")) {
                        defaultDev = ifn;
                        break;
                    }
                }
            }
        }
    } catch (Exception) {}

    string fallbackPrefix = "";
    ifaddrs* ifap = null;
    if (getifaddrs(&ifap) == 0 && ifap !is null) {
        scope(exit) freeifaddrs(ifap);
        for (ifaddrs* cur = ifap; cur !is null; cur = cur.ifa_next) {
            if (cur.ifa_name is null || cur.ifa_addr is null) continue;
            if (cur.ifa_addr.sa_family != AF_INET) continue;
            string ifn = fromStringz(cur.ifa_name).idup;
            if (ifn == "lo" || ifn == "mech0" || ifn.startsWith("wg") ||
                ifn.startsWith("docker") || ifn.startsWith("br-") || ifn.startsWith("virbr")) {
                continue;
            }
            auto sin = cast(sockaddr_in*)cur.ifa_addr;
            char[32] ipBuf = 0;
            if (inet_ntop(AF_INET, &sin.sin_addr, ipBuf.ptr, cast(uint)ipBuf.length) is null) continue;
            string ipStr = fromStringz(ipBuf.ptr).idup;
            if (ipStr.startsWith("127.") || ipStr.startsWith("169.254.") || ipStr.startsWith("10.77.0.")) continue;
            ptrdiff_t lastDot = -1;
            foreach (idx, char c; ipStr) {
                if (c == '.') lastDot = cast(ptrdiff_t)idx;
            }
            if (lastDot > 0) {
                string pfx = ipStr[0 .. lastDot + 1];
                if (defaultDev.length > 0 && ifn == defaultDev) {
                    return pfx;
                }
                if (fallbackPrefix.length == 0) {
                    fallbackPrefix = pfx;
                }
            }
        }
    }
    if (fallbackPrefix.length > 0) return fallbackPrefix;
    return "10.0.0.";
}

extern(C) {
    struct sqlite3;
    struct sqlite3_stmt;

    alias sqlite3_destructor_type = void function(void*);
    enum sqlite3_destructor_type SQLITE_TRANSIENT = cast(sqlite3_destructor_type)(-1);

    enum int SQLITE_OK = 0;
    enum int SQLITE_ROW = 100;
    enum int SQLITE_DONE = 101;
    enum int SQLITE_OPEN_READWRITE = 0x00000002;
    enum int SQLITE_OPEN_CREATE    = 0x00000004;
    enum int SQLITE_OPEN_FULLMUTEX = 0x00010000;

    int sqlite3_open_v2(const(char)* filename, sqlite3** ppDb, int flags, const(char)* zVfs);
    int sqlite3_close(sqlite3* db);
    int sqlite3_exec(sqlite3* db, const(char)* sql, void* callback, void* arg, char** errmsg);
    void sqlite3_free(void* ptr);
    int sqlite3_busy_timeout(sqlite3* db, int ms);
    const(char)* sqlite3_errmsg(sqlite3* db);
    long sqlite3_last_insert_rowid(sqlite3* db);

    int sqlite3_prepare_v2(sqlite3* db, const(char)* zSql, int nByte, sqlite3_stmt** ppStmt, const(char)** pzTail);
    int sqlite3_step(sqlite3_stmt* pStmt);
    int sqlite3_finalize(sqlite3_stmt* pStmt);

    int sqlite3_bind_text(sqlite3_stmt* pStmt, int idx, const(char)* val, int nByte, sqlite3_destructor_type dtor);
    int sqlite3_bind_int(sqlite3_stmt* pStmt, int idx, int val);
    int sqlite3_bind_int64(sqlite3_stmt* pStmt, int idx, long val);
    int sqlite3_bind_double(sqlite3_stmt* pStmt, int idx, double val);

    const(char)* sqlite3_column_text(sqlite3_stmt* pStmt, int iCol);
    int sqlite3_column_int(sqlite3_stmt* pStmt, int iCol);
    long sqlite3_column_int64(sqlite3_stmt* pStmt, int iCol);
    double sqlite3_column_double(sqlite3_stmt* pStmt, int iCol);
}

__gshared sqlite3* g_db = null;
__gshared Mutex g_db_mutex;
__gshared string g_db_path = "mech_manager.db";

__gshared string g_manager_uuid = "";
__gshared string g_manager_token = "";
__gshared string g_manager_url = "http://127.0.0.1:12010";
__gshared string g_forgejo_url = "";
__gshared string g_lan_subnet = "";
__gshared string g_wg_subnet = "10.77.0.0/24";
__gshared string g_wg_auto_host_prefix = "edge";
__gshared bool g_auto_sync_peers = true;

string getManagerUuid() {
    synchronized (g_db_mutex) { return g_manager_uuid; }
}
string getManagerToken() {
    synchronized (g_db_mutex) { return g_manager_token; }
}
void setManagerToken(string val) {
    synchronized (g_db_mutex) { g_manager_token = val; }
    setSetting("manager_token", val);
}
string getManagerUrl() {
    synchronized (g_db_mutex) { return g_manager_url; }
}
void setManagerUrl(string val) {
    synchronized (g_db_mutex) { g_manager_url = val; }
    setSetting("manager_url", val);
}
string getForgejoUrl() {
    synchronized (g_db_mutex) { return g_forgejo_url; }
}
void setForgejoUrl(string val) {
    synchronized (g_db_mutex) { g_forgejo_url = val; }
    setSetting("forgejo_url", val);
}
string getLanSubnet() {
    synchronized (g_db_mutex) { return g_lan_subnet; }
}
void setLanSubnet(string val) {
    synchronized (g_db_mutex) { g_lan_subnet = val; }
    setSetting("lan_subnet", val);
}
string getWgSubnet() {
    synchronized (g_db_mutex) { return g_wg_subnet; }
}
string getWgAutoHostPrefix() {
    synchronized (g_db_mutex) { return g_wg_auto_host_prefix; }
}
void setWgAutoHostPrefix(string val) {
    string clean = val.strip().toLower();
    synchronized (g_db_mutex) { g_wg_auto_host_prefix = clean; }
    setSetting("wg_auto_host_prefix", clean);
}
bool getAutoSyncPeers() {
    synchronized (g_db_mutex) { return g_auto_sync_peers; }
}
void setAutoSyncPeers(bool val) {
    synchronized (g_db_mutex) { g_auto_sync_peers = val; }
    setSetting("auto_sync_peers", val ? "1" : "0");
}

void enforceStrictDbPermissions(string dbFilePath) {
    try {
        if (exists(dbFilePath)) chmod(dbFilePath.toStringz(), octal!600);
        string walPath = dbFilePath ~ "-wal";
        if (exists(walPath)) chmod(walPath.toStringz(), octal!600);
        string shmPath = dbFilePath ~ "-shm";
        if (exists(shmPath)) chmod(shmPath.toStringz(), octal!600);
    } catch (Exception) {}
}

struct FleetNodeRecord {
    string node_uuid;
    string hostname;
    string ip_address;
    int port = 12000;
    int hmi_port = 12001;
    string fleet_role = "edge_node";
    string hal_profile = "NONE";
    string local_api_token = "";
    string git_commit = "";
    string git_branch = "main";
    string git_remote = "";
    long git_behind = 0;
    string cartridge_sha256 = "";
    bool plc_running = false;
    long loop_ticks = 0;
    long scan_time_us = 0;
    long blocks_count = 0;
    long globals_count = 0;
    long devices_count = 0;
    double uptime_sec = 0.0;
    bool enrolled = false;
    bool authorized_peer = true;
    bool online = false;
    long last_seen_ts = 0;
    string last_seen_str = "";
    double latency_ms = 0.0;
    string exposed_globals_json = "[]";
    string rpc_blocks_json = "[]";
    string devices_json = "[]";
    string notes = "";
    // WireGuard (mech0) & NIC role fields
    string wg_ip = "";
    int wg_listen_port = 51820;
    string wg_public_key = "";
    string encryption_mode = "ENABLED";   // ENABLED | BENCH_BYPASS
    string approval_status = "APPROVED";  // APPROVED | REVOKED
    string nics_json = "[]";
    string nic_roles_json = "{}";
    string topology_links_json = "[]";
}

string nowIsoStr() {
    try {
        auto st = Clock.currTime();
        return format("%04d-%02d-%02d %02d:%02d:%02d",
            st.year, cast(int)st.month, st.day, st.hour, st.minute, st.second);
    } catch (Exception) {
        return "2026-11-09 15:30:00";
    }
}

long nowUnixSec() {
    try {
        return Clock.currTime().toUnixTime();
    } catch (Exception) {
        return 0;
    }
}

ulong monoMs() nothrow {
    try {
        return cast(ulong)((MonoTime.currTime() - MonoTime.zero).total!"msecs");
    } catch (Exception) {
        return 0;
    }
}

ulong monoSec() nothrow {
    return monoMs() / 1000;
}

bool constantTimeEquals(string a, string b) nothrow @nogc {
    if (a.length == 0 || a.length != b.length) return false;
    ubyte diff = 0;
    for (size_t i = 0; i < a.length; i++) {
        diff |= cast(ubyte)(a[i] ^ b[i]);
    }
    return diff == 0;
}

string pbkdf2HmacSha256Hex(string password, const(ubyte)[] saltBytes, uint iterations = 100_000) {
    immutable string hex = "0123456789abcdef";
    const(ubyte)[] keyBytes = cast(const(ubyte)[])password;

    ubyte[4] blockIdx = [0, 0, 0, 1];
    ubyte[] msg1 = new ubyte[](saltBytes.length + 4);
    msg1[0 .. saltBytes.length] = saltBytes[];
    msg1[saltBytes.length .. $] = blockIdx[];

    auto hmac1 = HMAC!SHA256(keyBytes);
    hmac1.put(msg1);
    ubyte[32] u = hmac1.finish();
    ubyte[32] t = u;

    for (uint iter = 1; iter < iterations; iter++) {
        auto h = HMAC!SHA256(keyBytes);
        h.put(u[]);
        u = h.finish();
        for (size_t k = 0; k < 32; k++) {
            t[k] ^= u[k];
        }
    }

    char[] outHex = new char[](64);
    for (size_t i = 0; i < 32; i++) {
        outHex[i * 2]     = hex[t[i] >> 4];
        outHex[i * 2 + 1] = hex[t[i] & 0x0F];
    }
    return cast(string)outHex;
}

private ubyte[] decodeHexBytes(string hexStr) {
    string s = hexStr.strip().toLower();
    if (s.length == 0 || (s.length % 2) != 0) return cast(ubyte[])s.dup;
    ubyte[] outB = new ubyte[](s.length / 2);
    for (size_t i = 0; i < outB.length; i++) {
        try {
            outB[i] = to!ubyte(s[i * 2 .. i * 2 + 2], 16);
        } catch (Exception) {
            return cast(ubyte[])hexStr.dup;
        }
    }
    return outB;
}

string hashAdminPasswordPbkdf2(string password, out string saltHexOut) {
    saltHexOut = generateHexToken(32); // 16 bytes CSPRNG salt
    ubyte[] saltBytes = decodeHexBytes(saltHexOut);
    string dkHex = pbkdf2HmacSha256Hex(password, saltBytes, 100_000);
    return format("pbkdf2_sha256$100000$%s$%s", saltHexOut, dkHex);
}

string hashAdminPasswordPbkdf2(string password) {
    string saltHex;
    return hashAdminPasswordPbkdf2(password, saltHex);
}

bool verifyAdminPassword(string password, string storedHash, string legacySalt, out bool needsUpgrade) {
    needsUpgrade = false;
    string h = storedHash.strip();
    if (h.length == 0 || password.length == 0) return false;

    if (h.startsWith("pbkdf2_sha256$")) {
        auto parts = h.split("$");
        if (parts.length != 4) return false;
        uint iters = 100_000;
        try { iters = to!uint(parts[1]); } catch (Exception) { return false; }
        if (iters < 10_000 || iters > 2_000_000) return false;
        ubyte[] saltBytes = decodeHexBytes(parts[2]);
        string actualDk = pbkdf2HmacSha256Hex(password, saltBytes, iters);
        return constantTimeEquals(actualDk, parts[3].toLower());
    }

    // Legacy salted SHA-256 migration path (constant-time verified, upgraded on login)
    if (h.length == 64 && legacySalt.length > 0) {
        auto digest = sha256Of(cast(const(ubyte)[])(legacySalt ~ ":" ~ password));
        string actual = toHexString(digest).idup.toLower();
        if (constantTimeEquals(actual, h.toLower())) {
            needsUpgrade = true;
            return true;
        }
    }
    return false;
}

string generateHexToken(size_t numChars = 64) {
    immutable string hex = "0123456789abcdef";
    size_t numBytes = (numChars + 1) / 2;
    ubyte[] raw = new ubyte[numBytes];
    auto f = File("/dev/urandom", "rb");
    auto slice = f.rawRead(raw);
    f.close();
    if (slice.length != numBytes) {
        throw new Exception("CSPRNG read from /dev/urandom failed");
    }
    char[] buf = new char[numChars];
    for (size_t i = 0; i < numChars; i++) {
        ubyte b = raw[i / 2];
        ubyte nibble = (i % 2 == 0) ? (b >> 4) : (b & 0x0F);
        buf[i] = hex[nibble];
    }
    return cast(string)buf;
}

// Derive an isolated per-node token HMAC-SHA256(masterToken, "mech-mgr-node-v1:" ~ nodeUuid)
// so compromising a field node never exposes the master control-plane token ([HIGH-05]).
string deriveNodeManagerTokenForMaster(string masterTok, string nodeUuid) {
    string m = masterTok.strip();
    string u = nodeUuid.strip();
    if (m.length < 16 || u.length == 0) return "";
    immutable string hex = "0123456789abcdef";
    auto hm = HMAC!SHA256(cast(const(ubyte)[])m);
    hm.put(cast(const(ubyte)[])("mech-mgr-node-v1:" ~ u));
    ubyte[32] digest = hm.finish();
    char[] outHex = new char[](64);
    for (size_t i = 0; i < 32; i++) {
        outHex[i * 2]     = hex[digest[i] >> 4];
        outHex[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    return cast(string)outHex;
}

string deriveNodeManagerToken(string nodeUuid) {
    return deriveNodeManagerTokenForMaster(getManagerToken(), nodeUuid);
}

bool isValidIpv4(string ip, bool allowLoopback = false) {
    string s = ip.strip();
    if (s.length < 7 || s.length > 15) return false;
    auto parts = s.split(".");
    if (parts.length != 4) return false;
    int[4] oct;
    foreach (idx, part; parts) {
        if (part.length == 0 || part.length > 3) return false;
        if (part.length > 1 && part[0] == '0') return false;
        foreach (char c; part) {
            if (c < '0' || c > '9') return false;
        }
        try {
            int v = to!int(part);
            if (v < 0 || v > 255) return false;
            oct[idx] = v;
        } catch (Exception) {
            return false;
        }
    }
    if (oct[0] == 0 || oct[0] >= 224) return false;
    if (!allowLoopback && oct[0] == 127) return false;
    return true;
}

bool isValidWgIp(string ip) {
    if (!isValidIpv4(ip, false)) return false;
    auto parts = ip.strip().split(".");
    if (parts.length != 4) return false;
    if (parts[0] != "10" || parts[1] != "77" || parts[2] != "0") return false;
    try {
        int hostOct = to!int(parts[3]);
        return hostOct >= 1 && hostOct <= 254;
    } catch (Exception) {
        return false;
    }
}

bool isValidWgPublicKey(string pubKey) {
    string k = pubKey.strip();
    if (k.length != 44 || k[43] != '=') return false;
    foreach (idx, char c; k) {
        bool okChar = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '+' || c == '/' || (idx == 43 && c == '=');
        if (!okChar) return false;
    }
    try {
        ubyte[] decoded = Base64.decode(k);
        if (decoded.length != 32) return false;
        ubyte nonZero = 0;
        foreach (b; decoded) nonZero |= b;
        return nonZero != 0;
    } catch (Exception) {
        return false;
    }
}

bool isValidPort(long p) pure nothrow @safe @nogc {
    return p >= 1 && p <= 65535;
}

bool isValidFleetRole(string r) {
    string s = r.strip().toLower();
    return s == "server_node" || s == "plc_controller" || s == "hmi_deck" ||
           s == "edge_node" || s == "gateway_node" || s == "compute_node" || s == "sensor_node";
}

bool isValidEncryptionMode(string m) {
    string s = m.strip().toUpper();
    return s == "ENABLED" || s == "BENCH_BYPASS";
}

bool isValidApprovalStatus(string s) {
    string u = s.strip().toUpper();
    return u == "APPROVED" || u == "REVOKED" || u == "PENDING";
}

bool isValidNicPortRole(string r) {
    string u = r.strip().toUpper();
    return u == "MESH_CARRIER" || u == "FIELD_IO_RAW" || u == "UPSTREAM_WAN";
}

bool isValidNicName(string name) {
    string s = name.strip();
    if (s.length == 0 || s.length > 32 || s == "." || s == "..") return false;
    foreach (char c; s) {
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

private bool isLegacySyntheticWgPubKey(string seedStr, string pubKey) {
    if (pubKey.strip().length == 0) return false;
    auto digest = sha256Of(cast(const(ubyte)[])("mech0-wg-pubkey:" ~ seedStr));
    ubyte[32] raw = digest;
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
    return pubKey.strip() == Base64.encode(raw[]).idup;
}

private int parseIndexedHostSlot(string hostname, string prefix) {
    string pfx = prefix.strip().toLower();
    if (pfx.length == 0) return 0;
    string h = hostname.strip().toLower();
    if (!h.startsWith(pfx) || h.length <= pfx.length) return 0;
    string tail = h[pfx.length .. $];
    if (tail.length > 0 && (tail[0] == '-' || tail[0] == '_')) {
        tail = tail[1 .. $];
    }
    if (tail.length == 0 || tail.length > 3) return 0;
    int val = 0;
    foreach (char c; tail) {
        if (c < '0' || c > '9') return 0;
        val = val * 10 + cast(int)(c - '0');
    }
    return (val >= 1 && val <= 36) ? val : 0;
}

string defaultWgIpForNode(string hostname, string ipAddr) {
    int slotIdx = parseIndexedHostSlot(hostname, g_wg_auto_host_prefix);
    if (slotIdx >= 1 && slotIdx <= 36) {
        return format("10.77.0.%d", 100 + slotIdx);
    }
    auto parts = ipAddr.split(".");
    if (parts.length == 4) {
        try {
            int lastOct = to!int(parts[3]);
            if (lastOct >= 10 && lastOct <= 250 && (lastOct < 101 || lastOct > 136)) {
                return format("10.77.0.%d", lastOct);
            }
        } catch (Exception) {}
    }
    return "10.77.0.10";
}

private bool isWgIpTakenUnlocked(string wgIp, string excludeNodeUuid = "", string excludeIpAddr = "") {
    if (g_db is null || wgIp.strip().length == 0) return false;
    sqlite3_stmt* stmt = null;
    string sql = `
        SELECT 1 FROM fleet_nodes
        WHERE wg_ip = ?1
          AND (?2 = '' OR node_uuid != ?2)
          AND (?3 = '' OR ip_address != ?3)
        LIMIT 1;
    `;
    if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
    scope(exit) sqlite3_finalize(stmt);
    string w = wgIp.strip();
    string exU = excludeNodeUuid.strip();
    string exI = excludeIpAddr.strip();
    sqlite3_bind_text(stmt, 1, w.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, exU.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, exI.toStringz(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt) == SQLITE_ROW;
}

bool isWgIpTaken(string wgIp, string excludeNodeUuid = "", string excludeIpAddr = "") {
    synchronized (g_db_mutex) {
        return isWgIpTakenUnlocked(wgIp, excludeNodeUuid, excludeIpAddr);
    }
}

private bool isWgPubKeyTakenUnlocked(string pubKey, string excludeNodeUuid = "", string excludeIpAddr = "") {
    if (g_db is null || pubKey.strip().length == 0) return false;
    sqlite3_stmt* stmt = null;
    string sql = `
        SELECT 1 FROM fleet_nodes
        WHERE wg_public_key = ?1
          AND (?2 = '' OR node_uuid != ?2)
          AND (?3 = '' OR ip_address != ?3)
        LIMIT 1;
    `;
    if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
    scope(exit) sqlite3_finalize(stmt);
    string pk = pubKey.strip();
    string exU = excludeNodeUuid.strip();
    string exI = excludeIpAddr.strip();
    sqlite3_bind_text(stmt, 1, pk.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, exU.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, exI.toStringz(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt) == SQLITE_ROW;
}

bool isWgPubKeyTaken(string pubKey, string excludeNodeUuid = "", string excludeIpAddr = "") {
    synchronized (g_db_mutex) {
        return isWgPubKeyTakenUnlocked(pubKey, excludeNodeUuid, excludeIpAddr);
    }
}

// Collision-safe WireGuard (mech0) IP allocator ([HIGH-04]):
// - Maps <wg_auto_host_prefix>01..36 deterministically to 10.77.0.101..136 (100 + N)
// - Otherwise allocates from 10.77.0.10..100, 137..250 without collisions
private string allocateNextWgIpUnlocked(string hostname, string ipAddr, string excludeNodeUuid = "") {
    bool[256] used;
    if (g_db !is null) {
        sqlite3_stmt* stmt = null;
        string sql = `
            SELECT wg_ip FROM fleet_nodes
            WHERE length(wg_ip) > 0
              AND (?1 = '' OR node_uuid != ?1)
              AND (?2 = '' OR ip_address != ?2);
        `;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) == SQLITE_OK) {
            scope(exit) sqlite3_finalize(stmt);
            string exU = excludeNodeUuid.strip();
            string exI = ipAddr.strip();
            sqlite3_bind_text(stmt, 1, exU.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, exI.toStringz(), -1, SQLITE_TRANSIENT);
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                string w = colStr(stmt, 0).strip();
                auto p = w.split(".");
                if (p.length == 4 && p[0] == "10" && p[1] == "77" && p[2] == "0") {
                    try {
                        int oct = to!int(p[3]);
                        if (oct >= 1 && oct <= 254) used[oct] = true;
                    } catch (Exception) {}
                }
            }
        }
    }

    int slotIdx = parseIndexedHostSlot(hostname, g_wg_auto_host_prefix);
    if (slotIdx >= 1 && slotIdx <= 36) {
        int slotOct = 100 + slotIdx;
        if (!used[slotOct]) {
            return format("10.77.0.%d", slotOct);
        }
    }

    auto parts = ipAddr.strip().split(".");
    if (parts.length == 4) {
        try {
            int preferredOct = to!int(parts[3]);
            if (preferredOct >= 10 && preferredOct <= 250 && (preferredOct < 101 || preferredOct > 136) && !used[preferredOct]) {
                return format("10.77.0.%d", preferredOct);
            }
        } catch (Exception) {}
    }

    for (int oct = 10; oct <= 100; oct++) {
        if (!used[oct]) {
            return format("10.77.0.%d", oct);
        }
    }
    for (int oct = 137; oct <= 250; oct++) {
        if (!used[oct]) {
            return format("10.77.0.%d", oct);
        }
    }
    for (int oct = 101; oct <= 136; oct++) {
        if (!used[oct]) {
            return format("10.77.0.%d", oct);
        }
    }
    for (int oct = 251; oct <= 254; oct++) {
        if (!used[oct]) {
            return format("10.77.0.%d", oct);
        }
    }
    return defaultWgIpForNode(hostname, ipAddr);
}

string allocateNextWgIp(string hostname, string ipAddr, string excludeNodeUuid = "") {
    synchronized (g_db_mutex) {
        return allocateNextWgIpUnlocked(hostname, ipAddr, excludeNodeUuid);
    }
}

bool checkpointManagerWal(bool truncate = true) {
    synchronized (g_db_mutex) {
        if (g_db is null) return false;
        bool ok = execSqlSimple(truncate ? "PRAGMA wal_checkpoint(TRUNCATE);" : "PRAGMA wal_checkpoint(PASSIVE);");
        enforceStrictDbPermissions(g_db_path);
        return ok;
    }
}

string colStr(sqlite3_stmt* stmt, int col) {
    auto p = sqlite3_column_text(stmt, col);
    if (p is null) return "";
    return fromStringz(p).idup;
}

bool execSql(string sql, out string errOut) {
    errOut = "";
    if (g_db is null) {
        errOut = "Database not initialized";
        return false;
    }
    char* errmsg = null;
    int rc = sqlite3_exec(g_db, sql.toStringz(), null, null, &errmsg);
    if (rc != SQLITE_OK) {
        if (errmsg !is null) {
            errOut = fromStringz(errmsg).idup;
            sqlite3_free(errmsg);
        } else {
            errOut = "SQLite exec error code " ~ to!string(rc);
        }
        return false;
    }
    return true;
}

bool execSqlSimple(string sql) {
    string dummy;
    return execSql(sql, dummy);
}

string jStr(JSONValue j, string key, string defVal = "") {
    if (j.type != JSONType.object) return defVal;
    if (auto p = key in j) {
        if (p.type == JSONType.string) return p.str;
        if (p.type == JSONType.integer) return to!string(p.integer);
        if (p.type == JSONType.uinteger) return to!string(p.uinteger);
        if (p.type == JSONType.float_) return to!string(p.floating);
        if (p.type == JSONType.true_) return "true";
        if (p.type == JSONType.false_) return "false";
    }
    return defVal;
}

long jLong(JSONValue j, string key, long defVal = 0) {
    if (j.type != JSONType.object) return defVal;
    if (auto p = key in j) {
        try {
            if (p.type == JSONType.integer) return p.integer;
            if (p.type == JSONType.uinteger) return cast(long)p.uinteger;
            if (p.type == JSONType.float_) return cast(long)p.floating;
            if (p.type == JSONType.string && p.str.strip().length > 0) return to!long(p.str.strip());
        } catch (Exception) {}
    }
    return defVal;
}

double jDouble(JSONValue j, string key, double defVal = 0.0) {
    if (j.type != JSONType.object) return defVal;
    if (auto p = key in j) {
        try {
            if (p.type == JSONType.float_) return p.floating;
            if (p.type == JSONType.integer) return cast(double)p.integer;
            if (p.type == JSONType.uinteger) return cast(double)p.uinteger;
            if (p.type == JSONType.string && p.str.strip().length > 0) return to!double(p.str.strip());
        } catch (Exception) {}
    }
    return defVal;
}

bool jBool(JSONValue j, string key, bool defVal = false) {
    if (j.type != JSONType.object) return defVal;
    if (auto p = key in j) {
        if (p.type == JSONType.true_) return true;
        if (p.type == JSONType.false_) return false;
        if (p.type == JSONType.integer) return p.integer != 0;
        if (p.type == JSONType.string) {
            string s = p.str.strip().toLower();
            return (s == "true" || s == "1" || s == "yes" || s == "on");
        }
    }
    return defVal;
}

string getSetting(string key, string defVal = "") {
    synchronized (g_db_mutex) {
        if (g_db is null) return defVal;
        sqlite3_stmt* stmt = null;
        string sql = "SELECT value FROM settings WHERE key = ?1 LIMIT 1;";
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return defVal;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_text(stmt, 1, key.toStringz(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            return colStr(stmt, 0);
        }
        return defVal;
    }
}

void setSetting(string key, string val) {
    synchronized (g_db_mutex) {
        if (g_db is null) return;
        sqlite3_stmt* stmt = null;
        string sql = "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2);";
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_text(stmt, 1, key.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, val.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
    }
}

void logAuditEvent(string category, string nodeName, string summary, string actor = "Manager") {
    synchronized (g_db_mutex) {
        if (g_db is null) return;
        if (!execSqlSimple("BEGIN IMMEDIATE;")) return;
        scope(failure) execSqlSimple("ROLLBACK;");
        sqlite3_stmt* stmt = null;
        string sql = "INSERT INTO audit_events (ts, category, node_name, actor, summary) VALUES (?1, ?2, ?3, ?4, ?5);";
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) == SQLITE_OK) {
            scope(exit) sqlite3_finalize(stmt);
            string ts = nowIsoStr();
            sqlite3_bind_text(stmt, 1, ts.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, category.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, nodeName.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 4, actor.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 5, summary.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_step(stmt);
        }
        execSqlSimple("DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY id DESC LIMIT 300);");
        if (!execSqlSimple("COMMIT;")) {
            execSqlSimple("ROLLBACK;");
        }
    }
}

private bool isSensitiveSecretKey(string k) {
    string lk = k.strip().toLower();
    if (lk == "wg_private_key" || lk == "private_key" ||
        lk == "local_api_token" || lk == "manager_token" ||
        lk == "api_token" || lk == "api_key" || lk == "peer_token" ||
        lk == "db_password" || lk == "password" || lk == "password_hash" ||
        lk == "admin_password_hash" || lk == "admin_password_salt" ||
        lk == "secret" || lk == "secret_key" || lk == "bearer_token" ||
        lk == "ai_api_key" || lk == "gemini_api_key" ||
        lk == "openai_api_key" || lk == "anthropic_api_key") {
        return true;
    }
    if (lk.endsWith("_api_key") || lk.endsWith("_private_key") || lk.endsWith("_secret")) {
        return true;
    }
    return false;
}

private JSONValue redactSecretsRecursive(JSONValue node, string parentKey = "") {
    if (node.type == JSONType.object) {
        JSONValue outObj = parseJSON("{}");
        foreach (k, v; node.object) {
            string lk = k.strip().toLower();
            if (parentKey.length == 0 && (lk == "users" || lk == "api_keys" || lk == "security_logs")) {
                outObj[k] = parseJSON("[]");
                continue;
            }
            if (lk == "headers_json" && (parentKey == "devices" || parentKey == "ai_models")) {
                outObj[k] = JSONValue("{}");
                continue;
            }
            if ((parentKey == "devices" || parentKey == "ai_models") && lk == "token") {
                outObj[k] = JSONValue("");
                continue;
            }
            if (isSensitiveSecretKey(k)) {
                outObj[k] = JSONValue(parentKey == "devices" || parentKey == "ai_models" ? "" : "***REDACTED***");
                continue;
            }
            if (parentKey == "" && (lk == "blocks" || lk == "globals" || lk == "tasks" || lk == "hmi" || lk == "hmi_screens" || lk == "mapper_flows" || lk == "processes")) {
                // Preserve logic code, HMI layouts, and GVL definitions without altering user variable names
                outObj[k] = v;
            } else {
                outObj[k] = redactSecretsRecursive(v, lk);
            }
        }
        return outObj;
    } else if (node.type == JSONType.array) {
        JSONValue[] arr;
        arr.reserve(node.array.length);
        foreach (elem; node.array) {
            arr ~= redactSecretsRecursive(elem, parentKey);
        }
        return JSONValue(arr);
    }
    return node;
}

// Recursively scrub sensitive credentials/tokens across top-level keys, sys_kv, devices[], and ai_models[] ([MED-05])
JSONValue redactSnapshotSecrets(JSONValue snap) {
    if (snap.type != JSONType.object) return snap;
    return redactSecretsRecursive(snap, "");
}

long countHmiScreensInSnap(JSONValue snap) {
    if (snap.type != JSONType.object) return 0;
    if ("hmi_screens" in snap && snap["hmi_screens"].type == JSONType.array) {
        return cast(long)snap["hmi_screens"].array.length;
    }
    JSONValue hmiObj = JSONValue(null);
    if ("hmi" in snap && snap["hmi"].type == JSONType.object) {
        hmiObj = snap["hmi"];
    } else if ("hmi_screens" in snap && snap["hmi_screens"].type == JSONType.object) {
        hmiObj = snap["hmi_screens"];
    } else if ("hmi" in snap && snap["hmi"].type == JSONType.array) {
        return cast(long)snap["hmi"].array.length;
    }
    if (hmiObj.type == JSONType.object) {
        if ("screens" in hmiObj && hmiObj["screens"].type == JSONType.array && hmiObj["screens"].array.length > 0) {
            return cast(long)hmiObj["screens"].array.length;
        }
        if ("tabs" in hmiObj && hmiObj["tabs"].type == JSONType.array && hmiObj["tabs"].array.length > 0) {
            return cast(long)hmiObj["tabs"].array.length;
        }
        if ("widgets" in hmiObj && hmiObj["widgets"].type == JSONType.array && hmiObj["widgets"].array.length > 0) {
            return 1;
        }
        return hmiObj.object.length > 0 ? 1 : 0;
    }
    return 0;
}

long countMapperFlowsInSnap(JSONValue snap) {
    if (snap.type != JSONType.object) return 0;
    if ("mapper_flows" in snap && snap["mapper_flows"].type == JSONType.array && snap["mapper_flows"].array.length > 0) {
        return cast(long)snap["mapper_flows"].array.length;
    }
    if ("processes" in snap && snap["processes"].type == JSONType.array) {
        return cast(long)snap["processes"].array.length;
    }
    return 0;
}

bool initManagerDb(string dbPath = "") {
    if (g_db_mutex is null) {
        g_db_mutex = new Mutex();
    }
    g_db_path = dbPath.length > 0 ? dbPath : buildPath(managerRootDir(), "mech_manager.db");
    synchronized (g_db_mutex) {
        int rc = sqlite3_open_v2(
            g_db_path.toStringz(),
            &g_db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            null
        );
        if (rc != SQLITE_OK || g_db is null) {
            return false;
        }
        sqlite3_busy_timeout(g_db, 5000);
        execSqlSimple("PRAGMA journal_mode=WAL;");
        execSqlSimple("PRAGMA synchronous=NORMAL;");
        execSqlSimple("PRAGMA foreign_keys=ON;");
        enforceStrictDbPermissions(g_db_path);

        execSqlSimple(`
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
        `);

        execSqlSimple(`
            CREATE TABLE IF NOT EXISTS fleet_nodes (
                node_uuid TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                port INTEGER DEFAULT 12000,
                hmi_port INTEGER DEFAULT 12001,
                fleet_role TEXT DEFAULT 'edge_node',
                hal_profile TEXT DEFAULT 'NONE',
                local_api_token TEXT DEFAULT '',
                git_commit TEXT DEFAULT '',
                git_branch TEXT DEFAULT 'main',
                git_remote TEXT DEFAULT '',
                git_behind INTEGER DEFAULT 0,
                cartridge_sha256 TEXT DEFAULT '',
                plc_running INTEGER DEFAULT 0,
                loop_ticks INTEGER DEFAULT 0,
                scan_time_us INTEGER DEFAULT 0,
                blocks_count INTEGER DEFAULT 0,
                globals_count INTEGER DEFAULT 0,
                devices_count INTEGER DEFAULT 0,
                uptime_sec REAL DEFAULT 0,
                enrolled INTEGER DEFAULT 0,
                authorized_peer INTEGER DEFAULT 1,
                online INTEGER DEFAULT 0,
                last_seen_ts INTEGER DEFAULT 0,
                last_seen_str TEXT DEFAULT '',
                latency_ms REAL DEFAULT 0,
                exposed_globals_json TEXT DEFAULT '[]',
                rpc_blocks_json TEXT DEFAULT '[]',
                devices_json TEXT DEFAULT '[]',
                notes TEXT DEFAULT '',
                wg_ip TEXT DEFAULT '',
                wg_listen_port INTEGER DEFAULT 51820,
                wg_public_key TEXT DEFAULT '',
                encryption_mode TEXT DEFAULT 'ENABLED',
                approval_status TEXT DEFAULT 'APPROVED',
                nics_json TEXT DEFAULT '[]',
                nic_roles_json TEXT DEFAULT '{}',
                topology_links_json TEXT DEFAULT '[]'
            );
        `);

        // Seamless schema migration for existing mech_manager.db
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN wg_ip TEXT DEFAULT '';");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN wg_listen_port INTEGER DEFAULT 51820;");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN wg_public_key TEXT DEFAULT '';");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN encryption_mode TEXT DEFAULT 'ENABLED';");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN approval_status TEXT DEFAULT 'APPROVED';");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN nics_json TEXT DEFAULT '[]';");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN nic_roles_json TEXT DEFAULT '{}';");
        execSqlSimple("ALTER TABLE fleet_nodes ADD COLUMN topology_links_json TEXT DEFAULT '[]';");

        execSqlSimple(`
            CREATE TABLE IF NOT EXISTS cartridge_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                snapshot_tag TEXT NOT NULL,
                node_uuid TEXT NOT NULL,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                cartridge_sha256 TEXT NOT NULL,
                git_commit TEXT DEFAULT '',
                blocks_count INTEGER DEFAULT 0,
                globals_count INTEGER DEFAULT 0,
                tasks_count INTEGER DEFAULT 0,
                hmi_screens_count INTEGER DEFAULT 0,
                mapper_flows_count INTEGER DEFAULT 0,
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
        `);
        execSqlSimple("ALTER TABLE cartridge_snapshots ADD COLUMN mapper_flows_count INTEGER DEFAULT 0;");

        execSqlSimple(`
            CREATE TABLE IF NOT EXISTS ota_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_node_uuid TEXT NOT NULL,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                before_commit TEXT DEFAULT '',
                after_commit TEXT DEFAULT '',
                status TEXT NOT NULL,
                duration_ms INTEGER DEFAULT 0,
                log_output TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
        `);

        execSqlSimple(`
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                category TEXT NOT NULL,
                node_name TEXT NOT NULL,
                actor TEXT DEFAULT 'Manager',
                summary TEXT NOT NULL
            );
        `);
        execSqlSimple("ALTER TABLE audit_events ADD COLUMN actor TEXT DEFAULT 'Manager';");

        execSqlSimple("DELETE FROM fleet_nodes WHERE online = 0 AND hostname LIKE 'Node-%';");
    }

    g_manager_uuid = getSetting("manager_uuid", "");
    if (g_manager_uuid.length == 0) {
        g_manager_uuid = "mgr-" ~ generateHexToken(16);
        setSetting("manager_uuid", g_manager_uuid);
    }

    g_manager_token = getSetting("manager_token", "");
    if (g_manager_token.length < 32) {
        g_manager_token = generateHexToken(64);
        setSetting("manager_token", g_manager_token);
    }

    string defaultMgrUrl = environment.get("MECH_MANAGER_URL", "http://127.0.0.1:12010").strip();
    if (defaultMgrUrl.length == 0) defaultMgrUrl = "http://127.0.0.1:12010";
    g_manager_url = getSetting("manager_url", "");
    if (g_manager_url.length == 0) {
        g_manager_url = defaultMgrUrl;
        setSetting("manager_url", g_manager_url);
    }

    string defaultGitUrl = environment.get("MECH_GIT_URL", "").strip();
    g_forgejo_url = getSetting("forgejo_url", "");
    if (g_forgejo_url.length == 0 && defaultGitUrl.length > 0) {
        g_forgejo_url = defaultGitUrl;
        setSetting("forgejo_url", g_forgejo_url);
    }

    string detectedPfx = detectHostPrimaryLanPrefix24();
    string defaultLanSub = environment.get("MECH_LAN_SUBNET", detectedPfx).strip();
    if (defaultLanSub.length == 0) defaultLanSub = detectedPfx;
    g_lan_subnet = getSetting("lan_subnet", "");
    if (g_lan_subnet.length == 0) {
        g_lan_subnet = defaultLanSub;
        setSetting("lan_subnet", g_lan_subnet);
    }

    string defaultHostPfx = environment.get("MECH_WG_HOST_PREFIX", "edge").strip().toLower();
    if (defaultHostPfx.length == 0) defaultHostPfx = "edge";
    g_wg_auto_host_prefix = getSetting("wg_auto_host_prefix", "").strip().toLower();
    if (g_wg_auto_host_prefix.length == 0) {
        g_wg_auto_host_prefix = defaultHostPfx;
        setSetting("wg_auto_host_prefix", g_wg_auto_host_prefix);
    }

    g_auto_sync_peers = getSetting("auto_sync_peers", "1") != "0";

    // Backfill default WireGuard (mech0) coordinates on any existing fleet nodes
    auto existingNodes = listFleetNodes();
    if (existingNodes.length == 0) {
        logAuditEvent("SYSTEM", "Mech-Manager", "Initialized empty Mech-Manager database");
    } else {
        foreach (n; existingNodes) {
            bool changed = false;
            if (n.wg_ip.length == 0 || !isValidWgIp(n.wg_ip) || isWgIpTaken(n.wg_ip, n.node_uuid, n.ip_address)) {
                n.wg_ip = allocateNextWgIp(n.hostname, n.ip_address, n.node_uuid);
                changed = true;
            }
            if (n.wg_listen_port <= 0) {
                n.wg_listen_port = 51820;
                changed = true;
            }
            if (isLegacySyntheticWgPubKey(n.node_uuid, n.wg_public_key)) {
                n.wg_public_key = "";
                changed = true;
            }
            if (n.encryption_mode.length == 0) {
                n.encryption_mode = "ENABLED";
                changed = true;
            }
            if (n.approval_status.length == 0) {
                n.approval_status = n.authorized_peer ? "APPROVED" : "REVOKED";
                changed = true;
            }
            if (changed) upsertFleetNode(n);
        }
    }

    // Backfill HMI screen counts, Process Mapper flow counts, and secret redaction on existing vault snapshots
    synchronized (g_db_mutex) {
        if (g_db !is null) {
            struct SnapFix { long id; long hmiCnt; long mapCnt; string cleanJson; bool jsonChanged; }
            SnapFix[] fixes;
            {
                sqlite3_stmt* st = null;
                string q = "SELECT id, hmi_screens_count, mapper_flows_count, payload_json FROM cartridge_snapshots;";
                if (sqlite3_prepare_v2(g_db, q.toStringz(), -1, &st, null) == SQLITE_OK) {
                    scope(exit) sqlite3_finalize(st);
                    while (sqlite3_step(st) == SQLITE_ROW) {
                        long sid = sqlite3_column_int64(st, 0);
                        long curHmi = sqlite3_column_int64(st, 1);
                        long curMap = sqlite3_column_int64(st, 2);
                        string rawJ = colStr(st, 3);
                        try {
                            auto pj = parseJSON(rawJ);
                            long realHmi = countHmiScreensInSnap(pj);
                            long realMap = countMapperFlowsInSnap(pj);
                            auto redJ = redactSnapshotSecrets(pj);
                            string redStr = redJ.toString();
                            bool jDiff = (redStr != rawJ);
                            if (realHmi != curHmi || realMap != curMap || jDiff) {
                                fixes ~= SnapFix(sid, realHmi, realMap, redStr, jDiff);
                            }
                        } catch (Exception) {}
                    }
                }
            }
            if (fixes.length > 0 && execSqlSimple("BEGIN IMMEDIATE;")) {
                scope(failure) execSqlSimple("ROLLBACK;");
                foreach (fx; fixes) {
                    sqlite3_stmt* up = null;
                    string uq = fx.jsonChanged
                        ? "UPDATE cartridge_snapshots SET hmi_screens_count = ?1, mapper_flows_count = ?2, payload_json = ?3 WHERE id = ?4;"
                        : "UPDATE cartridge_snapshots SET hmi_screens_count = ?1, mapper_flows_count = ?2 WHERE id = ?3;";
                    if (sqlite3_prepare_v2(g_db, uq.toStringz(), -1, &up, null) == SQLITE_OK) {
                        scope(exit) sqlite3_finalize(up);
                        sqlite3_bind_int64(up, 1, fx.hmiCnt);
                        sqlite3_bind_int64(up, 2, fx.mapCnt);
                        if (fx.jsonChanged) {
                            sqlite3_bind_text(up, 3, fx.cleanJson.toStringz(), -1, SQLITE_TRANSIENT);
                            sqlite3_bind_int64(up, 4, fx.id);
                        } else {
                            sqlite3_bind_int64(up, 3, fx.id);
                        }
                        sqlite3_step(up);
                    }
                }
                if (!execSqlSimple("COMMIT;")) execSqlSimple("ROLLBACK;");
            }
        }
    }

    checkpointManagerWal(true);
    enforceStrictDbPermissions(g_db_path);
    return true;
}

// Internal helper executed inside an active BEGIN IMMEDIATE transaction while holding g_db_mutex
private bool upsertFleetNodeInTx(FleetNodeRecord n) {
    if (n.node_uuid.length == 0) {
        n.node_uuid = "node-" ~ n.ip_address.replace(".", "-");
    }
    if (n.wg_ip.length == 0 || !isValidWgIp(n.wg_ip) || isWgIpTakenUnlocked(n.wg_ip, n.node_uuid, n.ip_address)) {
        n.wg_ip = allocateNextWgIpUnlocked(n.hostname, n.ip_address, n.node_uuid);
    }
    if (n.wg_listen_port <= 0) n.wg_listen_port = 51820;
    if (n.encryption_mode.length == 0) n.encryption_mode = "ENABLED";
    if (n.approval_status.length == 0) {
        n.approval_status = n.authorized_peer ? "APPROVED" : "REVOKED";
    }
    n.authorized_peer = (n.approval_status.toUpper() != "REVOKED");

    if (n.ip_address.strip().length > 0) {
        sqlite3_stmt* delStmt = null;
        string delSql = "DELETE FROM fleet_nodes WHERE ip_address = ?1 AND length(ip_address) > 0 AND node_uuid != ?2;";
        if (sqlite3_prepare_v2(g_db, delSql.toStringz(), -1, &delStmt, null) == SQLITE_OK) {
            scope(exit) sqlite3_finalize(delStmt);
            sqlite3_bind_text(delStmt, 1, n.ip_address.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(delStmt, 2, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_step(delStmt);
        }
    }
    if (n.hostname.strip().length > 0) {
        sqlite3_stmt* delHostStmt = null;
        string delHostSql = "DELETE FROM fleet_nodes WHERE lower(hostname) = lower(?1) AND node_uuid != ?2 AND online = 0;";
        if (sqlite3_prepare_v2(g_db, delHostSql.toStringz(), -1, &delHostStmt, null) == SQLITE_OK) {
            scope(exit) sqlite3_finalize(delHostStmt);
            sqlite3_bind_text(delHostStmt, 1, n.hostname.strip().toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(delHostStmt, 2, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
            sqlite3_step(delHostStmt);
        }
    }

    string sql = `
        INSERT OR REPLACE INTO fleet_nodes (
            node_uuid, hostname, ip_address, port, hmi_port, fleet_role, hal_profile,
            local_api_token, git_commit, git_branch, git_remote, git_behind,
            cartridge_sha256, plc_running, loop_ticks, scan_time_us,
            blocks_count, globals_count, devices_count, uptime_sec,
            enrolled, authorized_peer, online, last_seen_ts, last_seen_str, latency_ms,
            exposed_globals_json, rpc_blocks_json, devices_json, notes,
            wg_ip, wg_listen_port, wg_public_key, encryption_mode, approval_status,
            nics_json, nic_roles_json, topology_links_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20,
            ?21, ?22, ?23, ?24, ?25, ?26,
            ?27, ?28, ?29, ?30,
            ?31, ?32, ?33, ?34, ?35,
            ?36, ?37, ?38
        );
    `;
    sqlite3_stmt* stmt = null;
    if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
    scope(exit) sqlite3_finalize(stmt);

    sqlite3_bind_text(stmt, 1, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, n.hostname.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, n.ip_address.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, n.port);
    sqlite3_bind_int(stmt, 5, n.hmi_port);
    sqlite3_bind_text(stmt, 6, n.fleet_role.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, n.hal_profile.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, n.local_api_token.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, n.git_commit.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, n.git_branch.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, n.git_remote.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 12, n.git_behind);
    sqlite3_bind_text(stmt, 13, n.cartridge_sha256.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 14, n.plc_running ? 1 : 0);
    sqlite3_bind_int64(stmt, 15, n.loop_ticks);
    sqlite3_bind_int64(stmt, 16, n.scan_time_us);
    sqlite3_bind_int64(stmt, 17, n.blocks_count);
    sqlite3_bind_int64(stmt, 18, n.globals_count);
    sqlite3_bind_int64(stmt, 19, n.devices_count);
    sqlite3_bind_double(stmt, 20, n.uptime_sec);
    sqlite3_bind_int(stmt, 21, n.enrolled ? 1 : 0);
    sqlite3_bind_int(stmt, 22, n.authorized_peer ? 1 : 0);
    sqlite3_bind_int(stmt, 23, n.online ? 1 : 0);
    sqlite3_bind_int64(stmt, 24, n.last_seen_ts);
    sqlite3_bind_text(stmt, 25, n.last_seen_str.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_double(stmt, 26, n.latency_ms);
    sqlite3_bind_text(stmt, 27, n.exposed_globals_json.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 28, n.rpc_blocks_json.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 29, n.devices_json.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 30, n.notes.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 31, n.wg_ip.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 32, n.wg_listen_port);
    sqlite3_bind_text(stmt, 33, n.wg_public_key.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 34, n.encryption_mode.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 35, n.approval_status.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 36, n.nics_json.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 37, n.nic_roles_json.toStringz(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 38, n.topology_links_json.toStringz(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt) == SQLITE_DONE;
}

void upsertFleetNode(FleetNodeRecord n) {
    synchronized (g_db_mutex) {
        if (g_db is null) return;
        if (!execSqlSimple("BEGIN IMMEDIATE;")) return;
        scope(failure) execSqlSimple("ROLLBACK;");
        if (!upsertFleetNodeInTx(n) || !execSqlSimple("COMMIT;")) {
            execSqlSimple("ROLLBACK;");
        }
    }
}

// Telemetry-only update used by background pollers & heartbeats so concurrent operator edits to
// approval_status, authorized_peer, wg_ip, encryption_mode, fleet_role, port_role/nic_roles_json,
// and notes are NEVER clobbered ([CRIT-02], [MED-02]).
void updateFleetNodeTelemetry(FleetNodeRecord n) {
    synchronized (g_db_mutex) {
        if (g_db is null) return;
        if (n.node_uuid.length == 0) {
            n.node_uuid = "node-" ~ n.ip_address.replace(".", "-");
        }

        if (!execSqlSimple("BEGIN IMMEDIATE;")) return;
        scope(failure) execSqlSimple("ROLLBACK;");

        // Check if row exists by node_uuid (preferred) or ip_address; if brand-new, insert inside transaction
        string existingUuid = "";
        string liveNicRolesJson = "{}";
        string liveWgIp = "";
        {
            sqlite3_stmt* chk = null;
            string chkSql = `
                SELECT node_uuid, nic_roles_json, wg_ip FROM fleet_nodes
                WHERE node_uuid = ?1 OR (length(?2) > 0 AND ip_address = ?2)
                ORDER BY CASE WHEN node_uuid = ?1 THEN 0 ELSE 1 END
                LIMIT 1;
            `;
            if (sqlite3_prepare_v2(g_db, chkSql.toStringz(), -1, &chk, null) == SQLITE_OK) {
                scope(exit) sqlite3_finalize(chk);
                sqlite3_bind_text(chk, 1, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(chk, 2, n.ip_address.toStringz(), -1, SQLITE_TRANSIENT);
                if (sqlite3_step(chk) == SQLITE_ROW) {
                    existingUuid = colStr(chk, 0);
                    liveNicRolesJson = colStr(chk, 1);
                    liveWgIp = colStr(chk, 2);
                }
            }
        }
        if (existingUuid.length == 0) {
            if (!upsertFleetNodeInTx(n) || !execSqlSimple("COMMIT;")) {
                execSqlSimple("ROLLBACK;");
            }
            return;
        }

        // Safe UUID transition: if node transitioned from placeholder 'node-x-x-x-x' to real UUID,
        // prune any stale duplicate row and migrate vault/OTA foreign references atomically.
        if (existingUuid != n.node_uuid) {
            {
                sqlite3_stmt* dupStmt = null;
                string dupSql = "DELETE FROM fleet_nodes WHERE (node_uuid = ?1 OR (length(?2) > 0 AND ip_address = ?2)) AND node_uuid != ?3;";
                if (sqlite3_prepare_v2(g_db, dupSql.toStringz(), -1, &dupStmt, null) == SQLITE_OK) {
                    scope(exit) sqlite3_finalize(dupStmt);
                    sqlite3_bind_text(dupStmt, 1, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(dupStmt, 2, n.ip_address.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(dupStmt, 3, existingUuid.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(dupStmt);
                }
            }
            {
                sqlite3_stmt* migSnap = null;
                string migSnapSql = "UPDATE cartridge_snapshots SET node_uuid = ?1 WHERE node_uuid = ?2;";
                if (sqlite3_prepare_v2(g_db, migSnapSql.toStringz(), -1, &migSnap, null) == SQLITE_OK) {
                    scope(exit) sqlite3_finalize(migSnap);
                    sqlite3_bind_text(migSnap, 1, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(migSnap, 2, existingUuid.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(migSnap);
                }
            }
            {
                sqlite3_stmt* migOta = null;
                string migOtaSql = "UPDATE ota_jobs SET target_node_uuid = ?1 WHERE target_node_uuid = ?2;";
                if (sqlite3_prepare_v2(g_db, migOtaSql.toStringz(), -1, &migOta, null) == SQLITE_OK) {
                    scope(exit) sqlite3_finalize(migOta);
                    sqlite3_bind_text(migOta, 1, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(migOta, 2, existingUuid.toStringz(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(migOta);
                }
            }
        }

        // Mech-Manager is strictly authoritative for wg_ip: only adopt/allocate when DB wg_ip is empty
        string adoptWgIp = "";
        if (liveWgIp.strip().length == 0) {
            if (isValidWgIp(n.wg_ip) && !isWgIpTakenUnlocked(n.wg_ip, existingUuid, n.ip_address)) {
                adoptWgIp = n.wg_ip.strip();
            } else {
                adoptWgIp = allocateNextWgIpUnlocked(n.hostname, n.ip_address, existingUuid);
            }
        }

        // Re-apply authoritative DB nic_roles_json onto discovered nics_json so UI badges never flicker
        if (liveNicRolesJson.length > 2 && n.nics_json.length > 2) {
            try {
                auto rolesObj = parseJSON(liveNicRolesJson);
                auto nicsArr = parseJSON(n.nics_json);
                if (rolesObj.type == JSONType.object && nicsArr.type == JSONType.array) {
                    JSONValue[] merged;
                    foreach (nic; nicsArr.array) {
                        string ifName = jStr(nic, "name");
                        if (ifName.length > 0 && (ifName in rolesObj) && rolesObj[ifName].type == JSONType.string) {
                            nic["port_role"] = rolesObj[ifName];
                        }
                        merged ~= nic;
                    }
                    n.nics_json = JSONValue(merged).toString();
                }
            } catch (Exception) {}
        }

        string sql = `
            UPDATE fleet_nodes SET
                node_uuid = ?1,
                hostname = CASE WHEN length(?2) > 0 THEN ?2 ELSE hostname END,
                ip_address = CASE WHEN length(?3) > 0 THEN ?3 ELSE ip_address END,
                port = ?4,
                hmi_port = ?5,
                hal_profile = CASE WHEN length(?6) > 0 THEN ?6 ELSE hal_profile END,
                local_api_token = CASE WHEN length(?7) >= 16 THEN ?7 ELSE local_api_token END,
                git_commit = CASE WHEN length(?8) > 0 THEN ?8 ELSE git_commit END,
                git_branch = CASE WHEN length(?9) > 0 THEN ?9 ELSE git_branch END,
                git_remote = CASE WHEN length(?10) > 0 THEN ?10 ELSE git_remote END,
                git_behind = ?11,
                cartridge_sha256 = CASE WHEN length(?12) > 0 THEN ?12 ELSE cartridge_sha256 END,
                plc_running = ?13,
                loop_ticks = ?14,
                scan_time_us = ?15,
                blocks_count = ?16,
                globals_count = ?17,
                devices_count = ?18,
                uptime_sec = ?19,
                enrolled = CASE WHEN ?20 = 1 THEN 1 ELSE enrolled END,
                online = ?21,
                last_seen_ts = CASE WHEN ?22 > 0 THEN ?22 ELSE last_seen_ts END,
                last_seen_str = CASE WHEN length(?23) > 0 THEN ?23 ELSE last_seen_str END,
                latency_ms = ?24,
                exposed_globals_json = CASE WHEN length(?25) > 2 OR length(exposed_globals_json) = 0 THEN ?25 ELSE exposed_globals_json END,
                rpc_blocks_json = CASE WHEN length(?26) > 2 OR length(rpc_blocks_json) = 0 THEN ?26 ELSE rpc_blocks_json END,
                devices_json = CASE WHEN length(?27) > 2 OR length(devices_json) = 0 THEN ?27 ELSE devices_json END,
                wg_public_key = CASE WHEN length(?28) > 0 THEN ?28 ELSE wg_public_key END,
                nics_json = CASE WHEN length(?29) > 2 OR length(nics_json) = 0 THEN ?29 ELSE nics_json END,
                topology_links_json = CASE WHEN length(?30) > 2 OR length(topology_links_json) = 0 THEN ?30 ELSE topology_links_json END,
                wg_ip = CASE WHEN length(wg_ip) = 0 AND length(?31) > 0 THEN ?31 ELSE wg_ip END,
                wg_listen_port = CASE WHEN ?32 > 0 AND ?32 <= 65535 THEN ?32 ELSE wg_listen_port END
            WHERE node_uuid = ?33;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) {
            execSqlSimple("ROLLBACK;");
            return;
        }
        scope(exit) sqlite3_finalize(stmt);

        sqlite3_bind_text(stmt, 1, n.node_uuid.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, n.hostname.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, n.ip_address.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 4, n.port);
        sqlite3_bind_int(stmt, 5, n.hmi_port);
        sqlite3_bind_text(stmt, 6, n.hal_profile.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, n.local_api_token.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, n.git_commit.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, n.git_branch.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, n.git_remote.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 11, n.git_behind);
        sqlite3_bind_text(stmt, 12, n.cartridge_sha256.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 13, n.plc_running ? 1 : 0);
        sqlite3_bind_int64(stmt, 14, n.loop_ticks);
        sqlite3_bind_int64(stmt, 15, n.scan_time_us);
        sqlite3_bind_int64(stmt, 16, n.blocks_count);
        sqlite3_bind_int64(stmt, 17, n.globals_count);
        sqlite3_bind_int64(stmt, 18, n.devices_count);
        sqlite3_bind_double(stmt, 19, n.uptime_sec);
        sqlite3_bind_int(stmt, 20, n.enrolled ? 1 : 0);
        sqlite3_bind_int(stmt, 21, n.online ? 1 : 0);
        sqlite3_bind_int64(stmt, 22, n.last_seen_ts);
        sqlite3_bind_text(stmt, 23, n.last_seen_str.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(stmt, 24, n.latency_ms);
        sqlite3_bind_text(stmt, 25, n.exposed_globals_json.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 26, n.rpc_blocks_json.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 27, n.devices_json.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 28, n.wg_public_key.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 29, n.nics_json.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 30, n.topology_links_json.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 31, adoptWgIp.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 32, n.wg_listen_port);
        sqlite3_bind_text(stmt, 33, existingUuid.toStringz(), -1, SQLITE_TRANSIENT);

        if (sqlite3_step(stmt) != SQLITE_DONE || !execSqlSimple("COMMIT;")) {
            execSqlSimple("ROLLBACK;");
        }
    }
}

private FleetNodeRecord readFleetNodeRow(sqlite3_stmt* stmt) {
    FleetNodeRecord r;
    r.node_uuid = colStr(stmt, 0);
    r.hostname = colStr(stmt, 1);
    r.ip_address = colStr(stmt, 2);
    r.port = sqlite3_column_int(stmt, 3);
    r.hmi_port = sqlite3_column_int(stmt, 4);
    r.fleet_role = colStr(stmt, 5);
    r.hal_profile = colStr(stmt, 6);
    r.local_api_token = colStr(stmt, 7);
    r.git_commit = colStr(stmt, 8);
    r.git_branch = colStr(stmt, 9);
    r.git_remote = colStr(stmt, 10);
    r.git_behind = sqlite3_column_int64(stmt, 11);
    r.cartridge_sha256 = colStr(stmt, 12);
    r.plc_running = sqlite3_column_int(stmt, 13) != 0;
    r.loop_ticks = sqlite3_column_int64(stmt, 14);
    r.scan_time_us = sqlite3_column_int64(stmt, 15);
    r.blocks_count = sqlite3_column_int64(stmt, 16);
    r.globals_count = sqlite3_column_int64(stmt, 17);
    r.devices_count = sqlite3_column_int64(stmt, 18);
    r.uptime_sec = sqlite3_column_double(stmt, 19);
    r.enrolled = sqlite3_column_int(stmt, 20) != 0;
    r.authorized_peer = sqlite3_column_int(stmt, 21) != 0;
    r.online = sqlite3_column_int(stmt, 22) != 0;
    r.last_seen_ts = sqlite3_column_int64(stmt, 23);
    r.last_seen_str = colStr(stmt, 24);
    r.latency_ms = sqlite3_column_double(stmt, 25);
    r.exposed_globals_json = colStr(stmt, 26);
    r.rpc_blocks_json = colStr(stmt, 27);
    r.devices_json = colStr(stmt, 28);
    r.notes = colStr(stmt, 29);
    r.wg_ip = colStr(stmt, 30);
    r.wg_listen_port = sqlite3_column_int(stmt, 31);
    r.wg_public_key = colStr(stmt, 32);
    r.encryption_mode = colStr(stmt, 33);
    r.approval_status = colStr(stmt, 34);
    r.nics_json = colStr(stmt, 35);
    r.nic_roles_json = colStr(stmt, 36);
    r.topology_links_json = colStr(stmt, 37);
    return r;
}

FleetNodeRecord[] listFleetNodes() {
    FleetNodeRecord[] res;
    synchronized (g_db_mutex) {
        if (g_db is null) return res;
        string sql = `
            SELECT
                node_uuid, hostname, ip_address, port, hmi_port, fleet_role, hal_profile,
                local_api_token, git_commit, git_branch, git_remote, git_behind,
                cartridge_sha256, plc_running, loop_ticks, scan_time_us,
                blocks_count, globals_count, devices_count, uptime_sec,
                enrolled, authorized_peer, online, last_seen_ts, last_seen_str, latency_ms,
                exposed_globals_json, rpc_blocks_json, devices_json, notes,
                wg_ip, wg_listen_port, wg_public_key, encryption_mode, approval_status,
                nics_json, nic_roles_json, topology_links_json
            FROM fleet_nodes
            ORDER BY
                CASE fleet_role
                    WHEN 'server_node' THEN 1
                    WHEN 'plc_controller' THEN 2
                    WHEN 'hmi_deck' THEN 3
                    ELSE 4
                END,
                wg_ip ASC,
                hostname ASC;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return res;
        scope(exit) sqlite3_finalize(stmt);

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            res ~= readFleetNodeRow(stmt);
        }
    }
    return res;
}

bool getFleetNodeByUuidOrIp(string key, out FleetNodeRecord outNode) {
    string k = key.strip();
    if (k.length == 0) return false;
    synchronized (g_db_mutex) {
        if (g_db is null) return false;
        string sql = `
            SELECT
                node_uuid, hostname, ip_address, port, hmi_port, fleet_role, hal_profile,
                local_api_token, git_commit, git_branch, git_remote, git_behind,
                cartridge_sha256, plc_running, loop_ticks, scan_time_us,
                blocks_count, globals_count, devices_count, uptime_sec,
                enrolled, authorized_peer, online, last_seen_ts, last_seen_str, latency_ms,
                exposed_globals_json, rpc_blocks_json, devices_json, notes,
                wg_ip, wg_listen_port, wg_public_key, encryption_mode, approval_status,
                nics_json, nic_roles_json, topology_links_json
            FROM fleet_nodes
            WHERE node_uuid = ?1
               OR ip_address = ?1
               OR lower(hostname) = lower(?1)
               OR wg_ip = ?1
            LIMIT 1;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_text(stmt, 1, k.toStringz(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            outNode = readFleetNodeRow(stmt);
            return true;
        }
    }
    return false;
}

bool deleteFleetNode(string key) {
    string k = key.strip();
    if (k.length == 0) return false;
    synchronized (g_db_mutex) {
        if (g_db is null) return false;
        sqlite3_stmt* stmt = null;
        string sql = "DELETE FROM fleet_nodes WHERE node_uuid = ?1 OR ip_address = ?1 OR lower(hostname) = lower(?1);";
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_text(stmt, 1, k.toStringz(), -1, SQLITE_TRANSIENT);
        return sqlite3_step(stmt) == SQLITE_DONE;
    }
}

JSONValue fleetNodeToJson(FleetNodeRecord n) {
    JSONValue j = parseJSON("{}");
    j["node_uuid"] = JSONValue(n.node_uuid);
    j["hostname"] = JSONValue(n.hostname);
    j["ip_address"] = JSONValue(n.ip_address);
    j["port"] = JSONValue(n.port);
    j["hmi_port"] = JSONValue(n.hmi_port);
    string effWgIp = n.wg_ip.length ? n.wg_ip : defaultWgIpForNode(n.hostname, n.ip_address);
    string urlHost = n.ip_address.strip().length > 0 ? n.ip_address.strip() : effWgIp;
    j["studio_url"] = JSONValue(urlHost.length ? format("http://%s:%d", urlHost, n.port) : "");
    j["hmi_url"] = JSONValue(urlHost.length ? format("http://%s:%d", urlHost, n.hmi_port) : "");
    j["fleet_role"] = JSONValue(n.fleet_role);
    j["hal_profile"] = JSONValue(n.hal_profile);
    j["has_local_token"] = JSONValue(n.local_api_token.length >= 16);
    j["token_preview"] = JSONValue(n.local_api_token.length >= 10 ? (n.local_api_token[0 .. 10] ~ "••••••••") : "UNSET");
    j["git_commit"] = JSONValue(n.git_commit);
    j["git_branch"] = JSONValue(n.git_branch);
    j["git_remote"] = JSONValue(n.git_remote);
    j["git_behind"] = JSONValue(n.git_behind);
    j["cartridge_sha256"] = JSONValue(n.cartridge_sha256);
    j["cartridge_short"] = JSONValue(n.cartridge_sha256.length >= 12 ? n.cartridge_sha256[0 .. 12] : n.cartridge_sha256);
    j["plc_running"] = JSONValue(n.plc_running);
    j["loop_ticks"] = JSONValue(n.loop_ticks);
    j["scan_time_us"] = JSONValue(n.scan_time_us);
    j["blocks_count"] = JSONValue(n.blocks_count);
    j["globals_count"] = JSONValue(n.globals_count);
    j["devices_count"] = JSONValue(n.devices_count);
    j["uptime_sec"] = JSONValue(n.uptime_sec);
    j["enrolled"] = JSONValue(n.enrolled);
    j["authorized_peer"] = JSONValue(n.authorized_peer);
    j["online"] = JSONValue(n.online);
    j["last_seen_ts"] = JSONValue(n.last_seen_ts);
    j["last_seen_str"] = JSONValue(n.last_seen_str);
    j["latency_ms"] = JSONValue(n.latency_ms);
    j["notes"] = JSONValue(n.notes);

    // WireGuard (mech0) fields
    int effWgPort = n.wg_listen_port > 0 ? n.wg_listen_port : 51820;
    j["wg_ip"] = JSONValue(effWgIp);
    j["wg_listen_port"] = JSONValue(effWgPort);
    j["wg_endpoint"] = JSONValue(n.ip_address.strip().length > 0 ? format("%s:%d", n.ip_address.strip(), effWgPort) : "");
    j["wg_public_key"] = JSONValue(n.wg_public_key);
    j["encryption_mode"] = JSONValue(n.encryption_mode.length ? n.encryption_mode : "ENABLED");
    j["approval_status"] = JSONValue(n.approval_status.length ? n.approval_status : (n.authorized_peer ? "APPROVED" : "REVOKED"));

    try {
        j["exposed_globals"] = parseJSON(n.exposed_globals_json.length ? n.exposed_globals_json : "[]");
    } catch (Exception) {
        j["exposed_globals"] = parseJSON("[]");
    }
    try {
        j["rpc_blocks"] = parseJSON(n.rpc_blocks_json.length ? n.rpc_blocks_json : "[]");
    } catch (Exception) {
        j["rpc_blocks"] = parseJSON("[]");
    }
    try {
        auto devs = parseJSON(n.devices_json.length ? n.devices_json : "[]");
        j["devices"] = devs;
        JSONValue[] pairedPeers;
        if (devs.type == JSONType.array) {
            foreach (d; devs.array) {
                if (d.type != JSONType.object) continue;
                string proto = jStr(d, "protocol").toUpper();
                bool isPaired = jBool(d, "paired", false) || proto == "MECH_PEER" || jStr(d, "wg_ip").length > 0;
                if (!isPaired) continue;
                JSONValue pj = d;
                string ipVal = jStr(d, "ip", jStr(d, "wg_ip", jStr(d, "address")));
                pj["ip"] = JSONValue(ipVal);
                if (!("online" in pj)) {
                    string st = jStr(d, "status", "ONLINE").toUpper();
                    pj["online"] = JSONValue(st != "OFFLINE" && st != "ERROR");
                }
                pairedPeers ~= pj;
            }
        }
        j["paired_peers"] = JSONValue(pairedPeers);
    } catch (Exception) {
        j["devices"] = parseJSON("[]");
        j["paired_peers"] = parseJSON("[]");
    }
    try {
        auto nicsArr = parseJSON(n.nics_json.length ? n.nics_json : "[]");
        if (nicsArr.type == JSONType.array) {
            JSONValue[] normNics;
            foreach (nic; nicsArr.array) {
                if (nic.type == JSONType.object) {
                    JSONValue nj = nic;
                    string ip4 = jStr(nj, "ipv4_cidr", jStr(nj, "ipv4"));
                    if (ip4.length > 0) {
                        nj["ipv4"] = JSONValue(ip4);
                        if (!("ipv4_cidr" in nj)) nj["ipv4_cidr"] = JSONValue(ip4);
                    }
                    normNics ~= nj;
                } else {
                    normNics ~= nic;
                }
            }
            j["nics"] = JSONValue(normNics);
        } else {
            j["nics"] = nicsArr;
        }
    } catch (Exception) {
        j["nics"] = parseJSON("[]");
    }
    try {
        j["nic_roles"] = parseJSON(n.nic_roles_json.length ? n.nic_roles_json : "{}");
    } catch (Exception) {
        j["nic_roles"] = parseJSON("{}");
    }
    try {
        j["topology_links"] = parseJSON(n.topology_links_json.length ? n.topology_links_json : "[]");
    } catch (Exception) {
        j["topology_links"] = parseJSON("[]");
    }
    return j;
}

long insertSnapshot(
    string tag,
    string nodeUuid,
    string hostname,
    string ipAddress,
    string cartridgeSha256,
    string gitCommit,
    long blocksCount,
    long globalsCount,
    long tasksCount,
    long hmiScreensCount,
    string notes,
    string payloadJson,
    long mapperFlowsCount = 0
) {
    synchronized (g_db_mutex) {
        if (g_db is null) return -1;
        string sql = `
            INSERT INTO cartridge_snapshots (
                snapshot_tag, node_uuid, hostname, ip_address, cartridge_sha256, git_commit,
                blocks_count, globals_count, tasks_count, hmi_screens_count, mapper_flows_count,
                notes, created_at, payload_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return -1;
        scope(exit) sqlite3_finalize(stmt);

        string createdAt = nowIsoStr();
        sqlite3_bind_text(stmt, 1, tag.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, nodeUuid.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, hostname.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, ipAddress.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, cartridgeSha256.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, gitCommit.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 7, blocksCount);
        sqlite3_bind_int64(stmt, 8, globalsCount);
        sqlite3_bind_int64(stmt, 9, tasksCount);
        sqlite3_bind_int64(stmt, 10, hmiScreensCount);
        sqlite3_bind_int64(stmt, 11, mapperFlowsCount);
        sqlite3_bind_text(stmt, 12, notes.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 13, createdAt.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 14, payloadJson.toStringz(), -1, SQLITE_TRANSIENT);

        if (sqlite3_step(stmt) != SQLITE_DONE) return -1;
        return sqlite3_last_insert_rowid(g_db);
    }
}

JSONValue[] listSnapshotsMeta() {
    JSONValue[] arr;
    synchronized (g_db_mutex) {
        if (g_db is null) return arr;
        string sql = `
            SELECT
                id, snapshot_tag, node_uuid, hostname, ip_address, cartridge_sha256, git_commit,
                blocks_count, globals_count, tasks_count, hmi_screens_count, mapper_flows_count,
                notes, created_at, length(payload_json)
            FROM cartridge_snapshots
            ORDER BY id DESC;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return arr;
        scope(exit) sqlite3_finalize(stmt);

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            JSONValue j = parseJSON("{}");
            j["id"] = JSONValue(sqlite3_column_int64(stmt, 0));
            j["snapshot_tag"] = JSONValue(colStr(stmt, 1));
            j["node_uuid"] = JSONValue(colStr(stmt, 2));
            j["hostname"] = JSONValue(colStr(stmt, 3));
            j["ip_address"] = JSONValue(colStr(stmt, 4));
            string sha = colStr(stmt, 5);
            j["cartridge_sha256"] = JSONValue(sha);
            j["cartridge_short"] = JSONValue(sha.length >= 12 ? sha[0 .. 12] : sha);
            j["git_commit"] = JSONValue(colStr(stmt, 6));
            j["blocks_count"] = JSONValue(sqlite3_column_int64(stmt, 7));
            j["globals_count"] = JSONValue(sqlite3_column_int64(stmt, 8));
            j["tasks_count"] = JSONValue(sqlite3_column_int64(stmt, 9));
            j["hmi_screens_count"] = JSONValue(sqlite3_column_int64(stmt, 10));
            j["mapper_flows_count"] = JSONValue(sqlite3_column_int64(stmt, 11));
            j["notes"] = JSONValue(colStr(stmt, 12));
            j["created_at"] = JSONValue(colStr(stmt, 13));
            j["size_bytes"] = JSONValue(sqlite3_column_int64(stmt, 14));
            arr ~= j;
        }
    }
    return arr;
}

bool getSnapshotById(long id, out JSONValue metaOut, out string payloadOut) {
    synchronized (g_db_mutex) {
        if (g_db is null) return false;
        string sql = `
            SELECT
                id, snapshot_tag, node_uuid, hostname, ip_address, cartridge_sha256, git_commit,
                blocks_count, globals_count, tasks_count, hmi_screens_count, mapper_flows_count,
                notes, created_at, payload_json
            FROM cartridge_snapshots
            WHERE id = ?1 LIMIT 1;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_int64(stmt, 1, id);
        if (sqlite3_step(stmt) != SQLITE_ROW) return false;

        metaOut = parseJSON("{}");
        metaOut["id"] = JSONValue(sqlite3_column_int64(stmt, 0));
        metaOut["snapshot_tag"] = JSONValue(colStr(stmt, 1));
        metaOut["node_uuid"] = JSONValue(colStr(stmt, 2));
        metaOut["hostname"] = JSONValue(colStr(stmt, 3));
        metaOut["ip_address"] = JSONValue(colStr(stmt, 4));
        metaOut["cartridge_sha256"] = JSONValue(colStr(stmt, 5));
        metaOut["git_commit"] = JSONValue(colStr(stmt, 6));
        metaOut["blocks_count"] = JSONValue(sqlite3_column_int64(stmt, 7));
        metaOut["globals_count"] = JSONValue(sqlite3_column_int64(stmt, 8));
        metaOut["tasks_count"] = JSONValue(sqlite3_column_int64(stmt, 9));
        metaOut["hmi_screens_count"] = JSONValue(sqlite3_column_int64(stmt, 10));
        metaOut["mapper_flows_count"] = JSONValue(sqlite3_column_int64(stmt, 11));
        metaOut["notes"] = JSONValue(colStr(stmt, 12));
        metaOut["created_at"] = JSONValue(colStr(stmt, 13));
        payloadOut = colStr(stmt, 14);
        return true;
    }
}

bool deleteSnapshotById(long id) {
    synchronized (g_db_mutex) {
        if (g_db is null) return false;
        sqlite3_stmt* stmt = null;
        string sql = "DELETE FROM cartridge_snapshots WHERE id = ?1;";
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return false;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_int64(stmt, 1, id);
        return sqlite3_step(stmt) == SQLITE_DONE;
    }
}

long insertOtaJob(
    string nodeUuid,
    string hostname,
    string ipAddress,
    string beforeCommit,
    string afterCommit,
    string status,
    long durationMs,
    string logOutput
) {
    synchronized (g_db_mutex) {
        if (g_db is null) return -1;
        string sql = `
            INSERT INTO ota_jobs (
                target_node_uuid, hostname, ip_address, before_commit, after_commit,
                status, duration_ms, log_output, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return -1;
        scope(exit) sqlite3_finalize(stmt);

        string createdAt = nowIsoStr();
        sqlite3_bind_text(stmt, 1, nodeUuid.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, hostname.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, ipAddress.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, beforeCommit.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, afterCommit.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, status.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 7, durationMs);
        sqlite3_bind_text(stmt, 8, logOutput.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, createdAt.toStringz(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE) return -1;
        return sqlite3_last_insert_rowid(g_db);
    }
}

void updateOtaJob(long jobId, string afterCommit, string status, long durationMs, string logOutput) {
    synchronized (g_db_mutex) {
        if (g_db is null) return;
        string sql = `
            UPDATE ota_jobs
            SET after_commit = ?1, status = ?2, duration_ms = ?3, log_output = ?4
            WHERE id = ?5;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return;
        scope(exit) sqlite3_finalize(stmt);

        sqlite3_bind_text(stmt, 1, afterCommit.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, status.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 3, durationMs);
        sqlite3_bind_text(stmt, 4, logOutput.toStringz(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 5, jobId);
        sqlite3_step(stmt);
    }
}

JSONValue[] listOtaJobs(int limit = 50) {
    JSONValue[] arr;
    synchronized (g_db_mutex) {
        if (g_db is null) return arr;
        string sql = `
            SELECT id, target_node_uuid, hostname, ip_address, before_commit, after_commit,
                   status, duration_ms, log_output, created_at
            FROM ota_jobs
            ORDER BY id DESC LIMIT ?1;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return arr;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_int(stmt, 1, limit > 0 ? limit : 50);

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            JSONValue j = parseJSON("{}");
            j["id"] = JSONValue(sqlite3_column_int64(stmt, 0));
            j["target_node_uuid"] = JSONValue(colStr(stmt, 1));
            j["hostname"] = JSONValue(colStr(stmt, 2));
            j["ip_address"] = JSONValue(colStr(stmt, 3));
            j["before_commit"] = JSONValue(colStr(stmt, 4));
            j["after_commit"] = JSONValue(colStr(stmt, 5));
            j["status"] = JSONValue(colStr(stmt, 6));
            long durMs = sqlite3_column_int64(stmt, 7);
            j["duration_ms"] = JSONValue(durMs);
            j["duration_sec"] = JSONValue(cast(double)durMs / 1000.0);
            j["log_output"] = JSONValue(colStr(stmt, 8));
            j["created_at"] = JSONValue(colStr(stmt, 9));
            arr ~= j;
        }
    }
    return arr;
}

JSONValue[] listAuditEvents(int limit = 80) {
    JSONValue[] arr;
    synchronized (g_db_mutex) {
        if (g_db is null) return arr;
        string sql = `
            SELECT id, ts, category, node_name, summary, COALESCE(actor, 'Manager')
            FROM audit_events
            ORDER BY id DESC LIMIT ?1;
        `;
        sqlite3_stmt* stmt = null;
        if (sqlite3_prepare_v2(g_db, sql.toStringz(), -1, &stmt, null) != SQLITE_OK) return arr;
        scope(exit) sqlite3_finalize(stmt);
        sqlite3_bind_int(stmt, 1, limit > 0 ? limit : 80);

        while (sqlite3_step(stmt) == SQLITE_ROW) {
            JSONValue j = parseJSON("{}");
            string tsVal = colStr(stmt, 1);
            string nodeVal = colStr(stmt, 3);
            string actorVal = colStr(stmt, 5);
            if (actorVal.length == 0) actorVal = "Manager";
            j["id"] = JSONValue(sqlite3_column_int64(stmt, 0));
            j["ts"] = JSONValue(tsVal);
            j["created_at"] = JSONValue(tsVal);
            j["category"] = JSONValue(colStr(stmt, 2));
            j["node_name"] = JSONValue(nodeVal);
            j["target"] = JSONValue(nodeVal);
            j["actor"] = JSONValue(actorVal);
            j["summary"] = JSONValue(colStr(stmt, 4));
            arr ~= j;
        }
    }
    return arr;
}

// Build a compact unified diff between two multi-line text strings
string[] buildUnifiedDiffLines(string leftText, string rightText, string itemName) {
    string[] a = leftText.length ? leftText.replace("\r\n", "\n").split("\n") : [];
    string[] b = rightText.length ? rightText.replace("\r\n", "\n").split("\n") : [];
    string[] outLines;
    outLines ~= "--- a/" ~ itemName;
    outLines ~= "+++ b/" ~ itemName;

    size_t n = a.length;
    size_t m = b.length;
    if (n == 0 && m == 0) return outLines;

    if (n * m <= 250_000) {
        size_t cols = m + 1;
        uint[] dp = new uint[(n + 1) * cols];
        for (size_t i = n; i > 0; i--) {
            for (size_t j = m; j > 0; j--) {
                if (a[i - 1] == b[j - 1]) {
                    dp[(i - 1) * cols + (j - 1)] = dp[i * cols + j] + 1;
                } else {
                    uint d1 = dp[i * cols + (j - 1)];
                    uint d2 = dp[(i - 1) * cols + j];
                    dp[(i - 1) * cols + (j - 1)] = d1 >= d2 ? d1 : d2;
                }
            }
        }
        struct EditOp { char kind; string text; size_t lnA; size_t lnB; }
        EditOp[] ops;
        size_t i = 0, j = 0;
        while (i < n && j < m) {
            if (a[i] == b[j]) {
                ops ~= EditOp(' ', a[i], i + 1, j + 1);
                i++; j++;
            } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
                ops ~= EditOp('-', a[i], i + 1, j + 1);
                i++;
            } else {
                ops ~= EditOp('+', b[j], i + 1, j + 1);
                j++;
            }
        }
        while (i < n) { ops ~= EditOp('-', a[i], i + 1, m + 1); i++; }
        while (j < m) { ops ~= EditOp('+', b[j], n + 1, j + 1); j++; }

        bool[] keep = new bool[ops.length];
        enum size_t CTX = 3;
        foreach (idx, op; ops) {
            if (op.kind != ' ') {
                size_t lo = idx > CTX ? idx - CTX : 0;
                size_t hi = min(ops.length - 1, idx + CTX);
                for (size_t k = lo; k <= hi; k++) keep[k] = true;
            }
        }
        bool inHunk = false;
        foreach (idx, op; ops) {
            if (!keep[idx]) {
                inHunk = false;
                continue;
            }
            if (!inHunk) {
                outLines ~= format("@@ -%d +%d @@", op.lnA, op.lnB);
                inHunk = true;
            }
            outLines ~= format("%c%s", op.kind, op.text);
        }
    } else {
        outLines ~= format("@@ -1,%d +1,%d @@", n, m);
        foreach (ln; a) outLines ~= "-" ~ ln;
        foreach (ln; b) outLines ~= "+" ~ ln;
    }
    return outLines;
}

// Compute structural diff between two cartridge snapshot JSON objects
JSONValue computeCartridgeDiff(JSONValue snapA, JSONValue snapB, JSONValue metaA, JSONValue metaB) {
    JSONValue res = parseJSON("{}");
    res["ok"] = JSONValue(true);

    auto makeSideMeta = (JSONValue m, string fallbackLabel) {
        JSONValue sm = m.type == JSONType.object ? m : parseJSON("{}");
        string lbl = jStr(sm, "label");
        if (lbl.length == 0) {
            string tag = jStr(sm, "snapshot_tag");
            string hn = jStr(sm, "hostname");
            long sid = jLong(sm, "id", 0);
            if (sid > 0 && tag.length > 0) {
                lbl = format("Snapshot #%d: %s (%s)", sid, tag, hn.length ? hn : "node");
            } else if (hn.length > 0) {
                lbl = "LIVE: " ~ hn;
            } else {
                lbl = fallbackLabel;
            }
            sm["label"] = JSONValue(lbl);
        }
        return sm;
    };

    JSONValue leftSide = makeSideMeta(metaA, "Left (A)");
    JSONValue rightSide = makeSideMeta(metaB, "Right (B)");
    res["left_meta"] = leftSide;
    res["right_meta"] = rightSide;
    res["left"] = leftSide;
    res["right"] = rightSide;

    // 1. Diff Function Blocks
    JSONValue[string] blocksA;
    JSONValue[string] blocksB;
    string[] allBlockNames;

    if ("blocks" in snapA && snapA["blocks"].type == JSONType.array) {
        foreach (b; snapA["blocks"].array) {
            string nm = jStr(b, "name");
            if (nm.length > 0) {
                blocksA[nm] = b;
                if (!allBlockNames.canFind(nm)) allBlockNames ~= nm;
            }
        }
    }
    if ("blocks" in snapB && snapB["blocks"].type == JSONType.array) {
        foreach (b; snapB["blocks"].array) {
            string nm = jStr(b, "name");
            if (nm.length > 0) {
                blocksB[nm] = b;
                if (!allBlockNames.canFind(nm)) allBlockNames ~= nm;
            }
        }
    }
    sort(allBlockNames);

    JSONValue[] blockDiffs;
    JSONValue[] blkAddedArr, blkRemovedArr, blkModifiedArr;
    long blkAdded = 0, blkModified = 0, blkRemoved = 0, blkUnchanged = 0;
    foreach (nm; allBlockNames) {
        bool inA = (nm in blocksA) !is null;
        bool inB = (nm in blocksB) !is null;
        JSONValue item = parseJSON("{}");
        item["id"] = JSONValue(nm);
        item["name"] = JSONValue(nm);
        if (!inA && inB) {
            blkAdded++;
            auto b = blocksB[nm];
            string codeB = jStr(b, "code");
            auto uLines = buildUnifiedDiffLines("", codeB, nm);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("ADDED");
            item["block_type"] = JSONValue(jStr(b, "block_type", "DLANG"));
            item["allow_remote_rpc"] = JSONValue(jBool(b, "allow_remote_rpc", false));
            item["left"] = parseJSON("{}");
            item["right"] = b;
            item["left_code"] = JSONValue("");
            item["right_code"] = JSONValue(codeB);
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Added function block (" ~ jStr(b, "block_type", "DLANG") ~ ")");
            blockDiffs ~= item;
            blkAddedArr ~= item;
        } else if (inA && !inB) {
            blkRemoved++;
            auto a = blocksA[nm];
            string codeA = jStr(a, "code");
            auto uLines = buildUnifiedDiffLines(codeA, "", nm);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("REMOVED");
            item["block_type"] = JSONValue(jStr(a, "block_type", "DLANG"));
            item["allow_remote_rpc"] = JSONValue(jBool(a, "allow_remote_rpc", false));
            item["left"] = a;
            item["right"] = parseJSON("{}");
            item["left_code"] = JSONValue(codeA);
            item["right_code"] = JSONValue("");
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Removed function block");
            blockDiffs ~= item;
            blkRemovedArr ~= item;
        } else {
            auto a = blocksA[nm];
            auto b = blocksB[nm];
            string codeA = jStr(a, "code");
            string codeB = jStr(b, "code");
            bool rpcA = jBool(a, "allow_remote_rpc", false);
            bool rpcB = jBool(b, "allow_remote_rpc", false);
            string typeA = jStr(a, "block_type", "DLANG");
            string typeB = jStr(b, "block_type", "DLANG");
            string taskA = jStr(a, "task_name", "NONE");
            string taskB = jStr(b, "task_name", "NONE");

            item["block_type"] = JSONValue(typeB);
            item["allow_remote_rpc"] = JSONValue(rpcB);
            item["left"] = a;
            item["right"] = b;
            item["left_code"] = JSONValue(codeA);
            item["right_code"] = JSONValue(codeB);

            if (codeA != codeB || rpcA != rpcB || typeA != typeB || taskA != taskB) {
                blkModified++;
                item["status"] = JSONValue("MODIFIED");
                string[] changes;
                if (codeA != codeB) changes ~= "source code changed";
                if (rpcA != rpcB) changes ~= format("allow_remote_rpc: %s -> %s", rpcA ? "true" : "false", rpcB ? "true" : "false");
                if (typeA != typeB) changes ~= format("type: %s -> %s", typeA, typeB);
                if (taskA != taskB) changes ~= format("task: %s -> %s", taskA, taskB);
                item["summary"] = JSONValue(changes.join(", "));
                string hdrA = format("// type=%s | task=%s | allow_remote_rpc=%s\n%s", typeA, taskA, rpcA ? "true" : "false", codeA);
                string hdrB = format("// type=%s | task=%s | allow_remote_rpc=%s\n%s", typeB, taskB, rpcB ? "true" : "false", codeB);
                auto uLines = buildUnifiedDiffLines(hdrA, hdrB, nm);
                JSONValue[] uArr;
                foreach (ln; uLines) uArr ~= JSONValue(ln);
                item["diff_lines"] = JSONValue(uArr);
                item["unified_diff"] = JSONValue(uLines.join("\n"));
                blkModifiedArr ~= item;
            } else {
                blkUnchanged++;
                item["status"] = JSONValue("UNCHANGED");
                item["summary"] = JSONValue("Identical");
            }
            blockDiffs ~= item;
        }
    }

    // 2. Diff Global Variables
    JSONValue[string] globalsA;
    JSONValue[string] globalsB;
    string[] allGlobalKeys;

    auto extractGlobalKey = (JSONValue g) {
        string k = jStr(g, "key");
        if (k.length > 0) return k;
        string fam = jStr(g, "family", "GENERAL");
        string nm = jStr(g, "name");
        return fam.length > 0 ? (fam ~ "." ~ nm) : nm;
    };

    if ("globals" in snapA && snapA["globals"].type == JSONType.array) {
        foreach (g; snapA["globals"].array) {
            string k = extractGlobalKey(g);
            if (k.length > 0) {
                globalsA[k] = g;
                if (!allGlobalKeys.canFind(k)) allGlobalKeys ~= k;
            }
        }
    }
    if ("globals" in snapB && snapB["globals"].type == JSONType.array) {
        foreach (g; snapB["globals"].array) {
            string k = extractGlobalKey(g);
            if (k.length > 0) {
                globalsB[k] = g;
                if (!allGlobalKeys.canFind(k)) allGlobalKeys ~= k;
            }
        }
    }
    sort(allGlobalKeys);

    JSONValue[] globalDiffs;
    JSONValue[] glbAddedArr, glbRemovedArr, glbModifiedArr;
    long glbAdded = 0, glbModified = 0, glbRemoved = 0, glbUnchanged = 0;
    foreach (k; allGlobalKeys) {
        bool inA = (k in globalsA) !is null;
        bool inB = (k in globalsB) !is null;
        JSONValue item = parseJSON("{}");
        item["id"] = JSONValue(k);
        item["key"] = JSONValue(k);
        if (!inA && inB) {
            glbAdded++;
            auto g = globalsB[k];
            string scB = jStr(g, "access_scope", "private");
            string tpB = jStr(g, "var_type", "str");
            string ivB = jStr(g, "initial_value", jStr(g, "value"));
            string txtB = format("key=%s\ntype=%s\naccess_scope=%s\nvalue=%s", k, tpB, scB, ivB);
            auto uLines = buildUnifiedDiffLines("", txtB, k);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("ADDED");
            item["var_type"] = JSONValue(tpB);
            item["left"] = parseJSON("{}");
            item["right"] = g;
            item["left_scope"] = JSONValue("-");
            item["right_scope"] = JSONValue(scB);
            item["left_val"] = JSONValue("-");
            item["right_val"] = JSONValue(ivB);
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Added global (" ~ tpB ~ ", " ~ scB ~ ")");
            globalDiffs ~= item;
            glbAddedArr ~= item;
        } else if (inA && !inB) {
            glbRemoved++;
            auto g = globalsA[k];
            string scA = jStr(g, "access_scope", "private");
            string tpA = jStr(g, "var_type", "str");
            string ivA = jStr(g, "initial_value", jStr(g, "value"));
            string txtA = format("key=%s\ntype=%s\naccess_scope=%s\nvalue=%s", k, tpA, scA, ivA);
            auto uLines = buildUnifiedDiffLines(txtA, "", k);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("REMOVED");
            item["var_type"] = JSONValue(tpA);
            item["left"] = g;
            item["right"] = parseJSON("{}");
            item["left_scope"] = JSONValue(scA);
            item["right_scope"] = JSONValue("-");
            item["left_val"] = JSONValue(ivA);
            item["right_val"] = JSONValue("-");
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Removed global");
            globalDiffs ~= item;
            glbRemovedArr ~= item;
        } else {
            auto a = globalsA[k];
            auto b = globalsB[k];
            string scA = jStr(a, "access_scope", "private");
            string scB = jStr(b, "access_scope", "private");
            string tpA = jStr(a, "var_type", "str");
            string tpB = jStr(b, "var_type", "str");
            string ivA = jStr(a, "initial_value", jStr(a, "value"));
            string ivB = jStr(b, "initial_value", jStr(b, "value"));

            item["var_type"] = JSONValue(tpB);
            item["left"] = a;
            item["right"] = b;
            item["left_scope"] = JSONValue(scA);
            item["right_scope"] = JSONValue(scB);
            item["left_val"] = JSONValue(ivA);
            item["right_val"] = JSONValue(ivB);

            if (scA != scB || tpA != tpB || ivA != ivB) {
                glbModified++;
                item["status"] = JSONValue("MODIFIED");
                string[] changes;
                if (scA != scB) changes ~= format("scope: %s -> %s", scA, scB);
                if (tpA != tpB) changes ~= format("type: %s -> %s", tpA, tpB);
                if (ivA != ivB) changes ~= format("val: %s -> %s", ivA, ivB);
                item["summary"] = JSONValue(changes.join(", "));
                string txtA = format("key=%s\ntype=%s\naccess_scope=%s\nvalue=%s", k, tpA, scA, ivA);
                string txtB = format("key=%s\ntype=%s\naccess_scope=%s\nvalue=%s", k, tpB, scB, ivB);
                auto uLines = buildUnifiedDiffLines(txtA, txtB, k);
                JSONValue[] uArr;
                foreach (ln; uLines) uArr ~= JSONValue(ln);
                item["diff_lines"] = JSONValue(uArr);
                item["unified_diff"] = JSONValue(uLines.join("\n"));
                glbModifiedArr ~= item;
            } else {
                glbUnchanged++;
                item["status"] = JSONValue("UNCHANGED");
                item["summary"] = JSONValue("Identical");
            }
            globalDiffs ~= item;
        }
    }

    // 3. Diff Master Tasks (keyed by task_name, comparing ONLY static configuration fields — [HIGH-01])
    auto canonicalizeTaskConfig = (JSONValue t) {
        JSONValue c = parseJSON("{}");
        if (t.type != JSONType.object) return c;
        string tn = jStr(t, "task_name", jStr(t, "name"));
        c["task_name"] = JSONValue(tn);
        c["interval_ms"] = JSONValue(jLong(t, "interval_ms", 100));
        if ("rate_val" in t) c["rate_val"] = JSONValue(jDouble(t, "rate_val", 0.0));
        c["display_unit"] = JSONValue(jStr(t, "display_unit", "ms"));
        c["schedule_at"] = JSONValue(jStr(t, "schedule_at", ""));
        c["priority"] = JSONValue(jLong(t, "priority", 0));
        c["enabled"] = JSONValue(jBool(t, "enabled", true));
        c["cpu_core"] = JSONValue(jLong(t, "cpu_core", -1));
        c["owned_families"] = JSONValue(jStr(t, "owned_families", ""));
        c["max_consec_faults"] = JSONValue(jLong(t, "max_consec_faults", 0));
        c["on_fault_block"] = JSONValue(jStr(t, "on_fault_block", ""));
        c["description"] = JSONValue(jStr(t, "description", ""));
        return c;
    };

    JSONValue[string] tasksA;
    JSONValue[string] tasksB;
    string[] allTaskNames;
    if ("tasks" in snapA && snapA["tasks"].type == JSONType.array) {
        foreach (t; snapA["tasks"].array) {
            string nm = jStr(t, "task_name", jStr(t, "name"));
            if (nm.length > 0) {
                tasksA[nm] = canonicalizeTaskConfig(t);
                if (!allTaskNames.canFind(nm)) allTaskNames ~= nm;
            }
        }
    }
    if ("tasks" in snapB && snapB["tasks"].type == JSONType.array) {
        foreach (t; snapB["tasks"].array) {
            string nm = jStr(t, "task_name", jStr(t, "name"));
            if (nm.length > 0) {
                tasksB[nm] = canonicalizeTaskConfig(t);
                if (!allTaskNames.canFind(nm)) allTaskNames ~= nm;
            }
        }
    }
    sort(allTaskNames);

    JSONValue[] taskDiffs;
    JSONValue[] tskAddedArr, tskRemovedArr, tskModifiedArr;
    long tskAdded = 0, tskModified = 0, tskRemoved = 0, tskUnchanged = 0;
    foreach (nm; allTaskNames) {
        bool inA = (nm in tasksA) !is null;
        bool inB = (nm in tasksB) !is null;
        JSONValue item = parseJSON("{}");
        item["id"] = JSONValue(nm);
        item["name"] = JSONValue(nm);
        if (!inA && inB) {
            tskAdded++;
            string sB = tasksB[nm].toPrettyString();
            auto uLines = buildUnifiedDiffLines("", sB, nm);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("ADDED");
            item["left"] = parseJSON("{}");
            item["right"] = tasksB[nm];
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Added task (" ~ jStr(tasksB[nm], "interval_ms", "100") ~ " ms)");
            tskAddedArr ~= item;
        } else if (inA && !inB) {
            tskRemoved++;
            string sA = tasksA[nm].toPrettyString();
            auto uLines = buildUnifiedDiffLines(sA, "", nm);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("REMOVED");
            item["left"] = tasksA[nm];
            item["right"] = parseJSON("{}");
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Removed task");
            tskRemovedArr ~= item;
        } else {
            string sA = tasksA[nm].toPrettyString();
            string sB = tasksB[nm].toPrettyString();
            item["left"] = tasksA[nm];
            item["right"] = tasksB[nm];
            if (sA != sB) {
                tskModified++;
                item["status"] = JSONValue("MODIFIED");
                item["summary"] = JSONValue(format("interval: %s ms -> %s ms", jStr(tasksA[nm], "interval_ms"), jStr(tasksB[nm], "interval_ms")));
                auto uLines = buildUnifiedDiffLines(sA, sB, nm);
                JSONValue[] uArr;
                foreach (ln; uLines) uArr ~= JSONValue(ln);
                item["diff_lines"] = JSONValue(uArr);
                item["unified_diff"] = JSONValue(uLines.join("\n"));
                tskModifiedArr ~= item;
            } else {
                tskUnchanged++;
                item["status"] = JSONValue("UNCHANGED");
                item["summary"] = JSONValue("Identical");
            }
        }
        taskDiffs ~= item;
    }

    // 4. Diff HMI Screens & Deck Layout (supports both JSONType.array and JSONType.object — [HIGH-01])
    void collectHmiItems(JSONValue snap, ref JSONValue[string] outMap, ref string[] namesList) {
        auto addEntry = (string nm, JSONValue val) {
            if (nm.length == 0) nm = "screen";
            outMap[nm] = val;
            if (!namesList.canFind(nm)) namesList ~= nm;
        };

        if ("hmi_screens" in snap && snap["hmi_screens"].type == JSONType.array) {
            foreach (idx, s; snap["hmi_screens"].array) {
                string nm = jStr(s, "name", jStr(s, "title", jStr(s, "id", format("screen_%d", idx))));
                addEntry(nm, s);
            }
            return;
        }
        if ("hmi" in snap && snap["hmi"].type == JSONType.array) {
            foreach (idx, s; snap["hmi"].array) {
                string nm = jStr(s, "name", jStr(s, "title", jStr(s, "id", format("screen_%d", idx))));
                addEntry(nm, s);
            }
            return;
        }

        JSONValue hmiObj = JSONValue(null);
        if ("hmi" in snap && snap["hmi"].type == JSONType.object) {
            hmiObj = snap["hmi"];
        } else if ("hmi_screens" in snap && snap["hmi_screens"].type == JSONType.object) {
            hmiObj = snap["hmi_screens"];
        }
        if (hmiObj.type != JSONType.object) return;

        if ("screens" in hmiObj && hmiObj["screens"].type == JSONType.array && hmiObj["screens"].array.length > 0) {
            foreach (idx, s; hmiObj["screens"].array) {
                string nm = jStr(s, "name", jStr(s, "title", jStr(s, "id", format("screen_%d", idx))));
                addEntry(nm, s);
            }
            return;
        }

        if ("tabs" in hmiObj && hmiObj["tabs"].type == JSONType.array && hmiObj["tabs"].array.length > 0) {
            JSONValue[] allWidgets = ("widgets" in hmiObj && hmiObj["widgets"].type == JSONType.array)
                ? hmiObj["widgets"].array : [];
            bool[] widgetClaimed = new bool[](allWidgets.length);

            foreach (tIdx, tabObj; hmiObj["tabs"].array) {
                string tabId = jStr(tabObj, "id", jStr(tabObj, "tab_id", format("tab_%d", tIdx)));
                string tabTitle = jStr(tabObj, "title", jStr(tabObj, "name", tabId));
                string keyName = tabId.length > 0 && tabTitle != tabId
                    ? format("tab:%s (%s)", tabId, tabTitle)
                    : ("tab:" ~ tabTitle);

                JSONValue[] tabWidgets;
                foreach (wIdx, w; allWidgets) {
                    string wTab = jStr(w, "tab_id", jStr(w, "tab", jStr(w, "page", "")));
                    if (wTab.length > 0 && (wTab == tabId || wTab == tabTitle)) {
                        tabWidgets ~= w;
                        widgetClaimed[wIdx] = true;
                    }
                }
                JSONValue entry = parseJSON("{}");
                entry["tab"] = tabObj;
                entry["widgets"] = JSONValue(tabWidgets);
                addEntry(keyName, entry);
            }

            // Capture deck-level settings + any global/unassigned widgets
            JSONValue deckCfg = parseJSON("{}");
            foreach (k, v; hmiObj.object) {
                if (k == "tabs" || k == "widgets" || k == "was_running") continue;
                deckCfg[k] = v;
            }
            JSONValue[] unassignedWidgets;
            foreach (wIdx, w; allWidgets) {
                if (!widgetClaimed[wIdx]) unassignedWidgets ~= w;
            }
            if (unassignedWidgets.length > 0) {
                deckCfg["global_widgets"] = JSONValue(unassignedWidgets);
            }
            addEntry("hmi_deck_config", deckCfg);
            return;
        }

        // Generic JSONType.object HMI configuration (strip volatile runtime state)
        JSONValue cleanHmi = parseJSON("{}");
        foreach (k, v; hmiObj.object) {
            if (k == "was_running") continue;
            cleanHmi[k] = v;
        }
        if (cleanHmi.object.length > 0) {
            string nm = jStr(cleanHmi, "title", jStr(cleanHmi, "id", "hmi_deck"));
            addEntry(nm, cleanHmi);
        }
    }

    JSONValue[string] screensA;
    JSONValue[string] screensB;
    string[] allScreenNames;
    collectHmiItems(snapA, screensA, allScreenNames);
    collectHmiItems(snapB, screensB, allScreenNames);
    sort(allScreenNames);

    JSONValue[] hmiDiffs;
    JSONValue[] hmiAddedArr, hmiRemovedArr, hmiModifiedArr;
    long hmiAdded = 0, hmiModified = 0, hmiRemoved = 0, hmiUnchanged = 0;
    foreach (nm; allScreenNames) {
        bool inA = (nm in screensA) !is null;
        bool inB = (nm in screensB) !is null;
        JSONValue item = parseJSON("{}");
        item["id"] = JSONValue(nm);
        item["name"] = JSONValue(nm);
        if (!inA && inB) {
            hmiAdded++;
            string sB = screensB[nm].toPrettyString();
            auto uLines = buildUnifiedDiffLines("", sB, nm);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("ADDED");
            item["left"] = parseJSON("{}");
            item["right"] = screensB[nm];
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Added HMI screen / layout");
            hmiAddedArr ~= item;
        } else if (inA && !inB) {
            hmiRemoved++;
            string sA = screensA[nm].toPrettyString();
            auto uLines = buildUnifiedDiffLines(sA, "", nm);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("REMOVED");
            item["left"] = screensA[nm];
            item["right"] = parseJSON("{}");
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Removed HMI screen / layout");
            hmiRemovedArr ~= item;
        } else {
            string sA = screensA[nm].toPrettyString();
            string sB = screensB[nm].toPrettyString();
            item["left"] = screensA[nm];
            item["right"] = screensB[nm];
            if (sA != sB) {
                hmiModified++;
                item["status"] = JSONValue("MODIFIED");
                item["summary"] = JSONValue("HMI widgets or layout updated");
                auto uLines = buildUnifiedDiffLines(sA, sB, nm);
                JSONValue[] uArr;
                foreach (ln; uLines) uArr ~= JSONValue(ln);
                item["diff_lines"] = JSONValue(uArr);
                item["unified_diff"] = JSONValue(uLines.join("\n"));
                hmiModifiedArr ~= item;
            } else {
                hmiUnchanged++;
                item["status"] = JSONValue("UNCHANGED");
                item["summary"] = JSONValue("Identical");
            }
        }
        hmiDiffs ~= item;
    }

    // 5. Diff Process Mapper Flows (mapper_flows / processes — [HIGH-01])
    auto extractMapperArray = (JSONValue snap) {
        if ("mapper_flows" in snap && snap["mapper_flows"].type == JSONType.array && snap["mapper_flows"].array.length > 0) {
            return snap["mapper_flows"].array;
        }
        if ("processes" in snap && snap["processes"].type == JSONType.array) {
            return snap["processes"].array;
        }
        return (JSONValue[]).init;
    };

    auto canonicalizeMapperFlow = (JSONValue p) {
        JSONValue c = parseJSON("{}");
        if (p.type != JSONType.object) return c;
        c["process_id"] = JSONValue(jStr(p, "process_id", jStr(p, "id", "")));
        c["title"] = JSONValue(jStr(p, "title", jStr(p, "name", "")));
        c["family"] = JSONValue(jStr(p, "family", "GENERAL"));
        c["state"] = JSONValue(jStr(p, "state", "ENABLED"));
        c["token_prefix"] = JSONValue(jStr(p, "token_prefix", ""));
        c["mariadb_conn_id"] = JSONValue(jStr(p, "mariadb_conn_id", ""));
        c["mariadb_table"] = JSONValue(jStr(p, "mariadb_table", ""));

        JSONValue[] cleanStations;
        if ("stations" in p && p["stations"].type == JSONType.array) {
            foreach (st; p["stations"].array) {
                if (st.type != JSONType.object) continue;
                JSONValue sc = parseJSON("{}");
                sc["col_id"] = JSONValue(jStr(st, "col_id", ""));
                sc["name"] = JSONValue(jStr(st, "name", ""));
                sc["device_id"] = JSONValue(jStr(st, "device_id", ""));
                sc["ip_address"] = JSONValue(jStr(st, "ip_address", ""));
                sc["icon_type"] = JSONValue(jStr(st, "icon_type", ""));
                cleanStations ~= sc;
            }
        }
        c["stations"] = JSONValue(cleanStations);

        JSONValue[] cleanSteps;
        if ("steps" in p && p["steps"].type == JSONType.array) {
            foreach (stp; p["steps"].array) {
                if (stp.type != JSONType.object) continue;
                JSONValue stc = parseJSON("{}");
                stc["step_num"] = JSONValue(jLong(stp, "step_num", 0));
                stc["title"] = JSONValue(jStr(stp, "title", ""));
                stc["label"] = JSONValue(jStr(stp, "label", ""));
                stc["column_id"] = JSONValue(jStr(stp, "column_id", ""));
                stc["row_id"] = JSONValue(jStr(stp, "row_id", ""));
                stc["advance_mode"] = JSONValue(jStr(stp, "advance_mode", ""));
                stc["condition_expr"] = JSONValue(jStr(stp, "condition_expr", ""));
                stc["rpc_command"] = JSONValue(jStr(stp, "rpc_command", ""));
                stc["duration_ms"] = JSONValue(jLong(stp, "duration_ms", 0));
                stc["timeout_ms"] = JSONValue(jLong(stp, "timeout_ms", 0));
                cleanSteps ~= stc;
            }
        }
        c["steps"] = JSONValue(cleanSteps);
        return c;
    };

    JSONValue[string] mapperA;
    JSONValue[string] mapperB;
    string[] allMapperIds;
    foreach (idx, mf; extractMapperArray(snapA)) {
        string pid = jStr(mf, "process_id", jStr(mf, "id", jStr(mf, "title", format("flow_%d", idx))));
        if (pid.length > 0) {
            mapperA[pid] = canonicalizeMapperFlow(mf);
            if (!allMapperIds.canFind(pid)) allMapperIds ~= pid;
        }
    }
    foreach (idx, mf; extractMapperArray(snapB)) {
        string pid = jStr(mf, "process_id", jStr(mf, "id", jStr(mf, "title", format("flow_%d", idx))));
        if (pid.length > 0) {
            mapperB[pid] = canonicalizeMapperFlow(mf);
            if (!allMapperIds.canFind(pid)) allMapperIds ~= pid;
        }
    }
    sort(allMapperIds);

    JSONValue[] mapperDiffs;
    JSONValue[] mapAddedArr, mapRemovedArr, mapModifiedArr;
    long mapAdded = 0, mapModified = 0, mapRemoved = 0, mapUnchanged = 0;
    foreach (pid; allMapperIds) {
        bool inA = (pid in mapperA) !is null;
        bool inB = (pid in mapperB) !is null;
        JSONValue item = parseJSON("{}");
        item["id"] = JSONValue(pid);
        item["name"] = JSONValue(pid);
        if (!inA && inB) {
            mapAdded++;
            string sB = mapperB[pid].toPrettyString();
            auto uLines = buildUnifiedDiffLines("", sB, pid);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("ADDED");
            item["left"] = parseJSON("{}");
            item["right"] = mapperB[pid];
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Added process mapper flow (" ~ jStr(mapperB[pid], "title", pid) ~ ")");
            mapAddedArr ~= item;
        } else if (inA && !inB) {
            mapRemoved++;
            string sA = mapperA[pid].toPrettyString();
            auto uLines = buildUnifiedDiffLines(sA, "", pid);
            JSONValue[] uArr;
            foreach (ln; uLines) uArr ~= JSONValue(ln);
            item["status"] = JSONValue("REMOVED");
            item["left"] = mapperA[pid];
            item["right"] = parseJSON("{}");
            item["diff_lines"] = JSONValue(uArr);
            item["unified_diff"] = JSONValue(uLines.join("\n"));
            item["summary"] = JSONValue("Removed process mapper flow (" ~ jStr(mapperA[pid], "title", pid) ~ ")");
            mapRemovedArr ~= item;
        } else {
            string sA = mapperA[pid].toPrettyString();
            string sB = mapperB[pid].toPrettyString();
            item["left"] = mapperA[pid];
            item["right"] = mapperB[pid];
            if (sA != sB) {
                mapModified++;
                item["status"] = JSONValue("MODIFIED");
                item["summary"] = JSONValue("Process stations or step pipeline modified");
                auto uLines = buildUnifiedDiffLines(sA, sB, pid);
                JSONValue[] uArr;
                foreach (ln; uLines) uArr ~= JSONValue(ln);
                item["diff_lines"] = JSONValue(uArr);
                item["unified_diff"] = JSONValue(uLines.join("\n"));
                mapModifiedArr ~= item;
            } else {
                mapUnchanged++;
                item["status"] = JSONValue("UNCHANGED");
                item["summary"] = JSONValue("Identical");
            }
        }
        mapperDiffs ~= item;
    }

    long totalChanges = blkAdded + blkModified + blkRemoved
                      + glbAdded + glbModified + glbRemoved
                      + tskAdded + tskModified + tskRemoved
                      + hmiAdded + hmiModified + hmiRemoved
                      + mapAdded + mapModified + mapRemoved;

    JSONValue summaryObj = parseJSON("{}");
    summaryObj["total_changes"] = JSONValue(totalChanges);
    summaryObj["blocks_changes"] = JSONValue(blkAdded + blkModified + blkRemoved);
    summaryObj["globals_changes"] = JSONValue(glbAdded + glbModified + glbRemoved);
    summaryObj["tasks_changes"] = JSONValue(tskAdded + tskModified + tskRemoved);
    summaryObj["hmi_changes"] = JSONValue(hmiAdded + hmiModified + hmiRemoved);
    summaryObj["mapper_changes"] = JSONValue(mapAdded + mapModified + mapRemoved);
    res["summary"] = summaryObj;

    auto makeSectionDiff = (JSONValue[] added, JSONValue[] removed, JSONValue[] modified, long unchangedCnt) {
        JSONValue sec = parseJSON("{}");
        sec["added"] = JSONValue(added);
        sec["removed"] = JSONValue(removed);
        sec["modified"] = JSONValue(modified);
        sec["unchanged_count"] = JSONValue(unchangedCnt);
        return sec;
    };

    res["blocks_diff"] = makeSectionDiff(blkAddedArr, blkRemovedArr, blkModifiedArr, blkUnchanged);
    res["globals_diff"] = makeSectionDiff(glbAddedArr, glbRemovedArr, glbModifiedArr, glbUnchanged);
    res["tasks_diff"] = makeSectionDiff(tskAddedArr, tskRemovedArr, tskModifiedArr, tskUnchanged);
    res["hmi_diff"] = makeSectionDiff(hmiAddedArr, hmiRemovedArr, hmiModifiedArr, hmiUnchanged);
    res["mapper_diff"] = makeSectionDiff(mapAddedArr, mapRemovedArr, mapModifiedArr, mapUnchanged);

    JSONValue counts = parseJSON("{}");
    counts["blocks_added"] = JSONValue(blkAdded);
    counts["blocks_modified"] = JSONValue(blkModified);
    counts["blocks_removed"] = JSONValue(blkRemoved);
    counts["blocks_unchanged"] = JSONValue(blkUnchanged);
    counts["globals_added"] = JSONValue(glbAdded);
    counts["globals_modified"] = JSONValue(glbModified);
    counts["globals_removed"] = JSONValue(glbRemoved);
    counts["globals_unchanged"] = JSONValue(glbUnchanged);
    counts["tasks_added"] = JSONValue(tskAdded);
    counts["tasks_modified"] = JSONValue(tskModified);
    counts["tasks_removed"] = JSONValue(tskRemoved);
    counts["tasks_unchanged"] = JSONValue(tskUnchanged);
    counts["hmi_added"] = JSONValue(hmiAdded);
    counts["hmi_modified"] = JSONValue(hmiModified);
    counts["hmi_removed"] = JSONValue(hmiRemoved);
    counts["hmi_unchanged"] = JSONValue(hmiUnchanged);
    counts["mapper_added"] = JSONValue(mapAdded);
    counts["mapper_modified"] = JSONValue(mapModified);
    counts["mapper_removed"] = JSONValue(mapRemoved);
    counts["mapper_unchanged"] = JSONValue(mapUnchanged);

    res["counts"] = counts;
    res["blocks"] = JSONValue(blockDiffs);
    res["globals"] = JSONValue(globalDiffs);
    res["tasks"] = JSONValue(taskDiffs);
    res["hmi_screens"] = JSONValue(hmiDiffs);
    res["mapper_flows"] = JSONValue(mapperDiffs);
    return res;
}

alias computeSnapshotDiffJson = computeCartridgeDiff;
