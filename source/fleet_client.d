module fleet_client;

import core.stdc.errno : errno, EINTR;
import core.sync.mutex : Mutex;
import core.sys.posix.fcntl : fcntl, F_GETFD, F_SETFD, FD_CLOEXEC;
import core.sys.posix.poll : poll, pollfd, POLLIN, POLLOUT, POLLERR, POLLHUP;
import core.thread : Thread;
import core.time : dur, MonoTime;
import std.algorithm : canFind, min, max;
import std.array : appender, join, split;
import std.conv : to;
import std.digest.sha : sha256Of, toHexString;
import std.format : format;
import std.json;
import std.socket;
import std.stdio : stderr;
import std.string : strip, toLower, toUpper, indexOf, replace, startsWith, endsWith;

import db;

enum int LINUX_MSG_NOSIGNAL = 0x4000;
__gshared Mutex g_scan_mutex;
__gshared Mutex g_blackbox_cache_mutex;
__gshared string[string] g_node_blackbox_summary_json;

private void ensureBlackboxCacheMutex() {
    if (g_blackbox_cache_mutex is null) {
        synchronized {
            if (g_blackbox_cache_mutex is null) {
                g_blackbox_cache_mutex = new Mutex();
            }
        }
    }
}

void cacheNodeBlackboxSummary(string nodeUuid, JSONValue summaryObj) {
    if (nodeUuid.length == 0) return;
    ensureBlackboxCacheMutex();
    try {
        string raw = summaryObj.toString();
        synchronized (g_blackbox_cache_mutex) {
            g_node_blackbox_summary_json[nodeUuid] = raw;
        }
    } catch (Exception) {}
}

JSONValue getCachedBlackboxSummary(string nodeUuid) {
    ensureBlackboxCacheMutex();
    string raw = "";
    synchronized (g_blackbox_cache_mutex) {
        if (auto p = nodeUuid in g_node_blackbox_summary_json) {
            raw = *p;
        }
    }
    if (raw.length > 0) {
        try {
            return parseJSON(raw);
        } catch (Exception) {}
    }
    return parseJSON(`{"mounted":false,"total_events":0,"fault_count":0,"restart_count":0,"items":[]}`);
}

private void ensureScanMutex() {
    if (g_scan_mutex is null) {
        synchronized {
            if (g_scan_mutex is null) {
                g_scan_mutex = new Mutex();
            }
        }
    }
}

private bool isBareCatchAllJson(JSONValue j) {
    if (j.type != JSONType.object) return true;
    return (j.object.length == 1 && ("ok" in j) !is null);
}

// Build ordered per-node authentication candidates:
// 1) Node's own local_api_token
// 2) Node's isolated HMAC-SHA256(g_manager_token, node_uuid) token
// NEVER transmits the raw master g_manager_token to edge nodes ([HIGH-05]).
private string[] candidateNodeTokens(FleetNodeRecord n, string previousMasterToken = "") {
    string[] toks;
    if (n.local_api_token.length >= 16 && n.local_api_token != "***REDACTED***") {
        toks ~= n.local_api_token;
    }
    if (n.node_uuid.length > 0) {
        string hmacTok = deriveNodeManagerToken(n.node_uuid);
        if (hmacTok.length >= 16 && !toks.canFind(hmacTok)) {
            toks ~= hmacTok;
        }
        if (previousMasterToken.length >= 16) {
            string prevHmac = deriveNodeManagerTokenForMaster(previousMasterToken, n.node_uuid);
            if (prevHmac.length >= 16 && !toks.canFind(prevHmac)) {
                toks ~= prevHmac;
            }
        }
    }
    return toks;
}

struct RawHttpResponse {
    bool ok = false;
    int statusCode = 0;
    string bodyStr = "";
    string error = "";
    double latencyMs = 0.0;
}

private ulong monoUs() {
    return (MonoTime.currTime() - MonoTime.zero).total!"usecs";
}

private void setCloexecSocket(Socket s) nothrow {
    if (s is null) return;
    try {
        int fd = cast(int)s.handle();
        if (fd >= 0) {
            int fl = fcntl(fd, F_GETFD);
            if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        }
    } catch (Exception) {}
}

private void safeCloseSocket(Socket s) nothrow {
    if (s is null) return;
    try { s.close(); } catch (Exception) {}
}

// Fast TCP connect probe with millisecond timeout using non-blocking socket + POSIX poll()
bool tcpPortOpen(string host, ushort port, int timeoutMs = 200) {
    if (!isValidIpv4(host, false) || !isValidPort(port)) return false;
    try {
        auto sock = new TcpSocket(AddressFamily.INET);
        setCloexecSocket(sock);
        scope(exit) safeCloseSocket(sock);
        sock.blocking = false;
        auto addr = new InternetAddress(host, port);
        try {
            sock.connect(addr);
        } catch (SocketOSException) {
            // Expected on non-blocking connect
        }

        pollfd pfd;
        pfd.fd = cast(int)sock.handle();
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int rc = 0;
        do {
            pfd.revents = 0;
            rc = poll(&pfd, 1, timeoutMs);
        } while (rc < 0 && errno == EINTR);
        if (rc <= 0) return false;
        if ((pfd.revents & (POLLERR | POLLHUP)) != 0) return false;
        if ((pfd.revents & POLLOUT) != 0) {
            int soErr = -1;
            sock.getOption(SocketOptionLevel.SOCKET, SocketOption.ERROR, soErr);
            return soErr == 0;
        }
        return false;
    } catch (Exception) {
        return false;
    }
}

private string decodeChunkedBody(string raw) {
    auto outBuf = appender!string();
    size_t pos = 0;
    while (pos < raw.length) {
        ptrdiff_t crlf = raw[pos .. $].indexOf("\r\n");
        if (crlf < 0) break;
        string hexLine = raw[pos .. pos + crlf].strip();
        auto semi = hexLine.indexOf(";");
        if (semi >= 0) hexLine = hexLine[0 .. semi].strip();
        if (hexLine.length == 0) {
            pos += crlf + 2;
            continue;
        }
        size_t chunkLen = 0;
        try {
            chunkLen = to!size_t(hexLine, 16);
        } catch (Exception) {
            break;
        }
        pos += crlf + 2;
        if (chunkLen == 0) break;
        if (pos + chunkLen > raw.length) {
            outBuf.put(raw[pos .. $]);
            break;
        }
        outBuf.put(raw[pos .. pos + chunkLen]);
        pos += chunkLen;
        if (pos + 2 <= raw.length && raw[pos .. pos + 2] == "\r\n") {
            pos += 2;
        }
    }
    return outBuf.data;
}

enum size_t MAX_CLIENT_HTTP_RESPONSE_BYTES = 24 * 1024 * 1024; // 24 MB cap

// Single-socket non-blocking connect + monotonic deadline HTTP client ([MED-07], [HIGH-09], [CRIT-04])
RawHttpResponse httpRequest(
    string method,
    string host,
    int port,
    string path,
    string jsonBody = "",
    string mechToken = "",
    int connectTimeoutMs = 600,
    int ioTimeoutMs = 3000,
    bool sendAuth = true
) {
    RawHttpResponse res;
    ulong t0 = monoUs();

    try {
        auto sock = new TcpSocket(AddressFamily.INET);
        setCloexecSocket(sock);
        scope(exit) safeCloseSocket(sock);

        sock.blocking = false;
        auto addr = new InternetAddress(host, cast(ushort)port);
        try {
            sock.connect(addr);
        } catch (SocketOSException) {
            // Expected EINPROGRESS on non-blocking socket
        }

        pollfd pfd;
        pfd.fd = cast(int)sock.handle();
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int prc = 0;
        do {
            pfd.revents = 0;
            prc = poll(&pfd, 1, connectTimeoutMs);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP)) != 0 || (pfd.revents & POLLOUT) == 0) {
            res.error = format("Connection timeout (%s:%d)", host, port);
            res.latencyMs = cast(double)(monoUs() - t0) / 1000.0;
            return res;
        }
        int soErr = -1;
        sock.getOption(SocketOptionLevel.SOCKET, SocketOption.ERROR, soErr);
        if (soErr != 0) {
            res.error = format("Connection refused (%s:%d, err=%d)", host, port, soErr);
            res.latencyMs = cast(double)(monoUs() - t0) / 1000.0;
            return res;
        }

        // Reuse the verified connected socket directly — switch back to blocking with monotonic deadlines
        sock.blocking = true;
        int effIoMs = max(100, ioTimeoutMs);
        sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(effIoMs));
        sock.setOption(SocketOptionLevel.SOCKET, SocketOption.SNDTIMEO, dur!"msecs"(effIoMs));
        ulong deadlineUs = monoUs() + cast(ulong)effIoMs * 1000UL;

        auto reqBuf = appender!string();
        reqBuf.put(format("%s %s HTTP/1.1\r\n", method, path));
        reqBuf.put(format("Host: %s:%d\r\n", host, port));
        reqBuf.put("Connection: close\r\n");
        reqBuf.put("Accept: application/json\r\n");
        if (sendAuth && mechToken.length > 0) {
            reqBuf.put(format("X-Mech-Token: %s\r\n", mechToken));
            reqBuf.put(format("X-Mech-Manager-Token: %s\r\n", mechToken));
        }
        if (jsonBody.length > 0 || method == "POST") {
            reqBuf.put("Content-Type: application/json\r\n");
            reqBuf.put(format("Content-Length: %d\r\n", jsonBody.length));
        }
        reqBuf.put("\r\n");
        if (jsonBody.length > 0) {
            reqBuf.put(jsonBody);
        }

        string payload = reqBuf.data;
        size_t sent = 0;
        while (sent < payload.length) {
            if (monoUs() > deadlineUs) {
                res.error = "HTTP send deadline exceeded";
                res.latencyMs = cast(double)(monoUs() - t0) / 1000.0;
                return res;
            }
            ptrdiff_t n = sock.send(cast(const(void)[])payload[sent .. $], cast(SocketFlags)LINUX_MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            sent += cast(size_t)n;
        }
        if (sent < payload.length) {
            res.error = format("Incomplete HTTP send (%d of %d bytes)", sent, payload.length);
            res.latencyMs = cast(double)(monoUs() - t0) / 1000.0;
            return res;
        }

        auto rxBuf = appender!(char[])();
        char[8192] chunk;
        bool parsedRespHeaders = false;
        ptrdiff_t parsedHdrEnd = -1;
        bool hasContentLength = false;
        size_t expectedContentLength = 0;
        bool isChunkedResp = false;

        while (true) {
            ulong nowUs = monoUs();
            if (nowUs > deadlineUs) {
                if (rxBuf.data.length == 0) {
                    res.error = "HTTP read deadline exceeded";
                    res.latencyMs = cast(double)(nowUs - t0) / 1000.0;
                    return res;
                }
                break;
            }
            long remMs = cast(long)((deadlineUs - nowUs) / 1000UL);
            if (remMs < 50) remMs = 50;
            sock.setOption(SocketOptionLevel.SOCKET, SocketOption.RCVTIMEO, dur!"msecs"(remMs));

            ptrdiff_t n = sock.receive(chunk[]);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (rxBuf.data.length + cast(size_t)n > MAX_CLIENT_HTTP_RESPONSE_BYTES) {
                res.error = "Response exceeded 24 MB safety limit";
                res.latencyMs = cast(double)(monoUs() - t0) / 1000.0;
                return res;
            }
            rxBuf.put(chunk[0 .. cast(size_t)n]);

            if (!parsedRespHeaders) {
                string cur = cast(string)rxBuf.data;
                parsedHdrEnd = cur.indexOf("\r\n\r\n");
                if (parsedHdrEnd >= 0) {
                    parsedRespHeaders = true;
                    string hdrPartTmp = cur[0 .. parsedHdrEnd];
                    foreach (hline; hdrPartTmp.split("\r\n")) {
                        auto cIdx = hline.indexOf(":");
                        if (cIdx > 0) {
                            string hk = hline[0 .. cIdx].strip().toLower();
                            string hv = hline[cIdx + 1 .. $].strip();
                            if (hk == "content-length") {
                                try {
                                    long clVal = to!long(hv);
                                    if (clVal >= 0 && cast(size_t)clVal <= MAX_CLIENT_HTTP_RESPONSE_BYTES) {
                                        hasContentLength = true;
                                        expectedContentLength = cast(size_t)clVal;
                                    }
                                } catch (Exception) {}
                            } else if (hk == "transfer-encoding" && hv.toLower().indexOf("chunked") >= 0) {
                                isChunkedResp = true;
                            }
                        }
                    }
                }
            }

            if (parsedRespHeaders && hasContentLength && !isChunkedResp) {
                size_t totalExpected = cast(size_t)parsedHdrEnd + 4 + expectedContentLength;
                if (rxBuf.data.length >= totalExpected) break;
            }
        }

        res.latencyMs = cast(long)((cast(double)(monoUs() - t0) / 1000.0) * 100.0 + 0.5) / 100.0;
        string raw = cast(string)rxBuf.data;
        if (raw.length == 0) {
            res.error = "Empty HTTP response";
            return res;
        }

        ptrdiff_t hdrEnd = raw.indexOf("\r\n\r\n");
        if (hdrEnd < 0) {
            res.error = "Malformed HTTP response (incomplete headers)";
            return res;
        }
        string headersPart = raw[0 .. hdrEnd];
        string bodyPart = raw[hdrEnd + 4 .. $];

        auto firstLineEnd = headersPart.indexOf("\r\n");
        string statusLine = firstLineEnd >= 0 ? headersPart[0 .. firstLineEnd] : headersPart;
        auto parts = statusLine.split(" ");
        if (parts.length >= 2) {
            try { res.statusCode = to!int(parts[1].strip()); } catch (Exception) { res.statusCode = 0; }
        }

        if (isChunkedResp) {
            res.bodyStr = decodeChunkedBody(bodyPart);
        } else {
            if (hasContentLength && method.toUpper() != "HEAD") {
                if (bodyPart.length < expectedContentLength) {
                    res.ok = false;
                    res.error = format("Truncated HTTP response (%d of %d bytes)", bodyPart.length, expectedContentLength);
                    return res;
                }
                if (bodyPart.length > expectedContentLength) {
                    bodyPart = bodyPart[0 .. expectedContentLength];
                }
            }
            res.bodyStr = bodyPart;
        }

        res.ok = (res.statusCode >= 200 && res.statusCode < 300);
        if (!res.ok && res.error.length == 0) {
            res.error = "HTTP " ~ to!string(res.statusCode);
        }
        return res;
    } catch (Exception e) {
        res.latencyMs = cast(long)((cast(double)(monoUs() - t0) / 1000.0) * 100.0 + 0.5) / 100.0;
        res.error = e.msg;
        return res;
    }
}

// Zero-secret LAN discovery probe — NEVER transmits X-Mech-Manager-Token or X-Mech-Token ([CRIT-04])
bool probeSingleIp(string ip, int port, out JSONValue discOut, out double latencyMs) {
    discOut = parseJSON("{}");
    latencyMs = 0.0;
    auto resp = httpRequest("GET", ip, port, "/api/fleet/discover", "", "", 350, 900, false);
    latencyMs = resp.latencyMs;
    if (!resp.ok || resp.bodyStr.length == 0) return false;
    try {
        auto dj = parseJSON(resp.bodyStr);
        if (dj.type != JSONType.object) return false;
        if (!jBool(dj, "ok", false)) return false;
        if (jStr(dj, "service") != "mech_studio") return false;
        discOut = dj;
        return true;
    } catch (Exception) {
        return false;
    }
}

string inferRoleForHost(string hostname, string currentRole) {
    cast(void)hostname;
    if (currentRole.length > 0) return currentRole;
    return "edge_node";
}

// Parse Function Block code for cross-node RPC references (e.g. dev.rpc_set_global("plc_node", "g.out_pin.one", 1))
private JSONValue[] extractCrossNodeLinksFromBlocks(string sourceHostname, string sourceWgIp, JSONValue blocksArr) {
    JSONValue[] links;
    if (blocksArr.type != JSONType.array) return links;

    string[] helperFns = ["rpc_set_global", "rpc_get_global", "rpc_call"];
    foreach (b; blocksArr.array) {
        string blkName = jStr(b, "name");
        string code = jStr(b, "code");
        if (code.length == 0) continue;

        foreach (line; code.split("\n")) {
            string ln = line.strip();
            if (ln.startsWith("//") || ln.startsWith("#")) continue;
            foreach (fn; helperFns) {
                auto idx = ln.indexOf(fn ~ "(");
                if (idx < 0) continue;
                string after = ln[idx + fn.length + 1 .. $];
                // Extract first two quoted arguments
                string[] quoted;
                size_t p = 0;
                while (p < after.length && quoted.length < 2) {
                    auto q1 = after[p .. $].indexOf("\"");
                    if (q1 < 0) break;
                    size_t start = p + cast(size_t)q1 + 1;
                    if (start >= after.length) break;
                    auto q2 = after[start .. $].indexOf("\"");
                    if (q2 < 0) break;
                    quoted ~= after[start .. start + cast(size_t)q2];
                    p = start + cast(size_t)q2 + 1;
                }
                if (quoted.length >= 2) {
                    JSONValue lk = parseJSON("{}");
                    lk["producer_node"] = JSONValue(sourceHostname);
                    lk["producer_wg_ip"] = JSONValue(sourceWgIp);
                    lk["producer_block"] = JSONValue(blkName);
                    lk["consumer_node"] = JSONValue(quoted[0]);
                    lk["consumer_target"] = JSONValue(quoted[1]);
                    lk["operation"] = JSONValue(fn.toUpper());
                    links ~= lk;
                }
            }
        }
    }
    return links;
}

private RawHttpResponse httpRequestNode(
    string method,
    FleetNodeRecord n,
    string path,
    string jsonBody = "",
    int connectTimeoutMs = 600,
    int ioTimeoutMs = 3000,
    string previousMasterToken = ""
) {
    auto toks = candidateNodeTokens(n, previousMasterToken);
    if (toks.length == 0) {
        return httpRequest(method, n.ip_address, n.port, path, jsonBody, "", connectTimeoutMs, ioTimeoutMs, false);
    }
    RawHttpResponse lastResp;
    foreach (tok; toks) {
        lastResp = httpRequest(method, n.ip_address, n.port, path, jsonBody, tok, connectTimeoutMs, ioTimeoutMs, true);
        if (lastResp.ok || (lastResp.statusCode != 401 && lastResp.statusCode != 403)) {
            return lastResp;
        }
    }
    return lastResp;
}

private string normalizeNicArrayJson(JSONValue rawIfcs, string savedRolesJson, string nodeIpAddr) {
    if (rawIfcs.type != JSONType.array) return "[]";
    JSONValue savedRoles = parseJSON("{}");
    try {
        if (savedRolesJson.length > 0) {
            auto parsed = parseJSON(savedRolesJson);
            if (parsed.type == JSONType.object) savedRoles = parsed;
        }
    } catch (Exception) {}

    JSONValue[] physNics;
    foreach (ifc; rawIfcs.array) {
        if (ifc.type != JSONType.object) continue;
        string ifName = jStr(ifc, "name").strip();
        if (ifName.length == 0 ||
            ifName.startsWith("veth") ||
            ifName.startsWith("br-") ||
            ifName == "docker0" ||
            ifName == "lo" ||
            ifName == "mech0") {
            continue;
        }
        JSONValue nic = parseJSON("{}");
        nic["name"] = JSONValue(ifName);
        nic["label"] = JSONValue(jStr(ifc, "label", ifName));
        nic["mac"] = JSONValue(jStr(ifc, "mac", ""));
        nic["state"] = JSONValue(jStr(ifc, "state", "UP"));
        nic["speed"] = JSONValue(jStr(ifc, "speed", "1000 Mbps"));
        string cidr = jStr(ifc, "ipv4_cidr", jStr(ifc, "ipv4", ""));
        if (cidr.length == 0 && "ips" in ifc && ifc["ips"].type == JSONType.array && ifc["ips"].array.length > 0) {
            cidr = jStr(ifc["ips"].array[0], "cidr", ifc["ips"].array[0].type == JSONType.string ? ifc["ips"].array[0].str : "");
        }
        nic["ipv4_cidr"] = JSONValue(cidr);
        nic["ipv4"] = JSONValue(cidr);

        string assignedRole = jStr(savedRoles, ifName, jStr(ifc, "port_role", jStr(ifc, "role", "")));
        if (!isValidNicPortRole(assignedRole)) {
            if (nodeIpAddr.length > 0 && cidr.indexOf(nodeIpAddr) >= 0) {
                assignedRole = "MESH_CARRIER";
            } else if (ifName.startsWith("wwp") || ifName.startsWith("wan")) {
                assignedRole = "UPSTREAM_WAN";
            } else {
                assignedRole = "FIELD_IO_RAW";
            }
        } else {
            assignedRole = assignedRole.strip().toUpper();
        }
        nic["port_role"] = JSONValue(assignedRole);
        physNics ~= nic;
    }
    return JSONValue(physNics).toString();
}

private string mergeTopologyLinksJson(JSONValue[] primaryLinks, JSONValue[] secondaryLinks) {
    JSONValue[] merged;
    bool[string] seen;
    foreach (arr; [primaryLinks, secondaryLinks]) {
        foreach (lk; arr) {
            if (lk.type != JSONType.object) continue;
            string sig = jStr(lk, "producer_node", jStr(lk, "source_node", "")) ~ "|" ~
                         jStr(lk, "producer_block", jStr(lk, "process_id", "")) ~ "|" ~
                         jStr(lk, "consumer_node", jStr(lk, "target_node", "")) ~ "|" ~
                         jStr(lk, "consumer_target", jStr(lk, "target", "")) ~ "|" ~
                         jStr(lk, "operation", jStr(lk, "protocol", ""));
            if (sig !in seen) {
                seen[sig] = true;
                merged ~= lk;
            }
        }
    }
    return JSONValue(merged).toString();
}

// Poll a single FleetNodeRecord and update ONLY telemetry columns in SQLite ([CRIT-02], [CRIT-05])
FleetNodeRecord pollSingleNode(FleetNodeRecord n, bool fetchFullState = true) {
    if (!isValidIpv4(n.ip_address, false) || !isValidPort(n.port)) {
        n.online = false;
        updateFleetNodeTelemetry(n);
        return n;
    }

    // Never send tokens to unenrolled nodes without a known per-node credential
    if (!n.enrolled && n.local_api_token.length < 16) {
        JSONValue dj;
        double latMs = 0.0;
        if (!probeSingleIp(n.ip_address, n.port, dj, latMs)) {
            n.online = false;
            updateFleetNodeTelemetry(n);
            return n;
        }
        n.online = true;
        n.latency_ms = latMs;
        n.last_seen_ts = nowUnixSec();
        n.last_seen_str = nowIsoStr();
        string uuid = jStr(dj, "node_uuid", n.node_uuid).strip();
        if (uuid.length > 0) n.node_uuid = uuid;
        string hn = jStr(dj, "hostname", n.hostname).strip();
        if (hn.length > 0) n.hostname = hn;
        n.hal_profile = jStr(dj, "hal_profile", n.hal_profile);
        n.git_commit = jStr(dj, "git_commit", jStr(dj, "git_hash", n.git_commit));
        string wgPub = jStr(dj, "wg_public_key", "").strip();
        if (isValidWgPublicKey(wgPub)) n.wg_public_key = wgPub;
        if (n.wg_ip.length == 0) {
            string remWg = jStr(dj, "wg_ip", "").strip();
            if (isValidWgIp(remWg) && !isWgIpTaken(remWg, n.node_uuid, n.ip_address)) {
                n.wg_ip = remWg;
            } else {
                n.wg_ip = allocateNextWgIp(n.hostname, n.ip_address, n.node_uuid);
            }
        }
        updateFleetNodeTelemetry(n);
        getFleetNodeByUuidOrIp(n.node_uuid, n);
        return n;
    }

    JSONValue[] harvestedMapperLinks;
    bool statusParsedOk = false;

    auto stResp = httpRequestNode("GET", n, "/api/fleet/status", "", 450, 1800);
    if (stResp.ok && stResp.bodyStr.length > 0) {
        try {
            auto sj = parseJSON(stResp.bodyStr);
            bool validStatusSchema = sj.type == JSONType.object &&
                !isBareCatchAllJson(sj) &&
                (("node_uuid" in sj) !is null ||
                 ("hostname" in sj) !is null ||
                 ("plc_running" in sj) !is null ||
                 ("loop_ticks" in sj) !is null);
            if (validStatusSchema) {
                statusParsedOk = true;
                n.online = true;
                n.latency_ms = stResp.latencyMs;
                n.last_seen_ts = nowUnixSec();
                n.last_seen_str = nowIsoStr();

                string uuid = jStr(sj, "node_uuid", n.node_uuid).strip();
                if (uuid.length > 0) n.node_uuid = uuid;
                string hn = jStr(sj, "hostname", n.hostname).strip();
                if (hn.length > 0) n.hostname = hn;
                n.hal_profile = jStr(sj, "hal_profile", n.hal_profile);
                n.git_commit = jStr(sj, "git_commit", jStr(sj, "git_hash", n.git_commit));
                n.cartridge_sha256 = jStr(sj, "cartridge_sha256", n.cartridge_sha256);
                n.plc_running = jBool(sj, "plc_running", n.plc_running);
                n.loop_ticks = jLong(sj, "loop_ticks", n.loop_ticks);
                n.scan_time_us = jLong(sj, "scan_time_us", n.scan_time_us);
                n.blocks_count = jLong(sj, "blocks_count", n.blocks_count);
                n.globals_count = jLong(sj, "globals_count", n.globals_count);
                n.devices_count = jLong(sj, "devices_count", n.devices_count);
                n.uptime_sec = jDouble(sj, "uptime_sec", n.uptime_sec);

                string wgPub = jStr(sj, "wg_public_key", "").strip();
                if (isValidWgPublicKey(wgPub)) n.wg_public_key = wgPub;

                long wlp = jLong(sj, "wg_listen_port", n.wg_listen_port);
                if (isValidPort(wlp)) n.wg_listen_port = cast(int)wlp;

                // Keep Mech-Manager authoritative for wg_ip: only adopt sj["wg_ip"] when n.wg_ip is empty
                if (n.wg_ip.length == 0) {
                    string remWgIp = jStr(sj, "wg_ip", "").strip();
                    if (isValidWgIp(remWgIp) && !isWgIpTaken(remWgIp, n.node_uuid, n.ip_address)) {
                        n.wg_ip = remWgIp;
                    } else {
                        n.wg_ip = allocateNextWgIp(n.hostname, n.ip_address, n.node_uuid);
                    }
                }

                string remTok = jStr(sj, "local_api_token", "").strip();
                if (remTok.length >= 16 && remTok != "***REDACTED***") {
                    n.local_api_token = remTok;
                }
                if ("manager_enrolled" in sj && jBool(sj, "manager_enrolled", false)) {
                    n.enrolled = true;
                }

                // Harvest exposed_globals, exposed_blocks, mapper_links, and nic_roles directly from /api/fleet/status
                if ("exposed_globals" in sj && sj["exposed_globals"].type == JSONType.array) {
                    n.exposed_globals_json = sj["exposed_globals"].toString();
                }
                if ("exposed_blocks" in sj && sj["exposed_blocks"].type == JSONType.array) {
                    n.rpc_blocks_json = sj["exposed_blocks"].toString();
                } else if ("rpc_blocks" in sj && sj["rpc_blocks"].type == JSONType.array) {
                    n.rpc_blocks_json = sj["rpc_blocks"].toString();
                }
                if ("mapper_links" in sj && sj["mapper_links"].type == JSONType.array) {
                    harvestedMapperLinks = sj["mapper_links"].array;
                    n.topology_links_json = mergeTopologyLinksJson(harvestedMapperLinks, []);
                }
                if ("nic_roles" in sj && sj["nic_roles"].type == JSONType.array) {
                    string normNics = normalizeNicArrayJson(sj["nic_roles"], n.nic_roles_json, n.ip_address);
                    if (normNics.length > 2) n.nics_json = normNics;
                }
                if ("blackbox_recent_faults" in sj && sj["blackbox_recent_faults"].type == JSONType.object) {
                    cacheNodeBlackboxSummary(n.node_uuid, sj["blackbox_recent_faults"]);
                }
            }
        } catch (Exception e) {
            stderr.writefln("[POLL STATUS PARSE] %s: %s", n.ip_address, e.msg);
            stderr.flush();
        }
    }

    if (!statusParsedOk) {
        auto rpcResp = httpRequestNode("GET", n, "/api/rpc/status", "", 450, 1500);
        if (!rpcResp.ok || rpcResp.bodyStr.length == 0) {
            n.online = false;
            updateFleetNodeTelemetry(n);
            return n;
        }
        try {
            auto rj = parseJSON(rpcResp.bodyStr);
            if (rj.type != JSONType.object || isBareCatchAllJson(rj) ||
                (("plc_running" in rj) is null && ("hostname" in rj) is null && ("status" in rj) is null)) {
                n.online = false;
                updateFleetNodeTelemetry(n);
                return n;
            }
            n.online = true;
            n.latency_ms = rpcResp.latencyMs;
            n.last_seen_ts = nowUnixSec();
            n.last_seen_str = nowIsoStr();
            string hn = jStr(rj, "hostname", n.hostname).strip();
            if (hn.length > 0) n.hostname = hn;
            n.plc_running = jBool(rj, "plc_running", n.plc_running);
        } catch (Exception) {
            n.online = false;
            updateFleetNodeTelemetry(n);
            return n;
        }
    }

    if (n.wg_ip.length == 0) {
        n.wg_ip = allocateNextWgIp(n.hostname, n.ip_address, n.node_uuid);
    }

    if (fetchFullState && n.online) {
        auto stateResp = httpRequestNode("GET", n, "/api/state", "", 500, 2500);
        if (stateResp.ok && stateResp.bodyStr.length > 0) {
            try {
                auto st = parseJSON(stateResp.bodyStr);
                if (st.type == JSONType.object && !isBareCatchAllJson(st)) {
                    string tok = jStr(st, "local_api_token", "").strip();
                    if (tok.length >= 16 && tok != "***REDACTED***") {
                        n.local_api_token = tok;
                    }
                    string gh = jStr(st, "git_commit", jStr(st, "git_hash", "")).strip();
                    if (gh.length > 0) n.git_commit = gh;
                    string br = jStr(st, "git_branch", "").strip();
                    if (br.length > 0) n.git_branch = br;
                    string rem = jStr(st, "git_remote", "").strip();
                    if (rem.length > 0) n.git_remote = rem;
                    if ("plc_running" in st) {
                        n.plc_running = jBool(st, "plc_running", n.plc_running);
                    }

                    // 1. Extract RO / RW globals
                    if ("globals" in st && st["globals"].type == JSONType.array) {
                        JSONValue[] pubGlobals;
                        foreach (g; st["globals"].array) {
                            string sc = jStr(g, "access_scope", "private").toLower();
                            if (sc == "read_only" || sc == "read_write") {
                                JSONValue gi = parseJSON("{}");
                                string fam = jStr(g, "family", "GENERAL");
                                string nm = jStr(g, "name", "");
                                gi["key"] = JSONValue(jStr(g, "key", fam ~ "." ~ nm));
                                gi["family"] = JSONValue(fam);
                                gi["name"] = JSONValue(nm);
                                gi["var_type"] = JSONValue(jStr(g, "var_type", "str"));
                                gi["value"] = JSONValue(jStr(g, "live_value", jStr(g, "value", "")));
                                gi["access_scope"] = JSONValue(sc);
                                gi["quality"] = JSONValue(jStr(g, "quality", "GOOD"));
                                gi["updated_at"] = JSONValue(jStr(g, "updated_at", ""));
                                gi["description"] = JSONValue(jStr(g, "description", ""));
                                pubGlobals ~= gi;
                            }
                        }
                        n.exposed_globals_json = JSONValue(pubGlobals).toString();
                    }

                    // 2. Extract RPC-unlocked function blocks & cross-node topology links
                    if ("blocks" in st && st["blocks"].type == JSONType.array) {
                        JSONValue[] rpcBlocks;
                        foreach (b; st["blocks"].array) {
                            if (jBool(b, "allow_remote_rpc", false)) {
                                JSONValue bi = parseJSON("{}");
                                bi["name"] = JSONValue(jStr(b, "name"));
                                bi["family"] = JSONValue(jStr(b, "family", "GENERAL"));
                                bi["block_type"] = JSONValue(jStr(b, "block_type", "DLANG"));
                                bi["allow_remote_rpc"] = JSONValue(true);
                                bi["last_status"] = JSONValue(jStr(b, "last_status", "OK"));
                                bi["last_duration_ms"] = JSONValue(jDouble(b, "last_duration_ms", 0.0));
                                bi["last_run"] = JSONValue(jStr(b, "last_run", ""));
                                bi["run_count"] = JSONValue(jLong(b, "run_count", 0));
                                bi["description"] = JSONValue(jStr(b, "description", ""));
                                rpcBlocks ~= bi;
                            }
                        }
                        n.rpc_blocks_json = JSONValue(rpcBlocks).toString();

                        auto topoLinks = extractCrossNodeLinksFromBlocks(n.hostname, n.wg_ip, st["blocks"]);
                        n.topology_links_json = mergeTopologyLinksJson(harvestedMapperLinks, topoLinks);
                    }

                    // 3. Extract paired devices summary
                    if ("devices" in st && st["devices"].type == JSONType.array) {
                        JSONValue[] devList;
                        foreach (d; st["devices"].array) {
                            JSONValue di = parseJSON("{}");
                            di["name"] = JSONValue(jStr(d, "name"));
                            di["protocol"] = JSONValue(jStr(d, "protocol"));
                            di["sub_protocol"] = JSONValue(jStr(d, "sub_protocol"));
                            di["comm_method"] = JSONValue(jStr(d, "comm_method"));
                            string addr = jStr(d, "address");
                            di["address"] = JSONValue(addr);
                            di["ip"] = JSONValue(jStr(d, "wg_ip", addr));
                            di["wg_ip"] = JSONValue(jStr(d, "wg_ip", ""));
                            di["port"] = JSONValue(jLong(d, "port", 12000));
                            di["paired"] = JSONValue(jBool(d, "paired", false));
                            string dst = jStr(d, "status", jStr(d, "last_status", "ONLINE"));
                            di["online"] = JSONValue(jBool(d, "online", dst.toUpper() != "OFFLINE" && dst.toUpper() != "ERROR"));
                            di["last_status"] = JSONValue(jStr(d, "last_status", dst));
                            di["last_latency_ms"] = JSONValue(jDouble(d, "last_latency_ms", 0.0));
                            devList ~= di;
                        }
                        n.devices_json = JSONValue(devList).toString();
                    }

                    // 4. Extract physical NICs from system_hw.interfaces and overlay saved nic_roles_json
                    if ("system_hw" in st && st["system_hw"].type == JSONType.object) {
                        auto hw = st["system_hw"];
                        if ("interfaces" in hw && hw["interfaces"].type == JSONType.array) {
                            string normNics = normalizeNicArrayJson(hw["interfaces"], n.nic_roles_json, n.ip_address);
                            if (normNics.length > 2) n.nics_json = normNics;
                        }
                    }
                }
            } catch (Exception e) {
                stderr.writefln("[POLL STATE PARSE] %s: %s", n.ip_address, e.msg);
                stderr.flush();
            }
        }
    }

    updateFleetNodeTelemetry(n);
    getFleetNodeByUuidOrIp(n.node_uuid, n);
    return n;
}

// Poll all nodes in parallel threads using index queue
FleetNodeRecord[] pollAllFleetNodes(bool fetchFullState = true) {
    auto nodes = listFleetNodes();
    if (nodes.length == 0) return nodes;

    Mutex qMutex = new Mutex();
    size_t nextIdx = 0;
    size_t numWorkers = min(nodes.length, cast(size_t)8);
    Thread[] threads;

    for (size_t w = 0; w < numWorkers; w++) {
        auto t = new Thread({
            while (true) {
                FleetNodeRecord item;
                bool hasItem = false;
                synchronized (qMutex) {
                    if (nextIdx < nodes.length) {
                        item = nodes[nextIdx++];
                        hasItem = true;
                    }
                }
                if (!hasItem) break;
                try {
                    pollSingleNode(item, fetchFullState);
                } catch (Exception e) {
                    stderr.writefln("[POLL WORKER ERROR] %s: %s", item.ip_address, e.msg);
                    stderr.flush();
                }
            }
        });
        t.start();
        threads ~= t;
    }
    foreach (t; threads) {
        try {
            t.join();
        } catch (Exception e) {
            stderr.writefln("[POLL JOIN ERROR] %s", e.msg);
            stderr.flush();
        }
    }
    return listFleetNodes();
}

// Zero-secret LAN subnet scanner using GET /api/fleet/discover with sendAuth = false ([CRIT-04], [HIGH-02])
JSONValue scanLanSubnet(string subnetInput = "", int port = 12000) {
    if (!isValidPort(port)) {
        return parseJSON(`{"ok":false,"error":"Invalid TCP scan port (expected 1..65535)"}`);
    }

    ensureScanMutex();
    synchronized (g_scan_mutex) {
        string raw = subnetInput.strip();
        if (raw.length == 0) raw = getLanSubnet();
        if (raw.length == 0) raw = detectHostPrimaryLanPrefix24();

        // Strip CIDR suffix if present (e.g. "192.0.2.0/24" -> "192.0.2")
        auto slashIdx = raw.indexOf("/");
        if (slashIdx > 0) {
            raw = raw[0 .. slashIdx].strip();
            if (raw.endsWith(".0")) raw = raw[0 .. $ - 2];
        }
        if (raw.endsWith(".")) raw = raw[0 .. $ - 1];

        string[] candidateIps;
        auto octets = raw.split(".");
        if (octets.length == 4 && octets[3] != "0" && octets[3] != "*") {
            if (isValidIpv4(raw, false)) {
                candidateIps ~= raw;
            }
        } else if (octets.length >= 3) {
            string prefix = octets[0] ~ "." ~ octets[1] ~ "." ~ octets[2];
            for (int h = 1; h <= 254; h++) {
                string cand = format("%s.%d", prefix, h);
                if (isValidIpv4(cand, false)) {
                    candidateIps ~= cand;
                }
            }
            raw = prefix;
        }

        if (candidateIps.length == 0) {
            return parseJSON(`{"ok":false,"error":"Invalid IPv4 subnet or host address"}`);
        }

        ulong t0 = monoUs();
        Mutex discMutex = new Mutex();
        string[] openIps;

        Mutex idxMutex = new Mutex();
        size_t nextIdx = 0;
        size_t numWorkers = min(candidateIps.length, cast(size_t)32);

        Thread[] workers;
        for (size_t w = 0; w < numWorkers; w++) {
            auto thr = new Thread({
                try {
                    while (true) {
                        string ip = "";
                        synchronized (idxMutex) {
                            if (nextIdx >= candidateIps.length) break;
                            ip = candidateIps[nextIdx++];
                        }
                        if (tcpPortOpen(ip, cast(ushort)port, 160)) {
                            synchronized (discMutex) {
                                openIps ~= ip;
                            }
                        }
                    }
                } catch (Exception e) {
                    stderr.writefln("[SCAN WORKER ERROR] %s", e.msg);
                    stderr.flush();
                }
            });
            thr.start();
            workers ~= thr;
        }

        foreach (thr; workers) {
            try {
                thr.join();
            } catch (Exception e) {
                stderr.writefln("[SCAN JOIN ERROR] %s", e.msg);
                stderr.flush();
            }
        }

        JSONValue[] discoveredArr;
        foreach (ip; openIps) {
            JSONValue dj;
            double latMs = 0.0;
            // Strictly probe unauthenticated zero-secret /api/fleet/discover — NEVER leak tokens to unknown hosts
            if (!probeSingleIp(ip, port, dj, latMs)) {
                continue;
            }

            string discUuid = jStr(dj, "node_uuid").strip();
            string discHost = jStr(dj, "hostname", "Node-" ~ ip.split(".")[$ - 1]).strip();
            string discHal = jStr(dj, "hal_profile", "GENERIC_LINUX_X86").strip();
            string discGit = jStr(dj, "git_commit", "").strip();
            string discWgPub = jStr(dj, "wg_public_key", "").strip();
            if (!isValidWgPublicKey(discWgPub)) discWgPub = "";

            FleetNodeRecord rec;
            bool existedBefore = false;
            if (discUuid.length > 0 && getFleetNodeByUuidOrIp(discUuid, rec)) {
                existedBefore = true;
            } else if (getFleetNodeByUuidOrIp(ip, rec)) {
                existedBefore = true;
            }

            if (!existedBefore) {
                rec.ip_address = ip;
                rec.port = port;
                rec.hmi_port = 12001;
                rec.hostname = discHost;
                rec.node_uuid = discUuid.length > 0 ? discUuid : ("node-" ~ ip.replace(".", "-"));
                rec.hal_profile = discHal;
                rec.git_commit = discGit;
                rec.fleet_role = inferRoleForHost(discHost, "edge_node");
                rec.wg_ip = allocateNextWgIp(discHost, ip, rec.node_uuid);
                rec.wg_public_key = discWgPub;
                rec.enrolled = false;
                rec.authorized_peer = false;
                rec.approval_status = "PENDING";
                rec.online = true;
                rec.latency_ms = latMs;
                rec.last_seen_ts = nowUnixSec();
                rec.last_seen_str = nowIsoStr();
                upsertFleetNode(rec);
            } else {
                rec.ip_address = ip;
                rec.port = port;
                if (discUuid.length > 0) rec.node_uuid = discUuid;
                if (discHost.length > 0) rec.hostname = discHost;
                if (discHal.length > 0) rec.hal_profile = discHal;
                if (discGit.length > 0) rec.git_commit = discGit;
                if (discWgPub.length > 0) rec.wg_public_key = discWgPub;
                rec.online = true;
                rec.latency_ms = latMs;
                rec.last_seen_ts = nowUnixSec();
                rec.last_seen_str = nowIsoStr();
                if (rec.enrolled && rec.local_api_token.length >= 16) {
                    rec = pollSingleNode(rec, true);
                } else {
                    updateFleetNodeTelemetry(rec);
                    getFleetNodeByUuidOrIp(rec.node_uuid, rec);
                }
            }
            discoveredArr ~= fleetNodeToJson(rec);
        }

        double elapsedMs = cast(long)((cast(double)(monoUs() - t0) / 1000.0) * 10.0 + 0.5) / 10.0;
        logAuditEvent(
            "DISCOVERY",
            "LAN Scanner",
            format("Scanned %d host(s) on %s:%d via /api/fleet/discover in %.1f ms — found %d Mech Studio node(s)",
                candidateIps.length, raw, port, elapsedMs, discoveredArr.length)
        );

        JSONValue res = parseJSON("{}");
        res["ok"] = JSONValue(true);
        res["subnet"] = JSONValue(octets.length == 4 ? raw : (raw ~ ".0/24"));
        res["port"] = JSONValue(port);
        res["hosts_probed"] = JSONValue(cast(long)candidateIps.length);
        res["elapsed_ms"] = JSONValue(elapsedMs);
        res["scan_duration_ms"] = JSONValue(elapsedMs);
        res["discovered_count"] = JSONValue(cast(long)discoveredArr.length);
        res["found_count"] = JSONValue(cast(long)discoveredArr.length);
        res["discovered"] = JSONValue(discoveredArr);
        res["nodes"] = JSONValue(discoveredArr);
        return res;
    }
}

// Push NIC port roles & WireGuard (mech0) config to target Mech Studio PLC before committing
bool pushNodeNicRolesAndWgConfig(
    FleetNodeRecord n,
    JSONValue nicRolesObj,
    string wgIp,
    string encMode,
    out string errOut
) {
    errOut = "";
    if (!isValidIpv4(n.ip_address, false) || !isValidPort(n.port)) {
        errOut = "Invalid node IP or port";
        return false;
    }

    JSONValue payload = parseJSON("{}");
    if (nicRolesObj.type == JSONType.object) {
        payload["nic_roles"] = nicRolesObj;
        payload["roles"] = nicRolesObj;
    }
    if (wgIp.length > 0) {
        payload["wg_ip"] = JSONValue(wgIp);
    }
    if (encMode.length > 0) {
        payload["mode"] = JSONValue(encMode);
        payload["wg_mode"] = JSONValue(encMode);
        payload["wg_enabled"] = JSONValue(encMode.toUpper() != "BENCH_BYPASS");
    }

    string bodyStr = payload.toString();
    auto resp = httpRequestNode("POST", n, "/api/network/interfaces/configure", bodyStr, 800, 4000);
    bool validResp = false;
    if (resp.ok && resp.bodyStr.length > 0) {
        try {
            auto rj = parseJSON(resp.bodyStr);
            validResp = rj.type == JSONType.object && !isBareCatchAllJson(rj) && jBool(rj, "ok", false);
        } catch (Exception) {}
    }
    if (!validResp) {
        auto fbResp = httpRequestNode("POST", n, "/api/fleet/nic_roles", bodyStr, 800, 4000);
        if (fbResp.ok && fbResp.bodyStr.length > 0) {
            try {
                auto rj = parseJSON(fbResp.bodyStr);
                if (rj.type == JSONType.object && !isBareCatchAllJson(rj) && jBool(rj, "ok", false)) {
                    return true;
                }
                // Some nodes legitimately acknowledge /api/network/interfaces/configure with {"ok":true,...}
            } catch (Exception) {}
        }
        // Accept resp.ok if HTTP 200 and not an explicit ok:false error
        if (resp.ok) {
            try {
                auto rj = parseJSON(resp.bodyStr);
                if (jBool(rj, "ok", false)) return true;
            } catch (Exception) {}
        }
        resp = fbResp.statusCode != 0 ? fbResp : resp;
    } else {
        return true;
    }

    if (resp.bodyStr.length > 0) {
        try {
            auto rj = parseJSON(resp.bodyStr);
            errOut = jStr(rj, "error", resp.error.length ? resp.error : "Remote NIC config rejected");
        } catch (Exception) {
            errOut = resp.bodyStr;
        }
    } else {
        errOut = resp.error.length ? resp.error : "Remote NIC config failed";
    }
    return false;
}

private bool isValidEnrollResponse(JSONValue rj) {
    if (rj.type != JSONType.object || isBareCatchAllJson(rj)) return false;
    if (!jBool(rj, "ok", false)) return false;
    return ("node_uuid" in rj) !is null ||
           ("local_api_token" in rj) !is null ||
           ("wg_public_key" in rj) !is null ||
           ("manager_enrolled" in rj) !is null ||
           ("enrolled" in rj) !is null;
}

// Enroll a single node with Mech-Manager via POST /api/fleet/enroll ([HIGH-04], [HIGH-05], [CRIT-05])
JSONValue enrollFleetNode(
    string targetKey,
    string roleOverride = "",
    bool triggerPeerSync = true,
    string fallbackAuthToken = ""
) {
    FleetNodeRecord n;
    bool existed = getFleetNodeByUuidOrIp(targetKey, n);
    if (!existed) {
        n.ip_address = targetKey.strip();
        n.port = 12000;
        n.hmi_port = 12001;
        n.hostname = "Node-" ~ n.ip_address;
        n.node_uuid = "node-" ~ n.ip_address.replace(".", "-");
    }

    if (!isValidIpv4(n.ip_address, false) || !isValidPort(n.port)) {
        return parseJSON(`{"ok":false,"error":"Invalid node IPv4 address or TCP port"}`);
    }

    // Verify target is a genuine Mech Studio host via zero-secret /api/fleet/discover before sending credentials
    JSONValue dj;
    double discLat = 0.0;
    if (probeSingleIp(n.ip_address, n.port, dj, discLat)) {
        n.online = true;
        n.latency_ms = discLat;
        string duuid = jStr(dj, "node_uuid", n.node_uuid).strip();
        if (duuid.length > 0) n.node_uuid = duuid;
        string dhn = jStr(dj, "hostname", n.hostname).strip();
        if (dhn.length > 0) n.hostname = dhn;
        n.hal_profile = jStr(dj, "hal_profile", n.hal_profile);
        n.git_commit = jStr(dj, "git_commit", n.git_commit);
        string dwg = jStr(dj, "wg_public_key", "").strip();
        if (isValidWgPublicKey(dwg)) n.wg_public_key = dwg;
    } else if (n.enrolled || n.local_api_token.length >= 16) {
        n = pollSingleNode(n, false);
    } else {
        n.online = false;
    }

    if (!n.online) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["error"] = JSONValue("Verified Mech Studio node not reachable at " ~ n.ip_address ~ ":" ~ to!string(n.port));
        return err;
    }

    if (n.wg_ip.length == 0 || !isValidWgIp(n.wg_ip) || isWgIpTaken(n.wg_ip, n.node_uuid, n.ip_address)) {
        n.wg_ip = allocateNextWgIp(n.hostname, n.ip_address, n.node_uuid);
    }

    string desiredRole = roleOverride.strip().length > 0
        ? roleOverride.strip().toLower()
        : inferRoleForHost(n.hostname, n.fleet_role);
    if (!isValidFleetRole(desiredRole)) {
        return parseJSON(`{"ok":false,"error":"Invalid fleet_role specified"}`);
    }

    string encMode = isValidEncryptionMode(n.encryption_mode) ? n.encryption_mode.strip().toUpper() : "ENABLED";
    int wgPort = isValidPort(n.wg_listen_port) ? n.wg_listen_port : 51820;

    // Issue isolated per-node HMAC-SHA256(g_manager_token, node_uuid) — NEVER raw master g_manager_token
    string preEnrollUuid = n.node_uuid;
    string nodeHmacToken = deriveNodeManagerToken(n.node_uuid);
    string mgrUrl = getManagerUrl();

    JSONValue reqJ = parseJSON("{}");
    reqJ["manager_url"] = JSONValue(mgrUrl);
    reqJ["manager_token"] = JSONValue(nodeHmacToken);
    reqJ["fleet_role"] = JSONValue(desiredRole);
    reqJ["wg_ip"] = JSONValue(n.wg_ip);
    reqJ["wg_listen_port"] = JSONValue(wgPort);
    reqJ["encryption_mode"] = JSONValue(encMode);

    string[] tryTokens;
    if (fallbackAuthToken.strip().length >= 16 && fallbackAuthToken.strip() != "***REDACTED***") {
        tryTokens ~= fallbackAuthToken.strip();
    }
    foreach (ct; candidateNodeTokens(n)) {
        if (!tryTokens.canFind(ct)) tryTokens ~= ct;
    }

    RawHttpResponse resp;
    JSONValue rj = parseJSON("{}");
    bool enrollSchemaOk = false;

    foreach (tok; tryTokens) {
        resp = httpRequest("POST", n.ip_address, n.port, "/api/fleet/enroll", reqJ.toString(), tok, 800, 3500, true);
        if (resp.ok && resp.bodyStr.length > 0) {
            try {
                rj = parseJSON(resp.bodyStr);
                if (isValidEnrollResponse(rj)) {
                    enrollSchemaOk = true;
                    break;
                }
            } catch (Exception) {}
        }
    }

    // Bootstrap path for brand-new unenrolled Mech Studio instances with no local token set yet
    if (!enrollSchemaOk && !n.enrolled) {
        auto bootResp = httpRequest("POST", n.ip_address, n.port, "/api/fleet/enroll", reqJ.toString(), "", 800, 3500, false);
        if (bootResp.ok && bootResp.bodyStr.length > 0) {
            try {
                auto bj = parseJSON(bootResp.bodyStr);
                if (isValidEnrollResponse(bj)) {
                    resp = bootResp;
                    rj = bj;
                    enrollSchemaOk = true;
                }
            } catch (Exception) {}
        } else if (tryTokens.length == 0) {
            resp = bootResp;
        }
    }

    if (!enrollSchemaOk) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        string detail = resp.bodyStr.length ? resp.bodyStr : (resp.error.length ? resp.error : "Invalid or catch-all /api/fleet/enroll response");
        err["error"] = JSONValue("Enroll request failed: " ~ detail);
        return err;
    }

    string uuid = jStr(rj, "node_uuid", n.node_uuid).strip();
    if (uuid.length > 0) n.node_uuid = uuid;
    string hn = jStr(rj, "hostname", n.hostname).strip();
    if (hn.length > 0) n.hostname = hn;
    string tok = jStr(rj, "local_api_token", n.local_api_token).strip();
    if (tok.length >= 16 && tok != "***REDACTED***") n.local_api_token = tok;
    string wgPub = jStr(rj, "wg_public_key", "").strip();
    if (isValidWgPublicKey(wgPub)) n.wg_public_key = wgPub;
    long wlp = jLong(rj, "wg_listen_port", wgPort);
    if (isValidPort(wlp)) n.wg_listen_port = cast(int)wlp;
    string retRole = jStr(rj, "fleet_role", desiredRole).strip().toLower();
    n.fleet_role = isValidFleetRole(retRole) ? retRole : desiredRole;
    n.encryption_mode = encMode;
    n.enrolled = true;
    n.approval_status = "APPROVED";
    n.authorized_peer = true;

    // If enroll discovered a new canonical node_uuid, push the matching per-node HMAC immediately
    if (n.node_uuid != preEnrollUuid && n.local_api_token.length >= 16) {
        reqJ["manager_token"] = JSONValue(deriveNodeManagerToken(n.node_uuid));
        httpRequest("POST", n.ip_address, n.port, "/api/fleet/enroll", reqJ.toString(), n.local_api_token, 800, 3500, true);
    }

    upsertFleetNode(n);
    n = pollSingleNode(n, true);

    logAuditEvent(
        "ENROLL",
        n.hostname,
        format("Enrolled & approved %s (%s, mech0 %s) as %s with isolated per-node HMAC token", n.hostname, n.ip_address, n.wg_ip, n.fleet_role)
    );

    JSONValue syncResult = parseJSON(`{"ok":true}`);
    if (triggerPeerSync && getAutoSyncPeers()) {
        syncResult = syncAllFleetPeers();
    }

    JSONValue outJ = parseJSON("{}");
    outJ["ok"] = JSONValue(true);
    outJ["hostname"] = JSONValue(n.hostname);
    outJ["method"] = JSONValue("API");
    outJ["node"] = fleetNodeToJson(n);
    outJ["peer_sync"] = syncResult;
    return outJ;
}

// Symmetric pairwise peer token: HMAC-SHA256(g_manager_token, "peer-rpc-v1:" ~ min(uuidA,uuidB) ~ ":" ~ max(uuidA,uuidB))
// Ensures peers share a dedicated RPC-only credential and NEVER learn each other's ADMIN local_api_token ([CRIT-01])
private string derivePairwisePeerToken(string uuidA, string uuidB) {
    string a = uuidA.strip();
    string b = uuidB.strip();
    string lo = (a <= b) ? a : b;
    string hi = (a <= b) ? b : a;
    return deriveNodeManagerToken("peer-rpc-v1:" ~ lo ~ ":" ~ hi);
}

private JSONValue[] buildPeerRosterEntriesForNode(string targetUuid, FleetNodeRecord[] approvedNodes) {
    JSONValue[] peerRoster;
    string tgt = targetUuid.strip();
    foreach (m; approvedNodes) {
        JSONValue p = parseJSON("{}");
        string cleanName = m.hostname.strip().toLower().replace(" ", "_").replace("-", "_");
        int wgPort = isValidPort(m.wg_listen_port) ? m.wg_listen_port : 51820;
        string physIp = m.ip_address.strip();
        string pairTok = (m.node_uuid.strip() == tgt)
            ? ""
            : derivePairwisePeerToken(tgt, m.node_uuid);
        p["name"] = JSONValue(cleanName);
        p["peer_name"] = JSONValue(cleanName);
        p["hostname"] = JSONValue(m.hostname);
        p["node_uuid"] = JSONValue(m.node_uuid);
        p["ip"] = JSONValue(physIp);
        p["peer_ip"] = JSONValue(physIp);
        p["physical_endpoint_ip"] = JSONValue(physIp);
        p["address"] = JSONValue(physIp.length > 0 ? physIp : m.wg_ip);
        p["port"] = JSONValue(m.port);
        p["peer_port"] = JSONValue(m.port);
        p["wg_ip"] = JSONValue(m.wg_ip);
        p["wg_listen_port"] = JSONValue(wgPort);
        p["wg_endpoint"] = JSONValue(physIp.length > 0 ? format("%s:%d", physIp, wgPort) : "");
        p["wg_public_key"] = JSONValue(m.wg_public_key);
        p["encryption_mode"] = JSONValue(m.encryption_mode);
        p["approval_status"] = JSONValue("APPROVED");
        p["api_token"] = JSONValue(pairTok);
        p["local_api_token"] = JSONValue(pairTok);
        p["peer_token"] = JSONValue(pairTok);
        p["token"] = JSONValue(pairTok);
        p["fleet_role"] = JSONValue(m.fleet_role);
        p["hal_profile"] = JSONValue(m.hal_profile);
        string epDesc = physIp.length > 0 ? physIp : "DHCP roaming";
        p["description"] = JSONValue(format("WireGuard mech0 Peer (%s @ %s / %s)", m.hostname, m.wg_ip, epDesc));
        peerRoster ~= p;
    }
    return peerRoster;
}

JSONValue[] buildApprovedPeerRosterForNode(string targetUuid) {
    auto nodes = listFleetNodes();
    FleetNodeRecord[] approvedNodes;
    foreach (n; nodes) {
        if (n.approval_status.strip().toUpper() != "APPROVED" || !n.authorized_peer) continue;
        if (n.node_uuid.strip().length == 0) continue;
        if (!isValidWgIp(n.wg_ip)) continue;
        if (!isValidWgPublicKey(n.wg_public_key)) continue;
        approvedNodes ~= n;
    }
    return buildPeerRosterEntriesForNode(targetUuid, approvedNodes);
}

// Distribute the Approved WireGuard (mech0) & X-Mech-Token Peer Roster across all approved online nodes
JSONValue syncAllFleetPeers() {
    auto nodes = pollAllFleetNodes(true);
    FleetNodeRecord[] approvedNodes;

    foreach (n; nodes) {
        if (n.approval_status.strip().toUpper() != "APPROVED" || !n.authorized_peer) continue;
        if (n.node_uuid.strip().length == 0) continue;
        if (!isValidWgIp(n.wg_ip)) continue;
        if (!isValidWgPublicKey(n.wg_public_key)) continue;
        approvedNodes ~= n;
    }

    string mgrUrl = getManagerUrl();
    string wgSubnet = getWgSubnet();

    JSONValue[] nodeResults;
    long totalSynced = 0;

    foreach (n; nodes) {
        if (!n.online) continue;
        if (n.approval_status.strip().toUpper() != "APPROVED" || !n.authorized_peer) continue;

        auto peerRoster = buildPeerRosterEntriesForNode(n.node_uuid, approvedNodes);

        JSONValue nr = parseJSON("{}");
        nr["hostname"] = JSONValue(n.hostname);
        nr["ip_address"] = JSONValue(n.ip_address);
        nr["wg_ip"] = JSONValue(n.wg_ip);

        // Smoothly ensure already-enrolled nodes upgrade their stored manager_token to per-node HMAC
        string nodeHmac = deriveNodeManagerToken(n.node_uuid);
        if (n.local_api_token.length >= 16 && nodeHmac.length >= 16) {
            JSONValue upgJ = parseJSON("{}");
            upgJ["manager_url"] = JSONValue(mgrUrl);
            upgJ["manager_token"] = JSONValue(nodeHmac);
            upgJ["fleet_role"] = JSONValue(n.fleet_role);
            upgJ["wg_ip"] = JSONValue(n.wg_ip);
            upgJ["wg_listen_port"] = JSONValue(isValidPort(n.wg_listen_port) ? n.wg_listen_port : 51820);
            upgJ["encryption_mode"] = JSONValue(isValidEncryptionMode(n.encryption_mode) ? n.encryption_mode : "ENABLED");
            httpRequest("POST", n.ip_address, n.port, "/api/fleet/enroll", upgJ.toString(), n.local_api_token, 700, 2500, true);
        }

        JSONValue payload = parseJSON("{}");
        payload["wg_interface"] = JSONValue("mech0");
        payload["wg_subnet"] = JSONValue(wgSubnet);
        payload["peers"] = JSONValue(peerRoster);
        payload["manager_url"] = JSONValue(mgrUrl);
        payload["manager_token"] = JSONValue(nodeHmac);

        auto resp = httpRequestNode("POST", n, "/api/fleet/sync_peers", payload.toString(), 800, 3500);
        bool syncSchemaOk = false;
        JSONValue rj = parseJSON("{}");
        if (resp.ok && resp.bodyStr.length > 0) {
            try {
                rj = parseJSON(resp.bodyStr);
                syncSchemaOk = rj.type == JSONType.object &&
                    !isBareCatchAllJson(rj) &&
                    jBool(rj, "ok", false) &&
                    (("synced_count" in rj) !is null ||
                     ("peers_synced" in rj) !is null ||
                     ("devices_count" in rj) !is null ||
                     ("wg_interface" in rj) !is null ||
                     ("peers" in rj) !is null);
            } catch (Exception) {}
        }

        if (syncSchemaOk) {
            totalSynced++;
            nr["ok"] = JSONValue(true);
            long defCnt = peerRoster.length > 0 ? cast(long)peerRoster.length - 1 : 0;
            nr["synced_count"] = JSONValue(jLong(rj, "synced_count", jLong(rj, "peers_synced", defCnt)));
            nr["devices_count"] = JSONValue(jLong(rj, "devices_count", n.devices_count));
        } else {
            long hsCount = 0;
            foreach (peerObj; peerRoster) {
                if (jStr(peerObj, "node_uuid") == n.node_uuid) continue;
                if (n.ip_address.length > 0 && jStr(peerObj, "ip") == n.ip_address) continue;
                auto hsResp = httpRequestNode("POST", n, "/api/devices/pair_handshake", peerObj.toString(), 600, 2000);
                if (hsResp.ok && hsResp.bodyStr.length > 0) {
                    try {
                        auto hj = parseJSON(hsResp.bodyStr);
                        if (!isBareCatchAllJson(hj) && jBool(hj, "ok", false)) {
                            hsCount++;
                        }
                    } catch (Exception) {}
                }
            }
            bool fallbackOk = hsCount > 0 || peerRoster.length <= 1;
            nr["ok"] = JSONValue(hsCount > 0);
            nr["synced_count"] = JSONValue(hsCount);
            if (hsCount > 0 || (fallbackOk && resp.ok && !isBareCatchAllJson(rj))) totalSynced++;
        }
        nodeResults ~= nr;
    }

    pollAllFleetNodes(true);

    logAuditEvent(
        "TRUST_MESH",
        "WireGuard mech0 Broker",
        format("Broadcast %d approved WireGuard (mech0) & pairwise X-Mech-Token peer(s) across %d online node(s)", approvedNodes.length, totalSynced)
    );

    JSONValue res = parseJSON("{}");
    res["ok"] = JSONValue(true);
    res["peers_in_roster"] = JSONValue(cast(long)approvedNodes.length);
    res["nodes_updated"] = JSONValue(totalSynced);
    res["synced_nodes"] = JSONValue(nodeResults);
    res["nodes"] = JSONValue(nodeResults);
    res["results"] = JSONValue(nodeResults);
    return res;
}

// Remote PLC Keyswitch Control: RUN | PAUSE | RESTART ([HIGH-03], [CRIT-05])
JSONValue controlNodePlc(string targetKey, string actionStr) {
    FleetNodeRecord n;
    if (!getFleetNodeByUuidOrIp(targetKey, n)) {
        return parseJSON(`{"ok":false,"error":"Target fleet node not found"}`);
    }

    string act = actionStr.strip().toLower();
    if (act != "run" && act != "pause" && act != "stop" && act != "restart") {
        return parseJSON(`{"ok":false,"error":"Invalid PLC action (expected run, pause, or restart)"}`);
    }
    if (act == "stop") act = "pause";

    n = pollSingleNode(n, false);
    if (!n.online) {
        return parseJSON(`{"ok":false,"error":"Target node is offline"}`);
    }

    bool wantRun = (act == "run");
    JSONValue reqJ = parseJSON("{}");
    reqJ["action"] = JSONValue(act);
    reqJ["running"] = JSONValue(wantRun);
    reqJ["enabled"] = JSONValue(wantRun);
    reqJ["cyclic_enabled"] = JSONValue(wantRun);

    // 1. Call POST /api/fleet/plc_control first with strict schema check
    auto resp = httpRequestNode("POST", n, "/api/fleet/plc_control", reqJ.toString(), 700, 3000);
    bool handledDirectly = false;
    if (resp.ok && resp.bodyStr.length > 0) {
        try {
            auto rj = parseJSON(resp.bodyStr);
            if (rj.type == JSONType.object && !isBareCatchAllJson(rj) && jBool(rj, "ok", false) &&
                (("plc_running" in rj) !is null || ("restarting" in rj) !is null || ("cyclic_enabled" in rj) !is null)) {
                handledDirectly = true;
            }
        } catch (Exception) {}
    }

    // 2. Fallback to /api/system/restart or idempotent /api/scheduler/toggle (with cyclic_enabled)
    if (!handledDirectly) {
        if (act == "restart") {
            httpRequestNode("POST", n, "/api/system/restart", "{}", 700, 3000);
            Thread.sleep(dur!"msecs"(1200));
        } else {
            if (n.plc_running != wantRun) {
                httpRequestNode("POST", n, "/api/scheduler/toggle", reqJ.toString(), 700, 2500);
            }
        }
    }

    n = pollSingleNode(n, true);
    logAuditEvent(
        "PLC_KEYSWITCH",
        n.hostname,
        format("Remote PLC keyswitch [%s] executed on %s (%s) -> plc_running=%s",
            act.toUpper(), n.hostname, n.ip_address, n.plc_running ? "true" : "false")
    );

    JSONValue outJ = parseJSON("{}");
    outJ["ok"] = JSONValue(true);
    outJ["action"] = JSONValue(act);
    outJ["hostname"] = JSONValue(n.hostname);
    outJ["plc_running"] = JSONValue(n.plc_running);
    outJ["node"] = fleetNodeToJson(n);
    return outJ;
}

// Fetch live cartridge JSON from a node (with verified schema fallback to /api/state) ([CRIT-05])
bool fetchLiveNodeCartridge(FleetNodeRecord n, out JSONValue snapOut, out string rawJsonOut, out string errOut) {
    errOut = "";
    auto resp = httpRequestNode("GET", n, "/api/fleet/snapshot/export", "", 800, 5000);
    if (resp.ok && resp.bodyStr.length > 0) {
        try {
            auto ej = parseJSON(resp.bodyStr);
            if (ej.type == JSONType.object && !isBareCatchAllJson(ej)) {
                if (("blocks" in ej) !is null && ("globals" in ej) !is null) {
                    snapOut = ej;
                    rawJsonOut = resp.bodyStr;
                    return true;
                }
                if (("snapshot" in ej) !is null && ej["snapshot"].type == JSONType.object &&
                    ("blocks" in ej["snapshot"]) !is null && ("globals" in ej["snapshot"]) !is null) {
                    snapOut = ej["snapshot"];
                    rawJsonOut = snapOut.toString();
                    return true;
                }
            }
        } catch (Exception) {}
    }

    // Fallback to /api/state if /api/fleet/snapshot/export is unavailable or returned catch-all
    resp = httpRequestNode("GET", n, "/api/state", "", 800, 5000);
    if (!resp.ok || resp.bodyStr.length == 0) {
        errOut = "Failed to export cartridge snapshot from " ~ n.hostname ~ ": " ~ resp.error;
        return false;
    }
    try {
        auto sj = parseJSON(resp.bodyStr);
        if (sj.type != JSONType.object || isBareCatchAllJson(sj) || ("blocks" in sj) is null || ("globals" in sj) is null) {
            errOut = "Snapshot payload missing blocks/globals schema from " ~ n.hostname;
            return false;
        }
        snapOut = sj;
        rawJsonOut = resp.bodyStr;
        return true;
    } catch (Exception e) {
        errOut = "Invalid JSON in snapshot export: " ~ e.msg;
        return false;
    }
}

// Pull and store a cartridge snapshot from a node into mech_manager.db ([HIGH-01], [MED-05])
JSONValue pullNodeSnapshot(string targetKey, string tag, string notes) {
    FleetNodeRecord n;
    if (!getFleetNodeByUuidOrIp(targetKey, n)) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["error"] = JSONValue("Unknown fleet node: " ~ targetKey);
        return err;
    }

    JSONValue snapJ;
    string rawJson;
    string errMsg;
    if (!fetchLiveNodeCartridge(n, snapJ, rawJson, errMsg)) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["error"] = JSONValue(errMsg);
        return err;
    }

    // Recursively scrub secrets BEFORE storing snapshot in mech_manager.db ([MED-05])
    snapJ = redactSnapshotSecrets(snapJ);
    rawJson = snapJ.toString();

    string sha = jStr(snapJ, "cartridge_sha256", n.cartridge_sha256);
    if (sha.length == 0) {
        auto digest = sha256Of(cast(const(ubyte)[])rawJson);
        sha = toHexString(digest).idup.toLower();
    }
    string gitC = jStr(snapJ, "git_commit", jStr(snapJ, "git_hash", n.git_commit));

    long blkCount = ("blocks" in snapJ && snapJ["blocks"].type == JSONType.array) ? cast(long)snapJ["blocks"].array.length : n.blocks_count;
    long glbCount = ("globals" in snapJ && snapJ["globals"].type == JSONType.array) ? cast(long)snapJ["globals"].array.length : n.globals_count;
    long tskCount = ("tasks" in snapJ && snapJ["tasks"].type == JSONType.array) ? cast(long)snapJ["tasks"].array.length : 0;
    long hmiCount = countHmiScreensInSnap(snapJ);
    long mapCount = countMapperFlowsInSnap(snapJ);

    string cleanTag = tag.strip();
    if (cleanTag.length == 0) {
        cleanTag = format("%s-%s", n.hostname.toLower(), sha.length >= 8 ? sha[0 .. 8] : "snap");
    }

    long snapId = insertSnapshot(
        cleanTag,
        n.node_uuid,
        n.hostname,
        n.ip_address,
        sha,
        gitC,
        blkCount,
        glbCount,
        tskCount,
        hmiCount,
        notes.strip(),
        rawJson,
        mapCount
    );

    logAuditEvent(
        "SNAPSHOT",
        n.hostname,
        format("Pulled snapshot #%d [%s] from %s (SHA256: %s, %d blocks, %d globals, %d hmi, %d mapper)",
            snapId, cleanTag, n.hostname, sha.length >= 12 ? sha[0 .. 12] : sha, blkCount, glbCount, hmiCount, mapCount)
    );

    JSONValue meta;
    string dummyPayload;
    getSnapshotById(snapId, meta, dummyPayload);

    JSONValue res = parseJSON("{}");
    res["ok"] = JSONValue(snapId > 0);
    res["snapshot_id"] = JSONValue(snapId);
    res["blocks_count"] = JSONValue(blkCount);
    res["globals_count"] = JSONValue(glbCount);
    res["tasks_count"] = JSONValue(tskCount);
    res["hmi_screens_count"] = JSONValue(hmiCount);
    res["mapper_flows_count"] = JSONValue(mapCount);
    res["snapshot"] = meta;
    return res;
}

// Deploy/Rollback a stored snapshot to one or more target nodes via POST /api/fleet/snapshot/deploy ([CRIT-05])
JSONValue deploySnapshotToTargets(long snapshotId, string[] targetKeys, bool autoBackupFirst = true) {
    JSONValue snapMeta;
    string snapPayloadStr;
    if (!getSnapshotById(snapshotId, snapMeta, snapPayloadStr)) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["error"] = JSONValue("Snapshot #" ~ to!string(snapshotId) ~ " not found in vault");
        return err;
    }

    string snapTag = jStr(snapMeta, "snapshot_tag", "snapshot-" ~ to!string(snapshotId));
    JSONValue[] results;
    long successCount = 0;

    foreach (tk; targetKeys) {
        FleetNodeRecord n;
        if (!getFleetNodeByUuidOrIp(tk, n)) {
            JSONValue r = parseJSON("{}");
            r["target"] = JSONValue(tk);
            r["ok"] = JSONValue(false);
            r["error"] = JSONValue("Unknown target node");
            results ~= r;
            continue;
        }

        if (autoBackupFirst && n.online) {
            pullNodeSnapshot(
                n.node_uuid,
                format("pre-deploy-backup-%s", n.hostname.toLower()),
                format("Automatic pre-deploy backup before pushing snapshot #%d (%s)", snapshotId, snapTag)
            );
        }

        auto resp = httpRequestNode("POST", n, "/api/fleet/snapshot/deploy", snapPayloadStr, 1000, 12000);
        bool deploySchemaOk = false;
        JSONValue rj = parseJSON("{}");
        string deployErr = resp.error;
        if (resp.ok && resp.bodyStr.length > 0) {
            try {
                rj = parseJSON(resp.bodyStr);
                if (rj.type == JSONType.object && !isBareCatchAllJson(rj) && jBool(rj, "ok", false) &&
                    (("blocks_restored" in rj) !is null ||
                     ("globals_restored" in rj) !is null ||
                     ("cartridge_sha256" in rj) !is null ||
                     ("deployed" in rj) !is null ||
                     ("restored" in rj) !is null ||
                     ("blocks_count" in rj) !is null)) {
                    deploySchemaOk = true;
                } else if (isBareCatchAllJson(rj)) {
                    deployErr = "Target returned catch-all response on /api/fleet/snapshot/deploy (endpoint unimplemented on node)";
                } else {
                    deployErr = jStr(rj, "error", "Snapshot deploy verification failed");
                }
            } catch (Exception e) {
                deployErr = "Invalid JSON response from /api/fleet/snapshot/deploy: " ~ e.msg;
            }
        } else if (resp.bodyStr.length > 0) {
            deployErr = resp.bodyStr;
        }

        JSONValue r = parseJSON("{}");
        r["node_uuid"] = JSONValue(n.node_uuid);
        r["hostname"] = JSONValue(n.hostname);
        r["ip_address"] = JSONValue(n.ip_address);
        r["ok"] = JSONValue(deploySchemaOk);
        if (deploySchemaOk) {
            successCount++;
            r["response"] = rj;
            pollSingleNode(n, true);
            logAuditEvent(
                "SNAPSHOT",
                n.hostname,
                format("Deployed snapshot #%d [%s] to %s (%s)", snapshotId, snapTag, n.hostname, n.ip_address)
            );
        } else {
            r["error"] = JSONValue(deployErr);
            logAuditEvent(
                "SNAPSHOT",
                n.hostname,
                format("FAILED deploying snapshot #%d [%s] to %s: %s", snapshotId, snapTag, n.hostname, deployErr)
            );
        }
        results ~= r;
    }

    JSONValue outJ = parseJSON("{}");
    outJ["ok"] = JSONValue(successCount > 0 && successCount == cast(long)targetKeys.length);
    outJ["snapshot_id"] = JSONValue(snapshotId);
    outJ["snapshot_tag"] = JSONValue(snapTag);
    outJ["deployed_count"] = JSONValue(successCount);
    outJ["results"] = JSONValue(results);
    return outJ;
}

// Check git alignment across the fleet via /api/system/check_update
JSONValue checkFleetGitAlignment() {
    auto nodes = listFleetNodes();
    string originMainCommit = "";
    JSONValue[] nodeStatuses;

    foreach (n; nodes) {
        JSONValue ns = parseJSON("{}");
        ns["node_uuid"] = JSONValue(n.node_uuid);
        ns["hostname"] = JSONValue(n.hostname);
        ns["ip_address"] = JSONValue(n.ip_address);
        ns["fleet_role"] = JSONValue(n.fleet_role);
        ns["online"] = JSONValue(n.online);
        ns["local_hash"] = JSONValue(n.git_commit);
        ns["remote_hash"] = JSONValue(n.git_commit);
        ns["behind_count"] = JSONValue(0);
        ns["update_available"] = JSONValue(false);
        ns["drifted"] = JSONValue(false);
        ns["changelog"] = JSONValue("");

        if (n.online) {
            auto resp = httpRequestNode("GET", n, "/api/system/check_update", "", 800, 6000);
            if (resp.ok && resp.bodyStr.length > 0) {
                try {
                    auto cj = parseJSON(resp.bodyStr);
                    if (cj.type == JSONType.object && !isBareCatchAllJson(cj)) {
                        string lh = jStr(cj, "local_hash", n.git_commit);
                        string rh = jStr(cj, "remote_hash", lh);
                        long behind = jLong(cj, "behind_count", 0);
                        if (rh.length > 0 && originMainCommit.length == 0) {
                            originMainCommit = rh;
                        }
                        ns["local_hash"] = JSONValue(lh);
                        ns["remote_hash"] = JSONValue(rh);
                        ns["behind_count"] = JSONValue(behind);
                        ns["update_available"] = JSONValue(behind > 0 || (rh.length > 0 && lh != rh));
                        ns["changelog"] = JSONValue(jStr(cj, "changelog", ""));
                        ns["remote_url"] = JSONValue(jStr(cj, "remote_url", getForgejoUrl()));

                        n.git_commit = lh;
                        n.git_behind = behind;
                        n.git_remote = jStr(cj, "remote_url", n.git_remote);
                        updateFleetNodeTelemetry(n);
                    }
                } catch (Exception) {}
            }
        }
        nodeStatuses ~= ns;
    }

    if (originMainCommit.length == 0 && nodes.length > 0) {
        originMainCommit = nodes[0].git_commit;
    }

    bool allAligned = true;
    long driftedCount = 0;
    foreach (ref ns; nodeStatuses) {
        if (jBool(ns, "online", false)) {
            string lh = jStr(ns, "local_hash");
            if (originMainCommit.length > 0 && lh != originMainCommit) {
                allAligned = false;
                driftedCount++;
                ns["drifted"] = JSONValue(true);
                ns["aligned"] = JSONValue(false);
            } else {
                ns["drifted"] = JSONValue(false);
                ns["aligned"] = JSONValue(true);
            }
        }
    }

    JSONValue res = parseJSON("{}");
    res["ok"] = JSONValue(true);
    res["origin_main_commit"] = JSONValue(originMainCommit);
    res["reference_commit"] = JSONValue(originMainCommit);
    res["forgejo_url"] = JSONValue(getForgejoUrl());
    res["all_aligned"] = JSONValue(allAligned);
    res["aligned"] = JSONValue(allAligned);
    res["drifted_count"] = JSONValue(driftedCount);
    res["nodes"] = JSONValue(nodeStatuses);
    return res;
}

private bool isValidOtaResponse(JSONValue rj) {
    if (rj.type != JSONType.object || isBareCatchAllJson(rj)) return false;
    return ("log" in rj) !is null ||
           ("output" in rj) !is null ||
           ("git_commit" in rj) !is null ||
           ("git_hash" in rj) !is null ||
           ("updated" in rj) !is null ||
           ("restarting" in rj) !is null ||
           ("error" in rj) !is null;
}

// Trigger an OTA rebuild on a single node and verify it comes back online ([CRIT-05])
JSONValue triggerNodeOta(string targetKey) {
    FleetNodeRecord n;
    if (!getFleetNodeByUuidOrIp(targetKey, n)) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["error"] = JSONValue("Unknown fleet node: " ~ targetKey);
        return err;
    }

    n = pollSingleNode(n, false);
    string beforeCommit = n.git_commit;
    ulong t0 = monoUs();

    long jobId = insertOtaJob(
        n.node_uuid,
        n.hostname,
        n.ip_address,
        beforeCommit,
        beforeCommit,
        "RUNNING",
        0,
        "Starting OTA git pull + ldc2 rebuild on " ~ n.hostname ~ " (" ~ n.ip_address ~ ")..."
    );

    enum int OTA_BUILD_TIMEOUT_MS = 420_000;
    JSONValue otaReq = parseJSON(`{"branch":"main"}`);
    auto resp = httpRequestNode("POST", n, "/api/fleet/ota", otaReq.toString(), 1000, OTA_BUILD_TIMEOUT_MS);
    bool schemaOk = false;
    JSONValue rj = parseJSON("{}");
    if (resp.ok && resp.bodyStr.length > 0) {
        try {
            rj = parseJSON(resp.bodyStr);
            schemaOk = isValidOtaResponse(rj);
        } catch (Exception) {}
    }

    // Fallback to legacy /api/system/update only on 404 OR bare {"ok":true} catch-all
    if (!schemaOk && (resp.statusCode == 404 || (resp.ok && isBareCatchAllJson(rj)))) {
        auto fbResp = httpRequestNode("POST", n, "/api/system/update", "{}", 1000, OTA_BUILD_TIMEOUT_MS);
        if (fbResp.statusCode != 0) {
            resp = fbResp;
            if (resp.bodyStr.length > 0) {
                try {
                    rj = parseJSON(resp.bodyStr);
                    schemaOk = isValidOtaResponse(rj);
                } catch (Exception) {}
            }
        }
    }

    string buildLog = resp.bodyStr;
    string afterCommit = beforeCommit;
    bool buildOk = false;

    if (schemaOk) {
        buildOk = jBool(rj, "ok", resp.ok);
        buildLog = jStr(rj, "log", jStr(rj, "output", jStr(rj, "error", resp.bodyStr)));
        afterCommit = jStr(rj, "git_commit", jStr(rj, "git_hash", beforeCommit));
    } else if (!resp.ok) {
        buildLog = "OTA HTTP request error: " ~ (resp.bodyStr.length ? resp.bodyStr : resp.error);
    } else {
        buildLog = "OTA endpoint returned unverified catch-all response: " ~ resp.bodyStr;
    }

    if (buildOk) {
        Thread.sleep(dur!"msecs"(2000));
        for (int attempt = 0; attempt < 20; attempt++) {
            auto polled = pollSingleNode(n, true);
            if (polled.online && (afterCommit.length == 0 || polled.git_commit == afterCommit || attempt >= 8)) {
                n = polled;
                if (n.git_commit.length > 0) afterCommit = n.git_commit;
                break;
            }
            Thread.sleep(dur!"msecs"(800));
        }
    }

    long durationMs = cast(long)((monoUs() - t0) / 1000);
    string finalStatus = (buildOk && n.online) ? "PASS" : "FAIL";
    updateOtaJob(jobId, afterCommit, finalStatus, durationMs, buildLog);

    logAuditEvent(
        "OTA",
        n.hostname,
        format("OTA rebuild on %s (%s): %s [%s -> %s in %d ms]",
            n.hostname, n.ip_address, finalStatus, beforeCommit, afterCommit, durationMs)
    );

    JSONValue res = parseJSON("{}");
    res["ok"] = JSONValue(finalStatus == "PASS");
    res["job_id"] = JSONValue(jobId);
    res["hostname"] = JSONValue(n.hostname);
    res["ip_address"] = JSONValue(n.ip_address);
    res["before_commit"] = JSONValue(beforeCommit);
    res["after_commit"] = JSONValue(afterCommit);
    res["status"] = JSONValue(finalStatus);
    res["duration_ms"] = JSONValue(durationMs);
    res["log"] = JSONValue(buildLog);
    return res;
}

// Commissioning Test Write for RW global on a node
JSONValue brokerSetGlobal(string targetKey, string globalKey, string newValue) {
    FleetNodeRecord n;
    if (!getFleetNodeByUuidOrIp(targetKey, n)) {
        return parseJSON(`{"ok":false,"error":"Target node not found"}`);
    }
    JSONValue reqJ = parseJSON("{}");
    reqJ["action"] = JSONValue("set");
    reqJ["name"] = JSONValue(globalKey);
    reqJ["value"] = JSONValue(newValue);

    auto resp = httpRequestNode("POST", n, "/api/rpc/gvl", reqJ.toString(), 600, 2500);

    pollSingleNode(n, true);
    logAuditEvent("COMMISSIONING", n.hostname, format("Commissioning write %s = '%s' on %s", globalKey, newValue, n.hostname));

    if (resp.bodyStr.length > 0) {
        try {
            auto rj = parseJSON(resp.bodyStr);
            if (rj.type == JSONType.object && !isBareCatchAllJson(rj)) {
                rj["latency_ms"] = JSONValue(resp.latencyMs);
                rj["http_status"] = JSONValue(resp.statusCode);
                rj["response"] = parseJSON(resp.bodyStr);
                return rj;
            }
        } catch (Exception) {}
    }
    JSONValue err = parseJSON("{}");
    err["ok"] = JSONValue(false);
    err["http_status"] = JSONValue(resp.statusCode);
    err["latency_ms"] = JSONValue(resp.latencyMs);
    err["error"] = JSONValue(resp.error.length ? resp.error : "Unverified or empty response from /api/rpc/gvl");
    return err;
}

// Commissioning Test Execution for RPC Function Block on a node ([HIGH-03])
JSONValue brokerCallRpc(string targetKey, string blockName, string argsStr) {
    FleetNodeRecord n;
    if (!getFleetNodeByUuidOrIp(targetKey, n)) {
        return parseJSON(`{"ok":false,"error":"Target node not found"}`);
    }

    string trimmedArgs = argsStr.strip();
    JSONValue parsedArgs = parseJSON("{}");
    bool hasJsonArgs = false;
    if (trimmedArgs.length > 0) {
        try {
            auto tmp = parseJSON(trimmedArgs);
            if (tmp.type == JSONType.object || tmp.type == JSONType.array) {
                parsedArgs = tmp;
                hasJsonArgs = true;
            }
        } catch (Exception) {}
    }

    JSONValue reqJ = parseJSON("{}");
    reqJ["block"] = JSONValue(blockName);
    reqJ["name"] = JSONValue(blockName);
    reqJ["test_args"] = hasJsonArgs ? parsedArgs : JSONValue(trimmedArgs);
    if (hasJsonArgs && parsedArgs.type == JSONType.object) {
        reqJ["args"] = parsedArgs;
        reqJ["kwargs"] = parsedArgs;
        reqJ["inputs"] = parsedArgs;
    } else if (hasJsonArgs && parsedArgs.type == JSONType.array) {
        reqJ["args"] = parsedArgs;
    }
    reqJ["rpc_depth"] = JSONValue(1);

    auto resp = httpRequestNode("POST", n, "/api/rpc/call", reqJ.toString(), 600, 3500);

    pollSingleNode(n, true);
    logAuditEvent("COMMISSIONING", n.hostname, format("Executed remote RPC block '%s(%s)' on %s (%.2f ms)", blockName, trimmedArgs, n.hostname, resp.latencyMs));

    if (resp.bodyStr.length > 0) {
        try {
            auto rj = parseJSON(resp.bodyStr);
            if (rj.type == JSONType.object && !isBareCatchAllJson(rj)) {
                rj["latency_ms"] = JSONValue(resp.latencyMs);
                rj["http_status"] = JSONValue(resp.statusCode);
                rj["hostname"] = JSONValue(n.hostname);
                rj["response"] = parseJSON(resp.bodyStr);
                return rj;
            }
        } catch (Exception) {}
    }
    JSONValue err = parseJSON("{}");
    err["ok"] = JSONValue(false);
    err["http_status"] = JSONValue(resp.statusCode);
    err["error"] = JSONValue(resp.error.length ? resp.error : "Unverified or empty response from /api/rpc/call");
    err["latency_ms"] = JSONValue(resp.latencyMs);
    return err;
}

// Fetch live /dev/shm/mech_blackbox Flight Recorder entries from a fleet node
JSONValue fetchNodeBlackbox(string targetKey, int limit = 60) {
    FleetNodeRecord n;
    if (!getFleetNodeByUuidOrIp(targetKey, n)) {
        return parseJSON(`{"ok":false,"error":"Target node not found"}`);
    }
    if (limit < 1) limit = 1;
    if (limit > 500) limit = 500;
    auto resp = httpRequestNode("GET", n, format("/api/diagnostics/blackbox?limit=%d", limit), "", 600, 2500);
    if (resp.ok && resp.bodyStr.length > 0) {
        try {
            auto rj = parseJSON(resp.bodyStr);
            if (rj.type == JSONType.object && !isBareCatchAllJson(rj)) {
                rj["node_uuid"] = JSONValue(n.node_uuid);
                rj["hostname"] = JSONValue(n.hostname);
                rj["latency_ms"] = JSONValue(resp.latencyMs);
                return rj;
            }
        } catch (Exception) {}
    }
    JSONValue err = parseJSON("{}");
    err["ok"] = JSONValue(false);
    err["node_uuid"] = JSONValue(n.node_uuid);
    err["hostname"] = JSONValue(n.hostname);
    err["http_status"] = JSONValue(resp.statusCode);
    err["error"] = JSONValue(resp.error.length ? resp.error : "Target node does not yet expose /api/diagnostics/blackbox or is offline");
    return err;
}

string resolveFleetAptHelperPath() nothrow {
    import std.file : exists;
    import std.path : buildPath;
    string[] cands = [
        buildPath(managerRootDir(), "mech-fleet-apt"),
        buildPath(managerRootDir(), "scripts/mech-fleet-apt"),
        "/usr/lib/mech/mech-manager/mech-fleet-apt",
        "/usr/bin/mech-fleet-apt"
    ];
    foreach (c; cands) {
        try {
            if (c.length > 0 && exists(c)) return c;
        } catch (Exception) {}
    }
    return "/usr/lib/mech/mech-manager/mech-fleet-apt";
}

// Execute Fleet APT Enrollment, Status, or Upgrade via mech-fleet-apt helper
JSONValue runFleetAptAction(
    string action,
    string target,
    string packagesCsv = "",
    string sshUser = "",
    string suite = "",
    bool dryRun = false
) {
    import std.file : exists;
    import std.process : execute;

    string cleanAct = action.strip().toLower();
    if (cleanAct != "enroll" && cleanAct != "status" && cleanAct != "upgrade") {
        return parseJSON(`{"ok":false,"error":"Unsupported APT action (expected enroll, status, or upgrade)"}`);
    }
    string cleanTarget = target.strip();
    if (cleanTarget.length == 0) {
        return parseJSON(`{"ok":false,"error":"Target node (hostname, UUID, IP, or ALL) is required"}`);
    }

    string helper = resolveFleetAptHelperPath();
    if (!exists(helper)) {
        JSONValue e = parseJSON("{}");
        e["ok"] = JSONValue(false);
        e["error"] = JSONValue("mech-fleet-apt helper not found at " ~ helper);
        return e;
    }

    string effSuite = suite.strip().length > 0 ? suite.strip() : g_apt_suite;
    string[] cmd = [
        "python3", helper, cleanAct,
        "--target", cleanTarget,
        "--db", g_db_path,
        "--apt-url", g_forgejo_apt_url,
        "--suite", effSuite,
        "--json"
    ];
    if (packagesCsv.strip().length > 0) {
        cmd ~= ["--packages", packagesCsv.strip()];
    }
    if (sshUser.strip().length > 0) {
        cmd ~= ["--ssh-user", sshUser.strip()];
    }
    if (dryRun) {
        cmd ~= "--dry-run";
    }

    try {
        auto res = execute(cmd);
        try {
            auto j = parseJSON(res.output.strip());
            if (!dryRun) {
                logAuditEvent(
                    "APT_FLEET",
                    cleanTarget,
                    format("Fleet APT %s (%s) -> ok=%s", cleanAct, effSuite, jBool(j, "ok", res.status == 0)),
                    "admin"
                );
            }
            return j;
        } catch (Exception) {
            JSONValue fb = parseJSON("{}");
            fb["ok"] = JSONValue(res.status == 0);
            fb["exit_code"] = JSONValue(cast(long)res.status);
            fb["output"] = JSONValue(res.output.strip());
            return fb;
        }
    } catch (Exception e) {
        JSONValue err = parseJSON("{}");
        err["ok"] = JSONValue(false);
        err["error"] = JSONValue("Failed to invoke mech-fleet-apt: " ~ e.msg);
        return err;
    }
}
