module main;

import core.sys.posix.signal : signal, SIGPIPE, SIG_IGN;
import core.sys.posix.sys.stat : stat_t, stat;
import core.sys.posix.unistd : _exit;
import core.thread : Thread;
import core.time : dur;
import std.conv : to, octal;
import std.file : exists, thisExePath, mkdirRecurse, rmdirRecurse, write;
import std.format : format;
import std.json;
import std.path : buildPath, dirName;
import std.process : environment;
import std.stdio : writeln, writefln, stdout, stderr;
import std.string : strip, toLower, toUpper, startsWith, toStringz, fromStringz, indexOf;

import db;
import fleet_client;
import http_server;

private extern(C) char* mkdtemp(char* templ) nothrow @nogc;

private void cleanupMgrSelfTest(string workDir) nothrow {
    try {
        if (g_db !is null) {
            sqlite3_close(g_db);
            g_db = null;
        }
        if (exists(workDir)) rmdirRecurse(workDir);
    } catch (Throwable) {}
}

int runManagerSelfTest() {
    char[64] tmplBuf = 0;
    string tmplStr = "/tmp/mech_mgr_selftest_XXXXXX";
    tmplBuf[0 .. tmplStr.length] = tmplStr[];
    char* mkRes = mkdtemp(tmplBuf.ptr);
    if (mkRes is null) {
        stderr.writeln("[FAIL] mkdtemp failed");
        return 1;
    }
    string workDir = fromStringz(mkRes).idup;
    scope(exit) cleanupMgrSelfTest(workDir);

    string execRoot = buildPath(workDir, "exec_root");
    mkdirRecurse(buildPath(execRoot, "ui"));
    write(buildPath(execRoot, "ui/index.html"), "<html></html>");

    // Copy or symlink repo scripts/mech-fleet-apt if testing before installation
    string repoHelper = buildPath(dirName(thisExePath()), "scripts/mech-fleet-apt");
    if (!exists(repoHelper)) {
        repoHelper = buildPath(dirName(thisExePath()), "mech-fleet-apt");
    }
    if (exists(repoHelper)) {
        import std.file : copy;
        import core.sys.posix.sys.stat : chmod;
        string dstHelper = buildPath(execRoot, "mech-fleet-apt");
        copy(repoHelper, dstHelper);
        chmod(dstHelper.toStringz(), octal!755);
    }

    string dbFile   = buildPath(workDir, "var_mgr/mech_manager.db");
    mkdirRecurse(dirName(dbFile));
    string confFile = buildPath(workDir, "manager.conf");
    write(confFile, format(
        "# Mech-Manager FHS v1.2 selftest\n" ~
        "MECH_MANAGER_EXEC_ROOT=%s\n" ~
        "MECH_MANAGER_DB=%s\n" ~
        "MECH_MANAGER_PORT=12110\n" ~
        "FORGEJO_APT_URL=https://apt.example.invalid/mech/debian\n" ~
        "MECH_APT_SUITE=trixie\n",
        execRoot, dbFile
    ));

    ushort cfgPort = 12010;
    string cfgDb   = "";
    if (!parseManagerConfigFile(confFile, cfgPort, cfgDb) ||
        cfgPort != 12110 ||
        cfgDb != dbFile ||
        managerRootDir() != execRoot) {
        stderr.writeln("[FAIL] manager.conf parser verification failed");
        return 1;
    }

    if (!initManagerDb(cfgDb) || !exists(cfgDb)) {
        stderr.writeln("[FAIL] initManagerDb failed in isolated selftest");
        return 1;
    }
    stat_t dbSt;
    if (stat(cfgDb.toStringz(), &dbSt) != 0 || (dbSt.st_mode & octal!777) != octal!600) {
        stderr.writeln("[FAIL] mech_manager.db permissions != 0600");
        return 1;
    }

    // Seed mock enrolled fleet controller record & verify mech-fleet-apt --dry-run command generation
    FleetNodeRecord mockNode;
    mockNode.node_uuid       = "00000000-0000-4000-8000-00000000a001";
    mockNode.hostname        = "aparoid-core";
    mockNode.ip_address      = "10.78.0.1";
    mockNode.port            = 12000;
    mockNode.hmi_port        = 12001;
    mockNode.fleet_role      = "field_hub";
    mockNode.approval_status = "APPROVED";
    mockNode.enrolled        = true;
    upsertFleetNode(mockNode);

    auto dryEnroll = runFleetAptAction("enroll", "aparoid-core", "mech-studio,mech-com", "mech", "trixie", true);
    if (!jBool(dryEnroll, "ok", false)) {
        stderr.writefln("[FAIL] runFleetAptAction(enroll --dry-run) failed: %s", dryEnroll.toString());
        return 1;
    }
    string planStr = dryEnroll.toString();
    if (planStr.indexOf("10.78.0.1") < 0 ||
        planStr.indexOf("mech-forgejo.asc") < 0 ||
        planStr.indexOf("99-mech-forgejo-gpgv") < 0) {
        stderr.writefln("[FAIL] Dry-run APT enrollment plan missing expected directives: %s", planStr);
        return 1;
    }

    auto dryUpg = runFleetAptAction("upgrade", "aparoid-core", "mech-com", "mech", "trixie", true);
    if (!jBool(dryUpg, "ok", false) || dryUpg.toString().indexOf("--only-upgrade") < 0) {
        stderr.writefln("[FAIL] runFleetAptAction(upgrade --dry-run) failed: %s", dryUpg.toString());
        return 1;
    }

    writefln("[PASS] mech_manager_server v%s --selftest | manager.conf=OK | SQLite_WAL_0600=OK | mech-fleet-apt(--dry-run)=OK",
        MECH_MANAGER_VERSION);
    stdout.flush();
    return 0;
}

void main(string[] args) {
    signal(SIGPIPE, SIG_IGN);

    for (size_t i = 1; i < args.length; i++) {
        if (args[i] == "--version") {
            writefln("mech_manager_server %s", MECH_MANAGER_VERSION);
            _exit(0);
        } else if (args[i] == "--selftest") {
            _exit(runManagerSelfTest());
        }
    }

    ushort port = 12010;
    string dbOverride = "";
    string confPath = "";
    try { confPath = environment.get("MECH_MANAGER_CONF", "").strip(); } catch (Exception) {}

    for (size_t i = 1; i < args.length; i++) {
        if (args[i] == "--config" && i + 1 < args.length) {
            confPath = args[++i].strip();
        }
    }
    if (confPath.length == 0) {
        try {
            if (dirName(thisExePath()).startsWith("/usr/lib/mech/") && exists(DEFAULT_MANAGER_CONF_PATH)) {
                confPath = DEFAULT_MANAGER_CONF_PATH;
            }
        } catch (Exception) {}
    }
    if (confPath.length > 0) {
        parseManagerConfigFile(confPath, port, dbOverride);
    }

    try {
        string envDb = environment.get("MECH_MANAGER_DB", "").strip();
        if (envDb.length > 0) dbOverride = envDb;
    } catch (Exception) {}
    try {
        string envPort = environment.get("MECH_MANAGER_PORT", "").strip();
        if (envPort.length > 0) port = to!ushort(envPort);
    } catch (Exception) {}

    for (size_t i = 1; i < args.length; i++) {
        if (args[i] == "--config" && i + 1 < args.length) {
            i++;
        } else if (args[i] == "--port" && i + 1 < args.length) {
            try { port = to!ushort(args[i + 1]); } catch (Exception) {}
            i++;
        } else if (args[i] == "--db" && i + 1 < args.length) {
            dbOverride = args[i + 1].strip();
            i++;
        }
    }

    string dbPath = dbOverride.length > 0 ? dbOverride : buildPath(managerRootDir(), "mech_manager.db");
    try {
        string dbDir = dirName(dbPath);
        if (dbDir.length > 0 && !exists(dbDir)) mkdirRecurse(dbDir);
    } catch (Exception) {}

    writeln("==================================================================");
    writeln(" MECH-MANAGER // INDUSTRIAL FLEET ORCHESTRATOR & TRUST BROKER");
    writefln(" Version : v%s (Native Dlang LDC2 + SQLite WAL)", MECH_MANAGER_VERSION);
    writefln(" Binding : http://0.0.0.0:%d (DB: %s)", port, dbPath);
    writeln("==================================================================");
    stdout.flush();

    if (!initManagerDb(dbPath)) {
        writefln("[FATAL] Failed to open %s", dbPath);
        return;
    }

    // Background Fleet Watchdog & Telemetry Poller Thread
    auto pollerThr = new Thread({
        bool didInitialBootstrap = false;
        bool[string] baselineChecked;
        ulong cycle = 0;
        while (true) {
            try {
                bool fullState = (cycle % 2 == 0);
                auto nodes = pollAllFleetNodes(fullState);

                if (!didInitialBootstrap) {
                    didInitialBootstrap = true;
                    bool anyEnrolledNow = false;
                    bool needsHmacUpgrade = (getSetting("per_node_hmac_migrated", "0") != "1");
                    foreach (n; nodes) {
                        if (n.online && !n.enrolled && n.approval_status.strip().toUpper() == "APPROVED") {
                            enrollFleetNode(n.node_uuid, n.fleet_role, false);
                            anyEnrolledNow = true;
                        }
                    }
                    if (anyEnrolledNow || needsHmacUpgrade || getAutoSyncPeers()) {
                        syncAllFleetPeers();
                        if (needsHmacUpgrade) {
                            setSetting("per_node_hmac_migrated", "1");
                        }
                    }
                }

                // Ensure every online node has at least one baseline snapshot in vault
                bool anyUncheckedOnline = false;
                foreach (n; nodes) {
                    if (n.online && (n.node_uuid !in baselineChecked)) {
                        anyUncheckedOnline = true;
                        break;
                    }
                }
                if (anyUncheckedOnline) {
                    auto existingSnaps = listSnapshotsMeta();
                    foreach (n; listFleetNodes()) {
                        if (!n.online || (n.node_uuid in baselineChecked)) continue;
                        baselineChecked[n.node_uuid] = true;
                        bool hasNodeSnap = false;
                        foreach (s; existingSnaps) {
                            if (jStr(s, "node_uuid") == n.node_uuid || jStr(s, "hostname") == n.hostname) {
                                hasNodeSnap = true;
                                break;
                            }
                        }
                        if (!hasNodeSnap) {
                            pullNodeSnapshot(
                                n.node_uuid,
                                "v1.0-baseline-" ~ n.hostname.toLower(),
                                "Initial fleet baseline cartridge snapshot captured by Mech-Manager"
                            );
                        }
                    }
                }

                // Periodic WAL checkpoint(TRUNCATE) every ~3 minutes to bound WAL file size ([MED-02])
                if (cycle > 0 && (cycle % 45 == 0)) {
                    checkpointManagerWal(true);
                }
            } catch (Exception e) {
                stderr.writefln("[POLLER ERROR] %s", e.msg);
                stderr.flush();
            }

            cycle++;
            Thread.sleep(dur!"msecs"(4000));
        }
    });
    pollerThr.isDaemon = true;
    pollerThr.start();

    startHttpServer(port);
}
