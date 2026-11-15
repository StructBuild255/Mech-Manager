module main;

import core.sys.posix.signal : signal, SIGPIPE, SIG_IGN;
import core.thread : Thread;
import core.time : dur;
import std.conv : to;
import std.path : buildPath;
import std.process : environment;
import std.stdio : writeln, writefln, stdout, stderr;
import std.string : strip, toLower, toUpper;

import db;
import fleet_client;
import http_server;

void main(string[] args) {
    signal(SIGPIPE, SIG_IGN);

    ushort port = 12010;
    string dbOverride = "";
    try { dbOverride = environment.get("MECH_MANAGER_DB", "").strip(); } catch (Exception) {}
    for (size_t i = 1; i < args.length; i++) {
        if (args[i] == "--port" && i + 1 < args.length) {
            try { port = to!ushort(args[i + 1]); } catch (Exception) {}
            i++;
        } else if (args[i] == "--db" && i + 1 < args.length) {
            dbOverride = args[i + 1].strip();
            i++;
        }
    }

    string dbPath = dbOverride.length > 0 ? dbOverride : buildPath(managerRootDir(), "mech_manager.db");

    writeln("==================================================================");
    writeln(" MECH-MANAGER // INDUSTRIAL FLEET ORCHESTRATOR & TRUST BROKER");
    writeln(" Runtime : Native Dlang (LDC2) + SQLite WAL");
    writefln(" Binding : http://0.0.0.0:%d (Fleet Control Plane)", port);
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
