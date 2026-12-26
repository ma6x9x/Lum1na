//
//  MindSeed.swift — the device-side Lum1na Mind seed collector (12/24, v2.2).
//
//  PORTED + UPGRADED from the companion Lum1naSeedLogger app: the Seed model
//  carries the MIND_V2 tap-record schema (docs/MIND_V2.md Layer 1) — the
//  call SEQUENCE, the ARM (order + knobs), typed RECEIPTS, the VERDICT and
//  the one-line DECODE that promotes laws into docs/lumina_mind/laws.json.
//  The corpus lives at Documents/Seeds/corpus.jsonl (one JSON per line) +
//  per-seed files; pull via the standard afcclient law.
//
//  v2.2 (12/24, the auto audit's fixes + the per-test lifecycle):
//   • PRE/POST seeds around EVERY tap: beginTest/endTest wired into
//     LuminaTAP.execute — the only moments seeded (the user's ask), auto
//     ON with kill switch Documents/mindseed_silent.txt.
//   • PHONE RESTARTS: raw KERN_BOOTTIME recorded per seed +
//     bootRestarted (vs the last seed's boot — the 2-boot corpus now
//     becomes explicit) + bootBaselineHash unchanged.
//   • APP CRASHES: the app's own relaunch is detected via launch-id
//     persistence (UserDefaults survives relaunches) — appRelaunch=true =
//     the PREVIOUS app instance ended between the last seed and this one
//     (crash / force-quit / termination — the .ips pull classifies which).
//   • THE FALSE-PANIC LAW: in-app logs contain INSTRUCTION text like
//     "KERNEL PANIC = RECEIPT" — verdict=crash now fires ONLY on a line
//     that BEGINS with a fault signature (panic()/fatal/EXC_/SIGSEGV…).
//     In-app a real kernel panic can never be observed (the phone dies
//     first) — kernel-panic verdicts belong to the .ips panic-sig lane.
//   • TORN-APPEND REPAIR: an app death mid-append glues the next JSON
//     onto the truncated last line (observed once in the first 24h).
//     The reader now tolerates glued lines and harvest repairs the
//     corpus in place.
//   • DEDUP MANIFEST: Documents/Seeds/manifest.json (path→mtime) keeps
//     the bulk harvest from re-recording unchanged logs.
//
//  Native capture only (public APIs). NO private APIs, NO sandbox
//  escapes — same law as the rest of the rig. hasKread stays NO.
//

import Foundation
import UIKit
import Darwin

// MARK: - Models (MIND_V2 Layer-1 schema, v2.2)

struct MindCallRecord: Codable {
    var selector: String      // "sel-17" / "p199.shape1" / probe step name
    var form: String          // "async-shape1" / "sync-out0xc68" / ...
    var kr: String            // "0x0" / "0xe00002c2" / errno
    var note: String?
}

struct MindSeed: Codable {
    var id: UUID = UUID()
    var createdAt: Date = Date()
    // identity
    var probe: String                 // "p199"
    var buildTag: String              // the probe build string
    var sku: String                   // hw.machine
    var osbuild: String               // kern.osversion
    var bootUptime: TimeInterval      // seconds since boot (boot-adjacency!)
    // v2.2 — the restart / relaunch / lifecycle fields
    var bootTime: Int64 = 0           // raw KERN_BOOTTIME (epoch sec) — the boot identity
    var bootRestarted: Bool = false   // TRUE = the phone rebooted since the last seed
    var appRelaunch: Bool = false     // TRUE = the previous app instance ended since the last seed
    var gapSinceLastTapS: Double = 0  // seconds since the last recorded seed (bounded 0..24h)
    var phase: String = "tap"         // "pre" | "post" | "tap" — the test lifecycle
    var testLabel: String = ""        // the tap id the pre/post pair belongs to
    // the MIND_V2 fields
    var arm: [String: String]         // {"order": "reg-first-then-sync", "r2gap": "2000"}
    var sequence: [MindCallRecord]    // the ordered (selector, form, kr) list — THE feature
    var state: [String: String]       // {"sid": "11", "pins": "2", "nodes": "3"}
    var receipts: [String]            // ["fanout_receipt", "uninit_record_words_oracle"]
    var receiptPayload: [String: String]  // {"msgh_id": "0x35", "g0": "0x..."}
    var verdict: String               // receipt | negative-named | negative-plain | no-receipt
    var decode: String                // the one-line WHY — promotes into laws.json
    // v2 additions (the HDCP-theory doc's recommendations, 12/23):
    var crashClass: String = "none"     // graded: kernel-panic | userland-death | jetsam | watchdog | none
    var bootBaselineHash: String = ""   // the per-boot fingerprint for anomaly ranking
    // environment (the reward channel context)
    var thermalState: String
    var lowPowerMode: Bool
    var batteryLevel: Float?
    var availableMemoryMB: Int?
    var notes: String?
}

// MARK: - The collector

final class MindSeedCollector {
    static let shared = MindSeedCollector()

    private static let runLaunchID = UUID().uuidString   // new per process run

    let seedsDir: URL

    private init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        seedsDir = docs.appendingPathComponent("Seeds", isDirectory: true)
        try? FileManager.default.createDirectory(at: seedsDir, withIntermediateDirectories: true)
    }

    var corpusURL: URL { seedsDir.appendingPathComponent("corpus.jsonl") }
    private var manifestURL: URL { seedsDir.appendingPathComponent("manifest.json") }

    /// Auto pre/post seeding: ON unless the kill switch file exists.
    var isAutoEnabled: Bool {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return !FileManager.default.fileExists(atPath: docs.appendingPathComponent("mindseed_silent.txt").path)
    }

    /// hw.machine via utsname (UIDevice has no `machine` member).
    static func hwMachine() -> String {
        var uts = utsname()
        uname(&uts)
        let mirror = Mirror(reflecting: uts.machine)
        var s = ""
        for child in mirror.children {
            guard let b = child.value as? Int8 else { continue }
            if b == 0 { break }
            s.append(Character(UnicodeScalar(UInt8(b))))
        }
        return s.isEmpty ? "?" : s
    }

    /// Raw KERN_BOOTTIME (epoch sec) — the boot identity (changes per reboot).
    static func rawBootTime() -> Int64 {
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        var bt = timeval()
        var sz = MemoryLayout<timeval>.stride
        if sysctl(&mib, 2, &bt, &sz, nil, 0) == 0 { return Int64(bt.tv_sec) }
        return 0
    }

    /// v2: the boot baseline — a stable per-boot fingerprint from the
    /// kernel's own identity sysctls + the process environment. Identical
    /// values across taps of one boot, differing across boots = the
    /// anomaly-ranking key (the theory doc's boot-sequence baseline).
    static func bootBaselineHash() -> String {
        let parts: [String] = [
            hwMachine(),
            ProcessInfo.processInfo.operatingSystemVersionString,
            String(rawBootTime()),
            String(ProcessInfo.processInfo.physicalMemory),
            String(ProcessInfo.processInfo.activeProcessorCount),
        ]
        let joined = parts.joined(separator: "|")
        // a cheap stable digest (djb2-xor over 4 lanes) — no CryptoKit dependency
        var h1: UInt64 = 5381, h2: UInt64 = 52711, h3: UInt64 = 0x9e3779b97f4a7c15
        for b in joined.utf8 {
            h1 = (h1 &* 33) &+ UInt64(b)
            h2 = (h2 &* 31) &+ UInt64(b)
            h3 ^= (h3 << 13); h3 ^= (h3 >> 7); h3 ^= (h3 << 17); h3 &+= UInt64(b)
        }
        return String(format: "%016llx%016llx%016llx", h1, h2, h3)
    }

    // MARK: restart / relaunch observation (the v2.2 core)

    struct MindStateObs {
        let bootTime: Int64
        let bootRestarted: Bool
        let appRelaunch: Bool
        let gapS: Double
    }

    /// Update-and-read the persisted lifecycle state. UserDefaults
    /// survives app relaunches but resets at reboot — exactly the two
    /// windows we detect. Called at every seed boundary.
    static func observe() -> MindStateObs {
        let d = UserDefaults.standard
        let bt = rawBootTime()
        let prevBoot = d.double(forKey: "ms_lastBootTime")
        let prevLaunch = d.string(forKey: "ms_lastLaunchID") ?? ""
        let persistedGap = d.object(forKey: "ms_lastSeedAt") as? Date
        var bootRestarted = false
        if prevBoot != 0 && Int64(prevBoot) != bt { bootRestarted = true }
        var appRelaunch = false
        if !prevLaunch.isEmpty && prevLaunch != runLaunchID { appRelaunch = true }
        var gap: Double = 0
        if let last = persistedGap, Date().timeIntervalSince(last) > 0,
           Date().timeIntervalSince(last) < 86400 {
            gap = Date().timeIntervalSince(last)
        }
        d.set(Double(bt), forKey: "ms_lastBootTime")
        d.set(runLaunchID, forKey: "ms_lastLaunchID")
        d.set(Date(), forKey: "ms_lastSeedAt")
        return MindStateObs(bootTime: bt, bootRestarted: bootRestarted, appRelaunch: appRelaunch, gapS: gap)
    }

    /// Capture the environment fields (public APIs only).
    func environment() -> (thermal: String, lpm: Bool, battery: Float?, freeMB: Int?) {
        let pi = ProcessInfo.processInfo
        let th: String
        switch pi.thermalState {
        case .nominal: th = "nominal"
        case .fair: th = "fair"
        case .serious: th = "serious"
        case .critical: th = "critical"
        @unknown default: th = "unknown"
        }
        var freeMB: Int? = nil
        var pageSize: vm_size_t = 0
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size)
        if host_page_size(mach_host_self(), &pageSize) == KERN_SUCCESS {
            _ = withUnsafeMutablePointer(to: &stats) {
                $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { p in
                    host_statistics64(mach_host_self(), HOST_VM_INFO64, p, &count)
                }
            }
            freeMB = Int((UInt64(stats.free_count) * UInt64(pageSize)) >> 20)
        }
        return (th, pi.isLowPowerModeEnabled, UIDevice.current.batteryLevel >= 0 ? UIDevice.current.batteryLevel : nil, freeMB)
    }

    /// The environment base shared by the string parser and the pre snapshot.
    private func fillEnv(into s: inout MindSeed) {
        let obs = MindSeedCollector.observe()
        s.bootTime = obs.bootTime
        s.bootRestarted = obs.bootRestarted
        s.appRelaunch = obs.appRelaunch
        s.gapSinceLastTapS = obs.gapS
        s.bootBaselineHash = MindSeedCollector.bootBaselineHash()
        let env = environment()
        s.thermalState = env.thermal
        s.lowPowerMode = env.lpm
        s.batteryLevel = env.battery
        s.availableMemoryMB = env.freeMB
        if obs.appRelaunch, s.crashClass == "none" {
            s.decode = "APP RELAUNCHED since the last seed (gap \(Int(obs.gapS))s) — the previous "
                     + "instance ended (crash/force-quit/termination); the .ips pull classifies which"
        }
    }

    /// Append a seed to the corpus (JSONL) + a standalone file.
    @discardableResult
    func record(_ seed: MindSeed) -> URL {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        if let data = try? enc.encode(seed) {
            if let line = String(data: data, encoding: .utf8) {
                if let h = FileHandle(forWritingAtPath: corpusURL.path) {
                    _ = h.seekToEndOfFile()
                    h.write((line + "\n").data(using: .utf8)!)
                    try? h.close()
                } else {
                    // the file must exist (the dir is created in init) —
                    // a bare failure replaces nothing (the old overwrite
                    // bug: write(to:) REPLACED the whole corpus).
                    try? FileManager.default.createFile(atPath: corpusURL.path,
                                                        contents: (line + "\n").data(using: .utf8))
                }
            }
        }
        let f = seedsDir.appendingPathComponent("seed_\(seed.probe)_\(Int(seed.createdAt.timeIntervalSince1970)).json")
        if let data = try? enc.encode(seed) {
            try? data.write(to: f)
        }
        return f
    }

    // MARK: - Tolerant corpus read + in-place repair

    /// The append-only corpus can carry a torn line (the app died between
    /// the two writes): the next JSON glues onto the truncated line.
    /// Read with a stream scanner so glued rows are not lost.
    static func readCorpus(from url: URL) -> [MindSeed] {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        var rows: [MindSeed] = []
        /* v2.3 crash fix (23F77 .ips 12/25 21:59:12 & 22:09:19): v2.2's
           s.index(j, offsetBy: String(describing: obj).count) computed pos with
           a multi-thousand-char struct debug length BEFORE the real pos update
           -> out-of-bounds String index assertion SIGTRAP. Also first-"}"
           truncated nested dicts so valid rows failed decode, and repairCorpus
           overwrote corpus.jsonl dropping them.
           Now: scan UTF8 BYTES with depth+quote state (pure array indices, never
           String.Index offset math) so each COMPLETE top-level {...} object on a
           line (including glued objects and nested dictionaries) is decoded. */
        for line in text.components(separatedBy: "\n") {
            let bytes = Array(line.utf8)
            let n = bytes.count
            var i = 0
            while i < n {
                if bytes[i] != 0x7B { i += 1; continue }   // '{'
                var depth = 0
                var inStr = false
                var escaped = false
                var j = i
                var matchedEnd: Int? = nil
                while j < n {
                    let b = bytes[j]
                    if inStr {
                        if escaped { escaped = false }
                        else if b == 0x5C { escaped = true } // backslash
                        else if b == 0x22 { inStr = false }  // '"'
                    } else {
                        if b == 0x22 { inStr = true }
                        else if b == 0x7B { depth += 1 }
                        else if b == 0x7D {
                            depth -= 1
                            if depth == 0 { matchedEnd = j; break }
                        }
                    }
                    j += 1
                }
                guard let end = matchedEnd, end > i else { break }
                let d = Data(bytes[i...end])
                if let obj = try? dec.decode(MindSeed.self, from: d) {
                    rows.append(obj)
                }
                i = end + 1
            }
        }
        return rows
    }

    /// v2.3: NON-DESTRUCTIVE report. Never atomically overwrites corpus.jsonl
    /// (that both raced append-only FileHandle writes and deleted valid rows
    /// that the old first-'}' reader failed to decode). Original evidence stays
    /// intact; readCorpus above recovers complete objects on demand.
    @discardableResult
    func repairCorpus() -> String {
        let rows = MindSeedCollector.readCorpus(from: corpusURL)
        let raw = (try? String(contentsOf: corpusURL, encoding: .utf8)) ?? ""
        let rawNonEmpty = raw.split(separator: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
        if rawNonEmpty <= rows.count { return "  corpus check: \(rows.count) complete rows across \(rawNonEmpty) non-empty lines (append-only preserved)" }
        return "  corpus check: \(rows.count) complete JSON rows decoded from \(rawNonEmpty) lines (partial/torn lines left untouched — originals preserved, no auto-rewrite)"
    }

    // MARK: - The per-test lifecycle (the user's feature)

    /// Run at a test's START: records ONLY the state snapshot (phase=pre).
    func beginTest(_ probe: String) {
        guard isAutoEnabled, !probe.isEmpty, probe != "mindseed" else { return }
        var s = MindSeed(probe: probe, buildTag: "", sku: MindSeedCollector.hwMachine(),
                         osbuild: ProcessInfo.processInfo.operatingSystemVersionString,
                         bootUptime: ProcessInfo.processInfo.systemUptime,
                         arm: ["stage": "pre"], sequence: [], state: [:], receipts: [],
                         receiptPayload: [:], verdict: "pre", decode: "pre-test snapshot (state only)",
                         thermalState: "", lowPowerMode: false, batteryLevel: nil,
                         availableMemoryMB: nil, notes: nil)
        s.phase = "pre"
        s.testLabel = probe
        fillEnv(into: &s)
        if s.bootRestarted { s.decode = "PHONE REBOOTED since the last seed (rawBootTime changed) — pre-test snapshot" }
        record(s)
    }

    /// Run at a test's END: parses the test's own log body into a POST seed.
    func endTest(_ probe: String, logBody: String) {
        guard isAutoEnabled, !probe.isEmpty, probe != "mindseed" else { return }
        var s = parseBody(logBody, probe: probe)
        s.phase = "post"
        s.testLabel = probe
        record(s)
    }

    // MARK: - Tap-log parsers (the ingestion from Documents/*.txt)

    private func baseSeed(probe: String) -> MindSeed {
        var s = MindSeed(probe: probe, buildTag: "", sku: MindSeedCollector.hwMachine(),
                         osbuild: ProcessInfo.processInfo.operatingSystemVersionString,
                         bootUptime: ProcessInfo.processInfo.systemUptime,
                         arm: [:], sequence: [], state: [:], receipts: [],
                         receiptPayload: [:], verdict: "", decode: "",
                         thermalState: "", lowPowerMode: false, batteryLevel: nil,
                         availableMemoryMB: nil, notes: nil)
        fillEnv(into: &s)
        return s
    }

    /// Parse a probe LOG BODY into a seed (the post path: the dispatcher
    /// hands in the same string the app logged — no filename maps).
    func parseBody(_ body: String, probe: String) -> MindSeed {
        var seed = baseSeed(probe: probe)
        let lines = body.components(separatedBy: .newlines)
        for l in lines {
            let t = l.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("=== ") && t.contains(" session ") {
                let parts = t.components(separatedBy: " BUILD ")
                if parts.count == 2 { seed.buildTag = parts[1].components(separatedBy: " ")[0] }
            }
            // kr lines -> sequence records (sel-N / method forms)
            if let r = parseKrLine(t) { seed.sequence.append(r) }
            // receipts
            if t.contains("RECEIPT") || t.contains("=== CLEAN-FANOUT") || t.contains("=== CLONE-ENGAGE") {
                var tag = "receipt"
                if t.contains("FANOUT") { tag = "fanout_receipt" }
                else if t.contains("CLONE-ENGAGE") { tag = "clone_engage" }
                if !seed.receipts.contains(tag) { seed.receipts.append(tag) }
            }
            if t.contains("kernel-band") || t.contains("G-words") {
                if !seed.receipts.contains("oracle_words") { seed.receipts.append("oracle_words") }
                if t.contains("0x") { seed.receiptPayload["gwords_line"] = String(t.prefix(160)) }
            }
            // state lines
            if t.hasPrefix("[surf] sid=") { seed.state["sid"] = t.components(separatedBy: "sid=").last?.trimmingCharacters(in: .whitespaces) ?? "?" }
            if t.contains("ATTACHED (client-info") { seed.state["attached"] = "yes" }
            if t.contains("shape=") && t.contains("-> kr=0") { seed.state["nodes"] = seed.state["nodes"].flatMap { "\((Int($0) ?? 0) + 1)" } ?? "1" }
            // verdict + decode — THE FALSE-PANIC LAW: only fault-signature
            // LINES count (a line BEGINNING with the signature), never the
            // instruction banners ("KERNEL PANIC = RECEIPT" text).
            let low = t.lowercased()
            if low.hasPrefix("panic") || low.hasPrefix("fatal") || low.hasPrefix("exc ") || low.hasPrefix("exc_")
                || low.hasPrefix("sigsegv") || low.hasPrefix("sigabrt") || low.hasPrefix("sigbus")
                || low.hasPrefix("sigtrap") || low.hasPrefix("error: uncaught") {
                seed.verdict = "crash"
                if low.hasPrefix("panic") { seed.crashClass = "kernel-panic" }
                else if seed.crashClass == "none" { seed.crashClass = "userland-death" }
            }
            if low.contains("jetsam") && (low.hasPrefix("jetsam") || low.hasPrefix("[jetsam]")) {
                if seed.crashClass == "none" { seed.crashClass = "jetsam" }
            }
            if low.hasPrefix("watchdog") {
                if seed.crashClass == "none" { seed.crashClass = "watchdog" }
            }
        }
        // the honest in-app fallback: a real kernel panic kills the phone
        // before the tap returns — kernel-panic verdicts come from the
        // .ips panic-sig lane, never from tap text.
        if seed.verdict == "crash" && seed.crashClass == "kernel-panic" && lines.count < 4 {
            seed.verdict = seed.receipts.isEmpty ? "no-receipt" : "receipt"
        }
        if seed.verdict.isEmpty { seed.verdict = seed.receipts.isEmpty ? "no-receipt" : "receipt" }
        seed.decode = decodeHint(probe: probe, verdict: seed.verdict, receipts: seed.receipts, seed: seed)
        return seed
    }

    /// Legacy path retained: parse a log FILE (the bulk harvest uses it).
    func parseTapLog(_ path: String, probe: String) -> MindSeed? {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        return parseBody(text, probe: probe)
    }

    /// "sel-15 {sid=11, 0} round 0 -> kr=0x0" / "shape=1 (key 0x1991) -> kr=0"
    private func parseKrLine(_ t: String) -> MindCallRecord? {
        guard t.contains("-> kr=") else { return nil }
        var sel = "?"; var form = "call"
        if t.contains("sel-4") { sel = "sel-4"; form = "attach" }
        else if t.contains("sel-15") { sel = "sel-15"; form = "decrement" }
        else if t.contains("sel-13") { sel = "sel-13"; form = "stats" }
        else if t.contains("sel-14") { sel = "sel-14"; form = "purgeable-arm" }
        else if t.contains("sel-17") || t.contains("sel-18") { sel = t.contains("sel-17") ? "sel-17" : "sel-18"; form = t.contains("dereg") ? "dereg" : "register" }
        else if t.contains("shape=") { sel = "sel-17-sweep"; form = "shape" + (t.components(separatedBy: "shape=").last?.prefix(1) ?? "?") }
        else { return nil }
        let kr = t.components(separatedBy: "kr=").last?.components(separatedBy: " ").first ?? "?"
        return MindCallRecord(selector: sel, form: form, kr: kr, note: String(t.prefix(100)))
    }

    private func decodeHint(probe: String, verdict: String, receipts: [String], seed: MindSeed) -> String {
        if !receipts.isEmpty { return "receipt landed — see receiptPayload + the law ledger for the shape" }
        if seed.appRelaunch { return "app relaunched since the last seed — check the .ips lane for which death" }
        if seed.bootRestarted { return "boot since the last seed — the pre/post pairing spans a reboot" }
        if verdict == "crash" { return "fault-signature line in the tap log — pull .ips FIRST; fingerprint per the triage table (crashClass graded)" }
        return "no receipt — check the law ledger (docs/lumina_mind/laws.json) before re-rolling; named negatives preferred"
    }

    /// One-line corpus summary (the catalog tap output).
    func corpusSummary() -> String {
        let rows = MindSeedCollector.readCorpus(from: corpusURL)
        if rows.isEmpty { return "MindSeed: corpus empty (no seeds recorded yet)" }
        var byProbe: [String: Int] = [:]
        var receipts = 0
        for s in rows {
            byProbe[s.probe, default: 0] += 1
            receipts += s.receipts.count
        }
        let boots = Set(rows.map { $0.bootBaselineHash })
        let relaunches = rows.filter { $0.appRelaunch }.count
        return "MindSeed corpus: \(rows.count) seeds, \(receipts) typed receipts — "
            + (byProbe.isEmpty ? "none" : byProbe.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " "))
            + " | boots=\(boots.count) appRelaunches=\(relaunches)"
    }

    /// The 'mindseed' TAP: parse every Documents/*_log.txt probe log into
    /// seeds (the MIND_V2 Layer-1 records), append to the corpus, print the
    /// summary. Dedup via the mtime manifest; repairs torn lines in place.
    func harvestTapLogs() -> String {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        var out = ["=== MindSeed harvest " + (ProcessInfo.processInfo.environment["BUILD_TAG"] ?? "on-device") + " ==="]
        guard let files = try? FileManager.default.contentsOfDirectory(atPath: docs.path) else {
            return "MindSeed: no Documents dir"
        }
        // dedup manifest (path -> mtime)
        var manifest: [String: Double] = [:]
        if let md = try? Data(contentsOf: manifestURL) {
            manifest = (try? JSONSerialization.jsonObject(with: md) as? [String: Double]) ?? [:]
        }
        var newManifest = manifest
        var repaired = ""
        var parsed = 0
        for f in files.filter({ $0.hasSuffix(".txt") }).sorted() {
            let fp = docs.appendingPathComponent(f).path
            let mtime = (try? FileManager.default.attributesOfItem(atPath: fp)[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
            if let seen = manifest[f], abs(seen - mtime) < 0.5 { continue }
            let probe = f.replacingOccurrences(of: "_log.txt", with: "")
                .replacingOccurrences(of: ".txt", with: "")
            guard let seed = parseTapLog(fp, probe: probe) else { continue }
            record(seed)
            newManifest[f] = mtime
            parsed += 1
            var line = "  seed: \(seed.probe) verdict=\(seed.verdict) receipts=\(seed.receipts.joined(separator: ",")) phase=\(seed.phase)"
            if seed.bootRestarted { line += " BOOT-RESTART-DETECTED" }
            if seed.appRelaunch { line += " APP-RELAUNCH-DETECTED" }
            out.append(line)
        }
        if !newManifest.isEmpty {
            if let d = try? JSONSerialization.data(withJSONObject: newManifest, options: [.sortedKeys]) {
                try? d.write(to: manifestURL, options: .atomic)
            }
        }
        repaired = repairCorpus()
        if !repaired.isEmpty { out.append(repaired) }
        out.append(corpusSummary())
        out.append("corpus: Documents/Seeds/corpus.jsonl — pull via the afcclient law; feeds docs/lumina_mind (MIND_V2 L1). Pre/post per tap: auto (kill switch mindseed_silent.txt).")
        return out.joined(separator: "\n")
    }
}
