//
//  MindSeed.swift — the device-side Lum1na Mind seed collector (12/23).
//
//  Ported + upgraded from the companion Lum1naSeedLogger app: the Seed model
//  now carries the MIND_V2 tap-record schema (docs/MIND_V2.md Layer 1) — the
//  call SEQUENCE, the ARM (order + knobs), typed RECEIPTS, the VERDICT and
//  the one-line DECODE that promotes laws into docs/lumina_mind/laws.json.
//  The corpus lives at Documents/Seeds/corpus.jsonl (one JSON per line) +
//  per-seed files; pull via the standard afcclient law.
//
//  Native capture only (public APIs): thermal/LPM/battery/memory/disk/
//  uptime/network/identity — same fields as the companion app. Probe data
//  comes from the Documents/*.txt tap logs every probe already writes.
//  NO private APIs, NO sandbox escapes — same law as the rest of the rig.
//

import Foundation
import UIKit
import Darwin

// MARK: - Models (MIND_V2 Layer-1 schema, v2)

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
    // the MIND_V2 fields
    var arm: [String: String]         // {"order": "reg-first-then-sync", "r2gap": "2000"}
    var sequence: [MindCallRecord]    // the ordered (selector, form, kr) list — THE feature
    var state: [String: String]       // {"sid": "11", "pins": "2", "nodes": "3"}
    var receipts: [String]            // ["fanout_receipt", "uninit_record_words_oracle"]
    var receiptPayload: [String: String]  // {"msgh_id": "0x35", "g0": "0x..."}
    var verdict: String               // receipt | negative-named | negative-plain | crash
    var decode: String                // the one-line WHY — promotes into laws.json
    // v2 additions (the HDCP-theory doc's recommendations, 12/23):
    var crashClass: String = "none"     // graded: kernel-panic | userland-death | jetsam | watchdog | none
    var bootBaselineHash: String = ""   // sha256 over the ident+first-syslog-lines — the per-boot fingerprint for anomaly ranking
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

    let seedsDir: URL

    private init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        seedsDir = docs.appendingPathComponent("Seeds", isDirectory: true)
        try? FileManager.default.createDirectory(at: seedsDir, withIntermediateDirectories: true)
    }

    var corpusURL: URL { seedsDir.appendingPathComponent("corpus.jsonl") }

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

    /// v2: the boot baseline — a stable per-boot fingerprint from the
    /// kernel's own identity sysctls + the process environment. Identical
    /// values across taps of one boot, differing across boots = the
    /// anomaly-ranking key (the theory doc's boot-sequence baseline).
    static func bootBaselineHash() -> String {
        var mib = [CTL_KERN, KERN_BOOTTIME]
        var bt = timeval()
        var sz = MemoryLayout<timeval>.stride
        let bootOK = sysctl(&mib, 2, &bt, &sz, nil, 0) == 0
        let parts: [String] = [
            hwMachine(),
            ProcessInfo.processInfo.operatingSystemVersionString,
            String(bootOK ? bt.tv_sec : 0),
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
                    try? line.data(using: .utf8)?.write(to: corpusURL)
                }
            }
        }
        let f = seedsDir.appendingPathComponent("seed_\(seed.probe)_\(Int(seed.createdAt.timeIntervalSince1970)).json")
        if let data = try? enc.encode(seed) {
            try? data.write(to: f)
        }
        return f
    }

    // MARK: - Tap-log parsers (the ingestion from Documents/*.txt)

    /// Parse a probe log into a seed: the session banner (build tag),
    /// kr/verdict lines, receipts, hasKread, bandit recommendations.
    func parseTapLog(_ path: String, probe: String) -> MindSeed? {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        let lines = text.components(separatedBy: .newlines)
        var seed = MindSeed(probe: probe, buildTag: "", sku: MindSeedCollector.hwMachine(),
                            osbuild: ProcessInfo.processInfo.operatingSystemVersionString,
                            bootUptime: ProcessInfo.processInfo.systemUptime,
                            arm: [:], sequence: [], state: [:], receipts: [],
                            receiptPayload: [:], verdict: "", decode: "",
                            thermalState: "", lowPowerMode: false, batteryLevel: nil,
                            availableMemoryMB: nil, notes: nil)
        // v2: the graded crash class + the boot baseline hash (the theory-doc additions)
        seed.crashClass = "none"
        seed.bootBaselineHash = MindSeedCollector.bootBaselineHash()
        let env = environment()
        seed.thermalState = env.thermal
        seed.lowPowerMode = env.lpm
        seed.batteryLevel = env.battery
        seed.availableMemoryMB = env.freeMB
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
                if t.contains("0x") { seed.receiptPayload["gwords_line"] = t }
            }
            // state lines
            if t.hasPrefix("[surf] sid=") { seed.state["sid"] = t.components(separatedBy: "sid=").last?.trimmingCharacters(in: .whitespaces) ?? "?" }
            if t.contains("ATTACHED (client-info") { seed.state["attached"] = "yes" }
            if t.contains("shape=") && t.contains("-> kr=0") { seed.state["nodes"] = seed.state["nodes"].flatMap { "\((Int($0) ?? 0) + 1)" } ?? "1" }
            // verdict + decode
            if t.contains("hasKread=NO") { seed.verdict = seed.verdict.isEmpty ? "no-receipt" : seed.verdict }
            if t.contains("panic") || t.contains("PANIC") { seed.verdict = "crash"; seed.crashClass = "kernel-panic" }
            if t.contains("SIGBUS") || t.contains("SIGSEGV") || t.contains("SIGTRAP") {
                if seed.crashClass == "none" { seed.crashClass = "userland-death" }
            }
            if t.contains("jetsam") { if seed.crashClass == "none" { seed.crashClass = "jetsam" } }
            if t.contains("watchdog") { if seed.crashClass == "none" { seed.crashClass = "watchdog" } }
        }
        if seed.verdict.isEmpty { seed.verdict = seed.receipts.isEmpty ? "negative-plain" : "receipt" }
        seed.decode = decodeHint(probe: probe, verdict: seed.verdict, receipts: seed.receipts)
        return seed
    }

    /// "sel-15 {sid=11, 0} round 0 -> kr=0x0" / "shape=1 (key 0x1991) -> kr=0"
    private func parseKrLine(_ t: String) -> MindCallRecord? {
        guard t.contains("-> kr=") || t.contains("-> kr=") else { return nil }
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

    private func decodeHint(probe: String, verdict: String, receipts: [String]) -> String {
        if !receipts.isEmpty { return "receipt landed — see receiptPayload + the law ledger for the shape" }
        if verdict == "crash" { return "crash tap — pull .ips FIRST; fingerprint per the triage table (crashClass graded)" }
        return "no receipt — check the law ledger (docs/lumina_mind/laws.json) before re-rolling; named negatives preferred"
    }

    /// One-line corpus summary (the catalog tap output).
    func corpusSummary() -> String {
        guard let text = try? String(contentsOfFile: corpusURL.path, encoding: .utf8) else {
            return "MindSeed: corpus empty (no seeds recorded yet)"
        }
        let lines = text.components(separatedBy: "\n").filter { !$0.isEmpty }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        var byProbe: [String: Int] = [:]
        var receipts = 0
        for l in lines {
            if let s = try? dec.decode(MindSeed.self, from: l.data(using: .utf8) ?? Data()) {
                byProbe[s.probe, default: 0] += 1
                receipts += s.receipts.count
            }
        }
        return "MindSeed corpus: \(lines.count) seeds, \(receipts) typed receipts — " +
            (byProbe.isEmpty ? "none" : byProbe.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " "))
    }

    /// The 'mindseed' TAP: parse every Documents/*_log.txt probe log into
    /// seeds (the MIND_V2 Layer-1 records), append to the corpus, print the
    /// summary. Native reads of our own container files only.
    func harvestTapLogs() -> String {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        var out = ["=== MindSeed harvest " + (ProcessInfo.processInfo.environment["BUILD_TAG"] ?? "on-device") + " ==="]
        guard let files = try? FileManager.default.contentsOfDirectory(atPath: docs.path) else {
            return "MindSeed: no Documents dir"
        }
        var parsed = 0
        let logFiles = files.filter { $0.hasSuffix(".txt") }.sorted()
        for f in logFiles {
            let probe = f.replacingOccurrences(of: "_log.txt", with: "")
                .replacingOccurrences(of: ".txt", with: "")
            guard let seed = parseTapLog(docs.appendingPathComponent(f).path, probe: probe) else { continue }
            // skip double-harvesting the same log content: only new sessions
            // (v1: record everything; the corpus dedups by buildTag+createdAt downstream)
            record(seed)
            parsed += 1
            out.append("  seed: \(seed.probe) verdict=\(seed.verdict) receipts=\(seed.receipts.joined(separator: ","))")
        }
        out.append(corpusSummary())
        out.append("corpus: Documents/Seeds/corpus.jsonl — pull via the afcclient law; feeds docs/lumina_mind (MIND_V2 L1).")
        return out.joined(separator: "\n")
    }
}
