//
//  PersistentLogStore.swift
//  Lum1na
//
//  P007-style crash-proof log: POSIX write + F_FULLFSYNC on every line
//  (the only panic-surviving flush pattern, proven in the lab app).
//  No FileHandle: FileHandle.write throws ObjC exceptions that try?
//  cannot catch. POSIX write returns -1 instead.
//
//  TAP markers go to p011_tap_log.txt BEFORE a controller runs, same
//  as P007. After a panic: marker present + no probe START = ObjC
//  entry never ran.
//

import Foundation

public final class PersistentLogStore {
    public static let shared = PersistentLogStore()

    public static let sessionStartMarker = "=== SESSION START"
    public static let sessionEndMarker = "=== SESSION END"
    public static let tapLogName = "p011_tap_log.txt"
    public static let consoleLogName = "lum1na_console.log"

    /// Catalog / stage id → Documents probe log. Keep in sync with
    /// filenames the ObjC probes already write; do not rename those files.
    public static let probeLogFiles: [String: String] = [
        "aks": consoleLogName,
        "p044": "p06x_p044_log.txt",
        "conv": "p044_aks_kaslr_reach_log.txt",
        "p044chain": "p06x_ane254chain_log.txt",
        "swordforge": "p122_swordforge_log.txt",
        "p100autopilot": "p100_learn_log.txt",
        "p110": "p110_swapclaim_log.txt",
        "p112": "p112_cgshading_log.txt",
        "p114": "p114_surfaceleak_log.txt",
        "p167": "p167_f1_log.txt",
        "p168": "p168_iosurf112477_log.txt",
        "p169": "p169_osunser_log.txt",
        "p170": "p170_t8150_log.txt",
        "p171": "p171_oracle_log.txt",
        "p172": "p172_m2_contract_log.txt",
        "p173": "p173_kamui_log.txt",
        "p174": "p174_agx_ab_log.txt",
        "p177": "p177_conductor_log.txt",
        "p179": "p179_necp_flow_log.txt",
        "p180": "p180_neon_stack_alias_log.txt",
        "p181": "p181_door_census_log.txt",
        "p182": "p182_aks_kaslr_log.txt",
        "p183": "p183_necp_sockattr_race_log.txt",
        "p184": "p184_t8_falsify_log.txt",
        "p185": "p185_sid_census_log.txt",
        "p186": "p186_auto_aim_log.txt",
        "p187": "p187_target_holder_log.txt",
        "p188": "p188_auto_cross_log.txt",
        "p189": "p189_prewire_capacity_log.txt",
        "krw8": "t8_necp_reclaim_log.txt",
        "p175": "p175_kamui_census_log.txt",
        "p176": "p176_f1seed_log.txt",

        "p115": "p115_m2peek_log.txt",
        "p116": "p116_sandboxext_toctou_log.txt",
        "p164": "p164_mcm_census_log.txt",
        "p117": "p117_entecho_log.txt",
        "p118": "p118_bootlearn_log.txt",
        "p119": "p119_staleupl_log.txt",
        "p120": "p120_newresource_log.txt",
        "p121": "p121_closemerge_log.txt",
        "p127": "p127_fencepress_log.txt",
        "p128": "p128_fencerace_log.txt",
        "p129": "p129_fencefill_log.txt",
        "p130": "p130_fencesecondtable_log.txt",
        "p131": "p131_qldetour_log.txt",
        "p132": "p132_chainframe_log.txt",
        "p133": "p133_readframe_log.txt",
        "p134": "p134_routea_log.txt",
        "p135": "p135_routeb_log.txt",
        "p136": "p136_routec_log.txt",
        "p137": "p137_latch_log.txt",
        "p138": "p138_routed_log.txt",
        "p139": "p139_bootintel_log.txt",
        "pathtest": "p_path_test_log.txt",
        "p140": "p140_groundtruth_log.txt",
        "p141": "p141_oracle_log.txt",
        "p142": "p142_avetemporal_log.txt",
        "p143": "p143_rocketdoor_log.txt",
        "p144": "p144_ave2config_log.txt",
        "p145": "p145_composition_log.txt",
        "p147": "p147_lifecycle_log.txt",
        "p148": "p148_aveblob_log.txt",
        "p149": "p149_t8150krw_log.txt",
        "shapecensus": "p123_shapecensus_log.txt",
        "descforge": "p113_descforge_log.txt",
        "swordchain": "p125_swordchain_log.txt",
        "lsidcalib": "racecalib_log.txt",
        "krw": "p06x_krw_log.txt",
        "krw2": "p06x_krw2_log.txt",
        "krw3": "p06x_krw3_log.txt",
        "krw4": "p06x_krw4_log.txt",
        "krw5": "p06x_krw5_log.txt",
        "krw6": "p06x_krw6_log.txt",
        "krw7": "p06x_krw7_log.txt",
        "aio84530": "p84530_aio_kqueue_log.txt",
        "p063kq": "p84530_aio_kqueue_log.txt",
        "p090": "p090_momentarius_log.txt",
        /* p035/p036/p037 already present below — DUPLICATE KEYS in a Swift
           dictionary literal TRAP AT RUNTIME (the 15:27 launch-crash
           receipt: EXC_BREAKPOINT in Dictionary.init(dictionaryLiteral:)
           during probeLogFiles' one-time init). Never re-add them here. */
        "p063": "p84530_aio_kqueue_log.txt",
        "p065": "p065_facet_a_log.txt",
        "p066": "p066_ave_enctype_log.txt",
        "p067": "p067_avd_reach_log.txt",
        "p068": "p068_chroot_priv_log.txt",
        "p069": "p069_dma_command_log.txt",
        "p101": "p101_dma_command_fire_log.txt",
        "p102": "p102_titan_write_log.txt",
        "p070": "p070_chain_sequencer_log.txt",
        "p071": "p071_ane_overflow_log.txt",
        "p072": "p072_file_parser_log.txt",
        "ht149041": "p064_ht149041_chain_log.txt",
        "darksword": "p091_darksword_map_log.txt",
        "liter8": "p092_liter8_patch_log.txt",
        "intel": "p093_intel_log.txt",
        "p094": "p094_kernproc_log.txt",
        "p095": "p095_ucred_log.txt",
        "p097": "p097_consolesec_log.txt",
        "p098": "p098_m2scaler_diag_log.txt",
        "p108": "p108_diskimages_census_log.txt",
        "p109": "p109_ane_selsweep_log.txt",
        "p099": "p099_aneprewire_log.txt",
        "kreadtest": "lum1na_kread_test_log.txt",
        "ident": "device_ident_log.txt",
        "lightsword": "p06x_lightsword_log.txt",
        "lsabc": "p06x_lsabc_log.txt",
        "coldforge": "p06x_coldforge_log.txt",
        "rapier": "p06x_rapier_log.txt",
        "anvil": "p06x_anvil_log.txt",
        "p027": "p06x_p027_log.txt",
        "badquery": "p06x_badquery_log.txt",
        "p010": "p010_queue_leak_log.txt",
        "p017v2": "p017_confused_deputy_log.txt",
        "p032": "p032_ane_open_log.txt",
        "p033": "p033_coreml_1in1out_log.txt",
        "p034": "p034_kmsg3072_occupancy_log.txt",
        "p040": "p040_ns_dest_log.txt",
        "p041": "p041_slide_dest_map_log.txt",
        "staleentry": "p06x_IOGPUStaleEntry_log.txt",
        "socketkrw": "p06x_socketkrw_log.txt",
        "replacerace": "p06x_IOGPUReplaceRace_log.txt",
        "p042": "p042_reachability_log.txt",
        "stalepage": "p06x_GPUStalePage_log.txt",
        "p046": "p046_f77_patch_oracle_log.txt",
        "p050": "p050_getattrlist_oob_log.txt",
        "p051": "p051_apfs_xattr_log.txt",
        "p053": "p053_necp_dfree_log.txt",
        "p054": "p054_reap_list_log.txt",
        "p055": "p055_iosurface_upl_log.txt",
        "p009": "p009_pathb_log.txt",
        "p035": "p035_ave_wrap_log.txt",
        "p036": "p036_ave_paint_log.txt",
        "p037": "p037_ave_paint_log.txt",
        "p038": "p038_w_hunt_log.txt",
        "p043": "p043_write_class_map_log.txt",
        "p045": "p045_kmsg_recv_oracle_log.txt",
        "p052": "p052_nstream_extend_log.txt",
        "p073": "p073_ane_second_table_log.txt",
        "p074": "p06x_p074_log.txt",
        "p075": "p06x_p075_log.txt",
        "p103": "p103_m2scaler_census_log.txt",
        "p104": "p104_sepks_census_log.txt",
        "p161": "p161_sepks_testuc_log.txt",
        "p163": "p163_desc_ool_log.txt",
        "p105": "p105_iosurface_gates_log.txt",
        "p106": "p106_jpeg_teardown_oracle_log.txt",
        "p107": "p107_ave_wrap_dims_log.txt",
        "cskrw": consoleLogName,
        "cscalib": "racecalib_log.txt",
        "luminakrw": "lumina_krw_log.txt",
        "apfs84523": "p052_nstream_extend_log.txt",
        "p057": "p057_wvek_log.txt",
        "p058": "p058_jpeg_log.txt",
        "p061": "p061_enctype_log.txt",
        "p062": "p06x_P062_log.txt",
        "p064": "p06x_P064_log.txt",
        "p005": consoleLogName,
        "lockdownd": consoleLogName,
        "p056": "p056_vt_compression_log.txt",
        "board": "lum1na_board.json",
        "afterkread": "p06x_afterkread_log.txt",
        "krwlib": "p06x_krwlib_log.txt",
        "cs2core": "cs2_core_log.txt",
        "dopaminecompat": "dopaminecompat_log.txt",
        "KERNEL": consoleLogName,
        "SANDBOX": consoleLogName,
        "DAEMON": "p054_reap_list_log.txt",
        "PATCHSET": consoleLogName,
        "FULL CHAIN": consoleLogName,
        "Full Chain": consoleLogName,
        "Full": consoleLogName
    ]

    private let docsURL: URL
    private let fileURL: URL
    private let tapURL: URL
    private let writeQueue = DispatchQueue(label: "lum1na.logstore", qos: .utility)

    private init() {
        docsURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        fileURL = docsURL.appendingPathComponent(PersistentLogStore.consoleLogName)
        tapURL = docsURL.appendingPathComponent(PersistentLogStore.tapLogName)
        if !FileManager.default.fileExists(atPath: fileURL.path) {
            FileManager.default.createFile(atPath: fileURL.path, contents: nil)
        }
        if !FileManager.default.fileExists(atPath: tapURL.path) {
            FileManager.default.createFile(atPath: tapURL.path, contents: nil)
        }
    }

    // MARK: Writing (POSIX, exception-free, F_FULLFSYNC)

    private func writeSync(to url: URL, text: String, flush: Bool) {
        let fd = open(url.path, O_CREAT | O_WRONLY | O_APPEND, 0o644)
        guard fd >= 0 else { return }
        defer { close(fd) }
        text.withCString { ptr in
            _ = write(fd, ptr, strlen(ptr))
        }
        if flush {
            fcntl(fd, F_FULLFSYNC)
        }
    }

    /// Every console line is durable, matching P007 probe `p0xx_log` + F_FULLFSYNC.
    public func append(_ line: String) {
        writeQueue.sync {
            writeSync(to: fileURL, text: line + "\n", flush: true)
        }
    }

    /// Synchronous append with a durable flush. Same as `append` now;
    /// kept so existing call sites stay panic-safe.
    public func appendDurable(_ line: String) {
        append(line)
    }

    /// Tap marker: written BEFORE a controller runs. After a panic,
    /// marker present + no invoke/START line = the entry never executed.
    public func logTap(_ id: String) {
        let stamp = LabTime.militaryNow()
        let line = "TAP \(id) \(stamp)"
        writeQueue.sync {
            writeSync(to: tapURL, text: line + "\n", flush: true)
            writeSync(to: fileURL, text: line + "\n", flush: true)
        }
    }

    public func writeSessionStart() {
        let stamp = LabTime.militaryNow()
        let machine = LabTime.sysctl("hw.machine")
        let osversion = LabTime.sysctl("kern.osversion")
        let release = LabTime.unameRelease()
        let ident = [
            "\(PersistentLogStore.sessionStartMarker) \(stamp) ===",
            "machine        \(machine)",
            "osversion      \(osversion)",
            "release        \(release)",
            "chip           \(DeviceUtils.currentChip)",
            "category       \(DeviceUtils.deviceCategory)",
            "Runtime profile always wins."
        ].joined(separator: "\n")
        appendDurable(ident)
    }

    public func markSessionEnd() {
        appendDurable("\(PersistentLogStore.sessionEndMarker) \(LabTime.militaryNow()) ===")
    }

    // MARK: Reading

    public func readAll() -> String? {
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func readTapLog() -> String? {
        guard let data = try? Data(contentsOf: tapURL) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Last app session only. Split on `=== SESSION START`, never on a
    /// probe banner like `=== P044 Session … ===` (that ate panic logs).
    public func lastSession(_ full: String) -> String {
        lastSession(full, previous: false)
    }

    public func lastSession(_ full: String, previous: Bool) -> String {
        let trimmed = full.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return trimmed }
        let lines = trimmed.components(separatedBy: "\n")
        var starts: [Int] = []
        for (i, line) in lines.enumerated() {
            if line.hasPrefix(PersistentLogStore.sessionStartMarker) {
                starts.append(i)
            }
        }
        guard let last = starts.last else { return trimmed }
        if previous, starts.count >= 2 {
            let prev = starts[starts.count - 2]
            return lines[prev..<last].joined(separator: "\n")
        }
        return lines[last...].joined(separator: "\n")
    }

    public struct HourLog: Identifiable, Hashable {
        public let id: String
        public let name: String
        public let modified: Date
        public let url: URL
    }

    /// Probe logs and the console file touched in the last hour, newest first.
    /// Scanned only when the gallery opens, not on the home screen.
    public func logsTouched(within interval: TimeInterval) -> [HourLog] {
        let fm = FileManager.default
        let cutoff = Date().addingTimeInterval(-interval)
        guard let urls = try? fm.contentsOfDirectory(
            at: docsURL,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return [] }
        var items: [HourLog] = []
        for url in urls {
            let name = url.lastPathComponent
            let isLog = name.hasSuffix("_log.txt") || name == Self.consoleLogName
                || name == Self.tapLogName
            guard isLog else { continue }
            let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?
                .contentModificationDate ?? .distantPast
            guard modified >= cutoff else { continue }
            items.append(HourLog(id: name, name: name, modified: modified, url: url))
        }
        return items.sorted { $0.modified > $1.modified }
    }

    public func readLog(at url: URL) -> String {
        (try? String(contentsOf: url, encoding: .utf8)) ?? "(unreadable)"
    }

    public func lastTapId() -> String? {
        guard let tapRaw = readTapLog() else { return nil }
        for line in tapRaw.split(separator: "\n").reversed() {
            let parts = line.split(separator: " ")
            if parts.count >= 2, parts[0] == "TAP" {
                return String(parts[1])
            }
        }
        return nil
    }

    public func hasUncleanShutdown() -> Bool {
        guard let text = readAll() else { return false }
        guard let lastStart = text.range(of: PersistentLogStore.sessionStartMarker,
                                         options: .backwards) else {
            return false
        }
        let afterStart = text[lastStart.lowerBound...]
        return !afterStart.contains(PersistentLogStore.sessionEndMarker)
    }

    /// One pasteable packet: board + last console session + last TAP file +
    /// tap markers. Call **before** `writeSessionStart` after a panic so
    /// `lastSession` is still the crashed session. After a new SESSION START
    /// pass `previousSession: true`.
    public func captureRecoveryPacket(
        boardJSON: String,
        sku: String,
        unclean: Bool,
        previousSession: Bool = false
    ) -> String {
        let stamp = LabTime.militaryNow()
        let tapId = lastTapId() ?? "none"
        let console = readAll() ?? ""
        let last = lastSession(console, previous: previousSession)
        let tapLines = (readTapLog() ?? "")
            .components(separatedBy: "\n")
            .filter { !$0.isEmpty }
            .suffix(8)
            .joined(separator: "\n")

        var extra = ""
        let probeName = Self.probeLogFiles[tapId] ?? Self.probeLogFiles[tapId.lowercased()]
        if let name = probeName,
           name != Self.consoleLogName,
           name != "lum1na_board.json",
           let body = loadProbeLog(named: name),
           !body.isEmpty {
            extra = "\n=== LAST TAP FILE (\(tapId) → \(name)) ===\n\(body)\n"
        }

        return """
        === LUM1NA RECOVERY \(stamp) ===
        last TAP: \(tapId)
        unclean: \(unclean ? "YES" : "NO")
        sku: \(sku)

        === BOARD ===
        \(boardJSON)
        \(extra)
        === LAST SESSION (console) ===
        \(last.isEmpty ? "(empty)" : last)

        === TAP MARKERS (last 8) ===
        \(tapLines.isEmpty ? "(none)" : tapLines)
        === end ===
        """
    }

    /// Live rebuild. Prefer `ExploitManager.lastRecoveryTranscript` (cached
    /// at launch before SESSION START) so Copy does not pick this session.
    public func recoveryTranscript() -> String {
        captureRecoveryPacket(
            boardJSON: Lum1naBoard.shared().jsonDump(),
            sku: LabDeviceProfile.skuName() as String? ?? "?",
            unclean: false,
            previousSession: true
        )
    }

    private func loadProbeLog(named name: String) -> String? {
        let url = docsURL.appendingPathComponent(name)
        guard let raw = try? String(contentsOf: url, encoding: .utf8), !raw.isEmpty else {
            return nil
        }
        return lastSession(raw)
    }

    private func fallbackConsoleSession() -> String {
        guard let text = readAll(), !text.isEmpty else { return "" }
        return lastSession(text)
    }

    private func newestProbeLog() -> (name: String, body: String)? {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(
            at: docsURL,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return nil }

        let skip: Set<String> = [Self.tapLogName]
        let mapped = Set(Self.probeLogFiles.values)
        var newest: (url: URL, date: Date)?
        for url in files {
            let name = url.lastPathComponent
            let looksLikeLog = name.hasSuffix("_log.txt") || name.hasSuffix("log.txt")
                || mapped.contains(name) || name == Self.consoleLogName
            guard looksLikeLog else { continue }
            guard !skip.contains(name) else { continue }
            let date = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))
                .flatMap(\.contentModificationDate) ?? .distantPast
            if newest == nil || date > newest!.date {
                newest = (url, date)
            }
        }
        guard let win = newest,
              let raw = try? String(contentsOf: win.url, encoding: .utf8),
              !raw.isEmpty else { return nil }
        return (win.url.lastPathComponent, lastSession(raw))
    }

    public func clear() {
        writeQueue.sync {
            try? Data().write(to: fileURL)
            try? Data().write(to: tapURL)
        }
    }
}
