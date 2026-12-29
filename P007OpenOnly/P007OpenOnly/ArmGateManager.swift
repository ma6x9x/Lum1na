//
//  ArmGateManager.swift — the ARMORY: in-app writer for arm-file gates.
//
//  2026-11-20. The panic-possible stages (LSIDCalib v12/v13, the lswkrw law,
//  p168 dangle, p169 malformed-type, p176 window loop) are gated by marker
//  files in Documents. Until now the only way to raise one was hand-creating
//  the file via the Files app — awkward enough that armed stages were rarely
//  raised correctly. The ARMORY writes/removes the markers in-app; they
//  persist across boots (Documents survives; app reinstall clears it).
//
//  Law preserved: presence-gated only, no content parsing — every reader in
//  the tree checks fileExistsAtPath. The marker body is provenance (WHO/WHEN
//  raised the gate), never configuration. Writes follow the PersistentLogStore
//  durability convention: POSIX open/write/F_FULLFSYNC.
//
//  Keep `gates` in sync when a probe adds a presence gate (grep _arm.txt).
//

import Foundation
import Darwin

enum ArmGate {
    struct Gate: Identifiable {
        let file: String
        let title: String
        let note: String
        /// VALUE gate: when set, the marker body is this value (e.g. a path
        /// knob a probe reads as content) instead of a provenance stamp.
        /// Presence law unchanged — readers that only check existence are
        /// unaffected; readers that parse content get the intended value.
        var value: String? = nil
        var id: String { file }
    }

    /// Every presence gate in the tree (readers check existence only).
    /// VALUE gates carry the content their reader parses.
    static let gates: [Gate] = [
        .init(file: "lswkrw_arm.txt",
              title: "LightSword KRW (lswkrw law)",
              note: "presence gate, no content parsing"),
        .init(file: "p168_dangle_arm.txt",
              title: "P168 dangle (112477)",
              note: "PANIC-POSSIBLE — fresh boot, ONE tap"),
        .init(file: "p169_arm.txt",
              title: "P169 malformed type-id",
              note: "PANIC-POSSIBLE — fresh boot, ONE tap"),
        .init(file: "p176_arm.txt",
              title: "P176 window loop",
              note: "PANIC-POSSIBLE (reviewed 2026-11-18: parked)"),
        .init(file: "p116_rw_path.txt",
              title: "P116 rw probe (WRITE escape)",
              note: "VALUE gate — arms the p116 read-write test with the safe /var/mobile target; the next p116 tap tests the WRITE class",
              value: "/var/mobile/Library/p116_rw_probe.txt"),
        .init(file: "p073_victim.txt",
              title: "P073 victim class = INPCB",
              note: "VALUE gate (v7h dial) — switches the p073 hole band to LIVE UDP sockets: a smashed inpcb is adopted directly by SocketKRW (the ANE lane's conversion door)",
              value: "inpcb"),
        .init(file: "p132_land.txt",
              title: "P132 landing stage",
              note: "presence gate — arms the p073 landing stage inside the P132 chain frame"),
        .init(file: "t8_race_arm.txt",
              title: "T8 aio->NECP race stage",
              note: "presence gate — arms the T8 (krw8) aio close-race + the same-CPU NECP battery (the 192-class reclaim). PANIC-POSSIBLE at the teardown's second put — fresh boot, ONE tap. Unarmed = the PANIC-FREE dry lane"),
        .init(file: "p200_arm.txt",
              title: "P200 sequencer S3 (recycle-capture)",
              note: "presence gate — includes the p198 field-reflection capture roll in the p200 one-tap sequence. PANIC-POSSIBLE — p198's own arm file still governs its marker write"),
        .init(file: "p201_arm.txt",
              title: "P201 stack-park groom (Stage B)",
              note: "presence gate — runs the bounded kernel-stack park/release groom (4 x 256 threads) between type-11 stale-page read bursts. Unarmed still runs Stage E engage control + Stage A raw bursts. Kill switch p201_noarm.txt"),
        .init(file: "p202_arm.txt",
              title: "P202 S3 unmodified-HWX load",
              note: "presence gate — loads an UNMODIFIED .hwx (Documents/p202_model.hwx or the p202_apple_model.hwx copy minted in S1) via PreCompiled loadModel options and logs _ANEErrorLoadStage. No plane patching in v1. Kill switch p202_noarm.txt"),
        .init(file: "p017_arm.txt",
              title: "P017 fix21 64788 GMD live-hold race",
              note: "PANIC-POSSIBLE — iPhone13,2/23F77 only, catalog p017v2. Split-cluster A tag1 / B tag2, preallocated page pool, 8-GMD live-hold batch reclaim; C/D cross-zone inpcb/kmsg churn removed. Unarmed = non-racing calib smoke only. Kill switch p017_noarm.txt. ONE tap after force-quit. cd8/d00 = user<->user IOMD swap, NOT KRW. hasKread=NO"),
    ]

    // MARK: the P199 mode selector (the v10/v11 mode FILE, one at a time)

    /// The arm-file law for p199_mode.txt: the PROBE reads this content
    /// (trimmed). Off = the file is removed (the v9 default recipe).
    static func p199Mode() -> String {
        let url = URL(fileURLWithPath: path("p199_mode.txt"))
        guard let raw = try? String(contentsOf: url, encoding: .utf8) else { return "" }
        let m = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return ["spray", "twosurf", "solo1", "solo0"].contains(m) ? m : ""
    }

    /// Write the mode file with the rig's F_FULLFSYNC provenance law.
    /// Returns the mode now in force.
    @discardableResult
    static func setP199Mode(_ mode: String) -> String {
        let p = URL(fileURLWithPath: path("p199_mode.txt"))
        if mode.isEmpty {
            try? FileManager.default.removeItem(at: p)
            return ""
        }
        let body = mode + "\n"
        if let data = body.data(using: .utf8) {
            try? data.write(to: p, options: .atomic)
            if let h = FileHandle(forWritingAtPath: p.path) {
                _ = h.seekToEndOfFile()
                try? h.close()
            }
        }
        return mode
    }

    static var documents: String {
        NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? ""
    }

    static func path(_ file: String) -> String {
        (documents as NSString).appendingPathComponent(file)
    }

    static func isSet(_ file: String) -> Bool {
        FileManager.default.fileExists(atPath: path(file))
    }

    private static func stamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss z"
        return f.string(from: Date())
    }

    /// Raise (write marker + F_FULLFSYNC) or lower (unlink) a gate.
    /// Returns the resulting state (true = gate present).
    @discardableResult
    static func set(_ file: String, armed: Bool) -> Bool {
        let p = path(file)
        let pNS = p as NSString    /* fileSystemRepresentation is NSString-side on the 16.4 SDK */
        if armed {
            /* VALUE gates carry the content their reader parses (the p116 rw
               target path); everything else gets the provenance stamp. */
            let body: String
            if let v = Self.gates.first(where: { $0.file == file })?.value {
                body = v + "\n"
            } else {
                body = "armed \(stamp()) — raised in-app (ARMORY)\n"
            }
            let fd = open(pNS.fileSystemRepresentation, O_CREAT | O_WRONLY | O_TRUNC, 0o644)
            guard fd >= 0 else { return false }
            defer { close(fd) }
            let bytes = Array(body.utf8)
            let n = bytes.withUnsafeBufferPointer { ptr in
                write(fd, ptr.baseAddress, ptr.count)
            }
            if n != bytes.count { return false }
            fcntl(fd, F_FULLFSYNC)   // the PersistentLogStore durability law
        } else {
            unlink(pNS.fileSystemRepresentation)
        }
        return armed ? isSet(file) : !isSet(file)
    }
}
