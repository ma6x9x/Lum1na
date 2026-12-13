//
//  LabLearn.h
//  Lum1na
//
//  Per-SKU overlay (Documents/lab_learn.json). Device-observed facts only:
//  ANE model name, REQ_IN, occupancy/conversion receipts, heap VA, last
//  magic self-test. Does not paste kernel VAs into LabOff() — Ghidra first.
//  KERNEL + P044 read this so a ported SKU keeps the model/timing that
//  actually ran, and the bandit can pick the next arm.
//

#import <Foundation/Foundation.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

@interface LabLearn : NSObject

/// Current SKU row (empty dict if none yet).
+ (NSDictionary *)row;

/// Bandit arm KERNEL selected for this process (oob192 / inb191 / small127).
+ (void)setPendingArm:(nullable NSString *)arm;
+ (nullable NSString *)pendingArm;

/// Learned or SKU-default ANE model name. nil = keep P044 compile default.
+ (nullable NSString *)aneModel;

/// Learned or SKU-default REQ_IN. 0 = keep P044 compile default (192 on hunt).
+ (uint32_t)aneReqIn;

/// Device-observed conversion/magic receipts. Overlay never pastes VAs.
+ (BOOL)conversionConfirmed;
+ (BOOL)magicConfirmed;

/// Persist a KERNEL/P044 receipt. heap=0 and empty model are ignored.
+ (void)recordOccupancy:(BOOL)occ
             conversion:(BOOL)conv
                  magic:(BOOL)magic
                   heap:(uint64_t)heap
                  model:(nullable NSString *)model
                  reqIn:(uint32_t)reqIn
                 source:(NSString *)source;

/// P100 LEARN PACKET ingest (chip/sku/table only; no VAs).
+ (void)ingestIdent:(NSString *)ident;

/// P139 dossier ingest. Heap-shaped facts only. Never writes LabOff().
+ (void)ingestBootIntel;

/// Per-path oracle results (occ/conv/p010/p114/p139/kread/p143).
+ (void)recordPath:(NSString *)pathId
            result:(NSString *)result
          evidence:(nullable NSString *)evidence;
+ (NSDictionary *)pathResults;

/// ---- v2 autopilot layer (2026-12-13) ------------------------------------------
/// Device-observed facts only, like the rest of this class. Nothing here writes
/// LabOff(): a filed address is a CANDIDATE until Ghidra confirms it on this SKU.

/// Scan a finished tap's log for kernel-pointer-shaped values and file them per
/// SKU under "receipts". Bands: "text" = inside the kernel image window for this
/// chip's layout (a KASLR-relevant candidate), "heap" = the kernel heap window.
/// Lines that print the app's own offset table are skipped. Returns a summary
/// line, or nil when nothing was found.
+ (nullable NSString *)harvestReceipts:(NSString *)log probe:(NSString *)probeId;

/// Lane registry (Documents/lab_lanes.json). A lane is a catalog id or a prefix
/// of one. sku == nil applies to every SKU. status: "closed" or "open".
+ (void)setLane:(NSString *)lane
          status:(NSString *)status
             sku:(nullable NSString *)sku
          reason:(NSString *)reason;
+ (BOOL)laneClosed:(NSString *)probeId;

/// Rank catalog ids for THIS SKU: lanes closed on this SKU are removed, then
/// UCB1 over the bandit ledger (door 1.0, fires/occupancy 0.5, the rest 0.25,
/// crash 0.0; never-run ids first). Returns "id" strings, best first.
+ (NSArray<NSString *> *)autopilot:(NSArray<NSString *> *)ids limit:(NSUInteger)limit;
/// One display line: the next tap, the three after it, and the closed lanes.
+ (NSString *)autopilotLine:(NSArray<NSString *> *)ids;

@end

NS_ASSUME_NONNULL_END
