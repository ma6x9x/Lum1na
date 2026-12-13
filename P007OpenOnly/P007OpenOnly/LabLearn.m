//
//  LabLearn.m — per-SKU overlay. Atomic write + F_FULLFSYNC.
//

#import "LabLearn.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"
#import "LabRuntimeOffsets.h"
#import "lumina_core.h"

#import <fcntl.h>
#import <stdlib.h>
#import <unistd.h>

#define LEARN_FILE @"lab_learn.json"

@implementation LabLearn

static NSString *g_pendingArm;

+ (NSString *)learnPath {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [docs stringByAppendingPathComponent:LEARN_FILE];
}

+ (NSMutableDictionary *)loadDoc {
    NSData *d = [NSData dataWithContentsOfFile:[self learnPath]];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
    if ([j isKindOfClass:[NSDictionary class]])
        return [j mutableCopy];
    return [NSMutableDictionary dictionary];
}

+ (void)saveDoc:(NSDictionary *)doc {
    NSData *out = [NSJSONSerialization dataWithJSONObject:doc
                                                  options:NSJSONWritingSortedKeys
                                                    error:nil];
    if (!out) return;
    NSString *path = [self learnPath];
    if (![out writeToFile:path options:NSDataWritingAtomic error:nil]) return;
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) { (void)fcntl(fd, F_FULLFSYNC); (void)close(fd); }
}

+ (NSString *)skuKey {
    NSString *s = [LabDeviceProfile skuName];
    return s.length ? s : @"Unknown";
}

+ (NSDictionary *)row {
    NSDictionary *doc = [self loadDoc];
    NSDictionary *skus = doc[@"skus"];
    NSDictionary *row = [skus isKindOfClass:[NSDictionary class]] ? skus[[self skuKey]] : nil;
    return [row isKindOfClass:[NSDictionary class]] ? row : @{};
}

+ (void)setPendingArm:(NSString *)arm {
    g_pendingArm = arm.length ? [arm copy] : nil;
}

+ (NSString *)pendingArm {
    return g_pendingArm;
}

+ (NSString *)aneModel {
    NSString *arm = g_pendingArm;
    const char *mapped = lumina_ane_model_for_arm(arm.UTF8String);
    if (mapped) return @(mapped);
    NSDictionary *row = [self row];
    NSString *learned = row[@"ane_model"];
    if ([learned isKindOfClass:[NSString class]] && learned.length)
        return learned;
    LabSku sku = [LabDeviceProfile detectedSku];
    /* 12 mini 21D50: 43748 is not live. Smaller in-bounds 127-in for CLASS/FIELD. */
    if (sku == LabSkuA14_21D50)
        return @"XVRC27_127inmin_1out";
    return nil;
}

+ (uint32_t)aneReqIn {
    NSString *arm = g_pendingArm;
    uint32_t mapped = lumina_ane_req_in_for_arm(arm.UTF8String);
    if (mapped) return mapped;
    NSDictionary *row = [self row];
    NSNumber *n = row[@"req_in"];
    if ([n isKindOfClass:[NSNumber class]]) {
        uint32_t v = n.unsignedIntValue;
        if (v >= 2 && v <= 4096 && v != 254u) return v;
    }
    LabSku sku = [LabDeviceProfile detectedSku];
    if (sku == LabSkuA14_21D50) return 127u;
    return 0;
}

+ (BOOL)conversionConfirmed {
    NSString *c = [self row][@"conversion"];
    return [c isKindOfClass:[NSString class]] && [c isEqualToString:@"YES"];
}

+ (BOOL)magicConfirmed {
    NSString *m = [self row][@"magic"];
    return [m isKindOfClass:[NSString class]] && [m isEqualToString:@"PASS"];
}

+ (void)recordOccupancy:(BOOL)occ
             conversion:(BOOL)conv
                  magic:(BOOL)magic
                   heap:(uint64_t)heap
                  model:(NSString *)model
                  reqIn:(uint32_t)reqIn
                 source:(NSString *)source {
    NSMutableDictionary *doc = [self loadDoc];
    NSMutableDictionary *skus = [doc[@"skus"] isKindOfClass:[NSDictionary class]]
        ? [doc[@"skus"] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSString *key = [self skuKey];
    NSMutableDictionary *row = [skus[key] isKindOfClass:[NSDictionary class]]
        ? [skus[key] mutableCopy]
        : [NSMutableDictionary dictionary];
    row[@"ts"] = LabLocalMilitaryNow() ?: @"?";
    row[@"source"] = source ?: @"?";
    row[@"occupancy"] = occ ? @"YES" : @"NO";
    row[@"conversion"] = conv ? @"YES" : @"NO";
    row[@"magic"] = magic ? @"PASS" : @"FAIL";
    if (model.length) row[@"ane_model"] = model;
    if (reqIn >= 2 && reqIn != 254u) row[@"req_in"] = @(reqIn);
    if (heap >= 0xffff000000000000ULL)
        row[@"heap"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)heap];
    if (g_pendingArm.length) row[@"last_arm"] = g_pendingArm;
    const LabOffTab *off = LabOff();
    if (off && off->tag)
        row[@"table"] = [NSString stringWithUTF8String:off->tag];
    skus[key] = row;
    doc[@"skus"] = skus;
    [self saveDoc:doc];
}

+ (void)ingestIdent:(NSString *)ident {
    if (!ident.length) return;
    NSMutableDictionary *doc = [self loadDoc];
    NSMutableDictionary *skus = [doc[@"skus"] isKindOfClass:[NSDictionary class]]
        ? [doc[@"skus"] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSString *key = [self skuKey];
    NSMutableDictionary *row = [skus[key] isKindOfClass:[NSDictionary class]]
        ? [skus[key] mutableCopy]
        : [NSMutableDictionary dictionary];
    row[@"ident"] = ident;
    row[@"ident_ts"] = LabLocalMilitaryNow() ?: @"?";
    skus[key] = row;
    doc[@"skus"] = skus;
    [self saveDoc:doc];
}

+ (void)ingestBootIntel {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!docs.length) return;
    NSString *path = [docs stringByAppendingPathComponent:@"p139_boot_intel.txt"];
    NSString *txt = [NSString stringWithContentsOfFile:path
                                              encoding:NSUTF8StringEncoding
                                                 error:nil];
    if (!txt.length) return;
    NSMutableDictionary *doc = [self loadDoc];
    NSMutableDictionary *skus = [doc[@"skus"] isKindOfClass:[NSDictionary class]]
        ? [doc[@"skus"] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSString *key = [self skuKey];
    NSMutableDictionary *row = [skus[key] isKindOfClass:[NSDictionary class]]
        ? [skus[key] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSUInteger cap = MIN(txt.length, (NSUInteger)4096);
    row[@"p139"] = [txt substringToIndex:cap];
    row[@"p139_ts"] = LabLocalMilitaryNow() ?: @"?";
    NSRegularExpression *re =
        [NSRegularExpression regularExpressionWithPattern:@"0x[fF]{6,}[0-9a-fA-F]+"
                                                  options:0 error:nil];
    NSTextCheckingResult *m = [re firstMatchInString:txt options:0
                                               range:NSMakeRange(0, txt.length)];
    if (m) {
        NSString *hex = [txt substringWithRange:m.range];
        unsigned long long v = strtoull(hex.UTF8String, NULL, 16);
        if (lumina_kptr_zone((uint64_t)v))
            row[@"p139_heap"] = hex;
    }
    skus[key] = row;
    doc[@"skus"] = skus;
    [self saveDoc:doc];
}

+ (void)recordPath:(NSString *)pathId
            result:(NSString *)result
          evidence:(NSString *)evidence {
    if (!pathId.length) return;
    NSMutableDictionary *doc = [self loadDoc];
    NSMutableDictionary *skus = [doc[@"skus"] isKindOfClass:[NSDictionary class]]
        ? [doc[@"skus"] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSString *key = [self skuKey];
    NSMutableDictionary *row = [skus[key] isKindOfClass:[NSDictionary class]]
        ? [skus[key] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSMutableDictionary *paths = [row[@"paths"] isKindOfClass:[NSDictionary class]]
        ? [row[@"paths"] mutableCopy]
        : [NSMutableDictionary dictionary];
    NSString *ev = evidence ?: @"";
    if (ev.length > 160) ev = [ev substringToIndex:160];
    paths[pathId] = @{
        @"result": result.length ? result : @"HOLD",
        @"evidence": ev,
        @"ts": LabLocalMilitaryNow() ?: @"?",
    };
    row[@"paths"] = paths;
    row[@"path_ts"] = LabLocalMilitaryNow() ?: @"?";
    skus[key] = row;
    doc[@"skus"] = skus;
    [self saveDoc:doc];
}

+ (NSDictionary *)pathResults {
    id p = [self row][@"paths"];
    return [p isKindOfClass:[NSDictionary class]] ? p : @{};
}

/* ---- v2 autopilot layer --------------------------------------------------- */

+ (NSString *)docsDir {
    return [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                 NSUserDomainMask, YES) firstObject];
}

+ (NSString *)lanesPath {
    return [[self docsDir] stringByAppendingPathComponent:@"lab_lanes.json"];
}

+ (NSMutableDictionary *)lanesDoc {
    NSData *d = [NSData dataWithContentsOfFile:[self lanesPath]];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
    if ([j isKindOfClass:[NSDictionary class]]) return [j mutableCopy];
    return [NSMutableDictionary dictionary];
}

+ (void)setLane:(NSString *)lane
          status:(NSString *)status
             sku:(NSString *)sku
          reason:(NSString *)reason {
    if (lane.length == 0 || status.length == 0) return;
    NSMutableDictionary *doc = [self lanesDoc];
    NSMutableDictionary *lanes = [doc[@"lanes"] isKindOfClass:[NSDictionary class]]
        ? [doc[@"lanes"] mutableCopy] : [NSMutableDictionary dictionary];
    NSString *why = reason ? [reason copy] : @"";
    if (why.length > 200) why = [why substringToIndex:200];
    lanes[lane] = @{
        @"status": status, @"sku": sku ? sku : @"",
        @"reason": why, @"ts": LabLocalMilitaryNow() ? LabLocalMilitaryNow() : @"?",
    };
    doc[@"lanes"] = lanes;
    NSData *out = [NSJSONSerialization dataWithJSONObject:doc
                                                 options:NSJSONWritingSortedKeys error:nil];
    NSString *path = [self lanesPath];
    if ([out writeToFile:path options:NSDataWritingAtomic error:nil]) {
        int fd = open(path.fileSystemRepresentation, O_RDONLY);
        if (fd >= 0) { (void)fcntl(fd, F_FULLFSYNC); (void)close(fd); }
    }
}

+ (BOOL)laneClosed:(NSString *)probeId {
    NSDictionary *lanes = [self lanesDoc][@"lanes"];
    if (![lanes isKindOfClass:[NSDictionary class]] || probeId.length == 0) return NO;
    NSString *sku = [self skuKey];
    for (NSString *lane in lanes) {
        NSDictionary *row = lanes[lane];
        if (![row isKindOfClass:[NSDictionary class]]) continue;
        if (![row[@"status"] isEqual:@"closed"]) continue;
        NSString *scope = [row isKindOfClass:[NSDictionary class]] ? row[@"sku"] : nil;
        if ([scope isKindOfClass:[NSString class]] && scope.length &&
            ![scope isEqualToString:sku]) continue;
        if ([probeId isEqualToString:lane] ||
            [probeId hasPrefix:lane] || [lane hasPrefix:probeId]) return YES;
    }
    return NO;
}

+ (NSString *)harvestReceipts:(NSString *)log probe:(NSString *)probeId {
    if (log.length == 0 || probeId.length == 0) return nil;
    /* the kernel image window for each chip layout the fleet runs (unslid base
       plus the largest slide seen), then the kernel heap window */
    const uint64_t kA14Lo = 0xfffffff007004000ULL, kA14Hi = 0xfffffff0c0000000ULL;
    const uint64_t kTLo = 0xfffffe0007004000ULL, kTHi = 0xfffffe0040000000ULL;
    const uint64_t kHeapLo = 0xffffffe000000000ULL, kHeapHi = 0xfffffff000000000ULL;
    NSArray<NSString *> *skipWords =
        @[@"static_base", @"unslid", @"kernproc", @"laboff", @"proven",
          @"queuecreate", @"offset table", @"track:", @"table="];
    NSRegularExpression *re =
        [NSRegularExpression regularExpressionWithPattern:@"0x[0-9a-fA-F]{16}"
                                                  options:0 error:nil];
    __block NSUInteger text = 0, heap = 0;
    NSMutableOrderedSet *exText = [NSMutableOrderedSet orderedSet];
    NSMutableOrderedSet *exHeap = [NSMutableOrderedSet orderedSet];
    [log enumerateLinesUsingBlock:^(NSString *line, BOOL *stop) {
        NSString *low = line.lowercaseString;
        for (NSString *w in skipWords)
            if ([low containsString:w]) return;
        NSArray<NSTextCheckingResult *> *ms =
            [re matchesInString:line options:0 range:NSMakeRange(0, line.length)];
        for (NSTextCheckingResult *m in ms) {
            uint64_t v = strtoull([line substringWithRange:m.range].UTF8String, NULL, 16);
            NSString *shown = [NSString stringWithFormat:@"0x%llx", (unsigned long long)v];
            if ((v >= kA14Lo && v < kA14Hi) || (v >= kTLo && v < kTHi)) {
                text++;
                if (exText.count < 4) [exText addObject:shown];
            } else if (v >= kHeapLo && v < kHeapHi) {
                heap++;
                if (exHeap.count < 4) [exHeap addObject:shown];
            }
        }
    }];
    if (text == 0 && heap == 0) return nil;
    NSMutableDictionary *doc = [self loadDoc];
    NSMutableDictionary *all = [doc[@"receipts"] isKindOfClass:[NSDictionary class]]
        ? [doc[@"receipts"] mutableCopy] : [NSMutableDictionary dictionary];
    NSString *key = [self skuKey];
    NSMutableDictionary *perSku = [all[key] isKindOfClass:[NSDictionary class]]
        ? [all[key] mutableCopy] : [NSMutableDictionary dictionary];
    NSMutableDictionary *row = [perSku[probeId] isKindOfClass:[NSDictionary class]]
        ? [perSku[probeId] mutableCopy] : [NSMutableDictionary dictionary];
    NSNumber *pt = [row[@"text"] isKindOfClass:[NSNumber class]] ? row[@"text"] : @0;
    NSNumber *ph = [row[@"heap"] isKindOfClass:[NSNumber class]] ? row[@"heap"] : @0;
    row[@"text"] = @(pt.unsignedIntegerValue + text);
    row[@"heap"] = @(ph.unsignedIntegerValue + heap);
    if (exText.count) row[@"ex_text"] = exText.array;
    if (exHeap.count) row[@"ex_heap"] = exHeap.array;
    row[@"ts"] = LabLocalMilitaryNow() ? LabLocalMilitaryNow() : @"?";
    perSku[probeId] = row;
    all[key] = perSku;
    doc[@"receipts"] = all;
    [self saveDoc:doc];
    return [NSString stringWithFormat:
            @"receipts filed for %@ on %@: kernel-image-band %lu, heap-band %lu "
            @"(candidates until Ghidra confirms them on this SKU)",
            probeId, key, (unsigned long)text, (unsigned long)heap];
}

/* the per-probe evidence value from the bandit ledger: 0..1 */
+ (double)ledgerMean:(NSString *)domainId pulls:(NSUInteger *)pulls {
    *pulls = 0;
    NSString *path = [[self docsDir] stringByAppendingPathComponent:@"lab_bandit.json"];
    NSData *d = [NSData dataWithContentsOfFile:path];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
    NSDictionary *domains = [j isKindOfClass:[NSDictionary class]] ? j[@"domains"] : nil;
    if (![domains isKindOfClass:[NSDictionary class]]) return 0;
    NSDictionary *dom = [domains[domainId] isKindOfClass:[NSDictionary class]]
        ? domains[domainId] : nil;
    if (![dom isKindOfClass:[NSDictionary class]]) return 0;
    NSDictionary *arms = [dom[@"arms"] isKindOfClass:[NSDictionary class]] ? dom[@"arms"] : nil;
    if (![arms isKindOfClass:[NSDictionary class]]) return 0;
    double sum = 0;
    for (NSString *arm in arms) {
        NSDictionary *outs = [arms[arm] isKindOfClass:[NSDictionary class]] ? arms[arm] : nil;
        if (!outs) continue;
        for (NSString *oc in outs) {
            double c = [outs[oc] doubleValue];
            double reward = 0.25;                      /* miss / unknown class */
            if ([oc isEqualToString:@"door"]) reward = 1.0;
            else if ([oc isEqualToString:@"fires"] || [oc isEqualToString:@"occupancy"] ||
                     [oc isEqualToString:@"abort"]) reward = 0.5;
            else if ([oc isEqualToString:@"maf"] || [oc isEqualToString:@"family-b"] ||
                     [oc isEqualToString:@"processDied"]) reward = 0.0;
            *pulls += (NSUInteger)c;
            sum += c * reward;
        }
    }
    return sum;
}

+ (NSArray<NSString *> *)autopilot:(NSArray<NSString *> *)ids limit:(NSUInteger)limit {
    NSMutableArray<NSString *> *kept = [NSMutableArray array];
    NSMutableArray<NSNumber *> *nOf = [NSMutableArray array];
    NSMutableArray<NSNumber *> *rOf = [NSMutableArray array];
    for (NSString *anId in ids) {
        if ([self laneClosed:anId]) continue;
        NSUInteger n = 0;
        double r = [self ledgerMean:anId pulls:&n];
        if (n == 0) r = [self ledgerMean:[@"learn." stringByAppendingString:anId] pulls:&n];
        [kept addObject:anId]; [nOf addObject:@(n)]; [rOf addObject:@(r)];
    }
    double total = 0;
    for (NSNumber *x in nOf) total += x.doubleValue;
    NSMutableArray<NSArray *> *ranked = [NSMutableArray array];
    for (NSUInteger i = 0; i < kept.count; i++) {
        double n = nOf[i].doubleValue;
        /* UCB1 over probes; a probe never run on any device goes first */
        double score = (n == 0) ? 3.0
            : rOf[i].doubleValue / n + sqrt(2.0 * log(total < 2 ? 2 : total) / n);
        [ranked addObject:@[ @(score), kept[i] ]];
    }
    [ranked sortUsingComparator:^NSComparisonResult(NSArray *a, NSArray *b) {
        double d = [a[0] doubleValue] - [b[0] doubleValue];
        return d > 0 ? NSOrderedAscending : (d < 0 ? NSOrderedDescending : NSOrderedSame);
    }];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSArray *pair in ranked) {
        if (out.count >= limit) break;
        [out addObject:pair[1]];
    }
    return [out copy];
}

+ (NSString *)autopilotLine:(NSArray<NSString *> *)ids {
    /* Lanes proven closed by reading the kernel (2026-12-12/13). Written once;
       an operator can reopen one by deleting its row from lab_lanes.json. */
    NSDictionary *known = @{
        @"p189": @"T8150_24C65: the send-request handler bounds in + out to 255 "
                 @"before the prewire (0xfffffe0008c652d0); the tap only prints a notice",
        @"p088": @"T8150_24C65: the 192-record premise is A14-only; this chip's "
                 @"request object holds 256 records",
        @"p183": @"T8150_24C65: 21M reads vs 158k swaps, no anomaly, no stale read",
        @"lightsword": @"T8150_24C65: calib v14 on 2026-12-13: 30552 correct, 0 wrong, "
                       @"0 foreign, 0 reclaim hits; the 8 flagged pointers equal the probe's own fill",
        @"p101": @"T8150_24C65: the 23F77 dmaref law is absent — the RC kext holds two atomics "
                @"in its whole code and no 16-bit op touches md+0x34; requests carry "
                @"pDMACommand per object instead. Retain-wrap and release-skip do nothing here",
    };
    NSDictionary *have = [self lanesDoc][@"lanes"];
    for (NSString *lane in known) {
        if (![have isKindOfClass:[NSDictionary class]] || !have[lane]) {
            NSArray<NSString *> *parts = [known[lane] componentsSeparatedByString:@": "];
            NSString *why = [[parts subarrayWithRange:NSMakeRange(1, parts.count - 1)]
                             componentsJoinedByString:@": "];
            [self setLane:lane status:@"closed" sku:parts[0] reason:why];
        }
    }
    NSMutableArray<NSString *> *closed = [NSMutableArray array];
    for (NSString *anId in ids)
        if ([self laneClosed:anId] && ![closed containsObject:anId]) [closed addObject:anId];
    NSArray<NSString *> *top = [self autopilot:ids limit:4];
    if (top.count == 0)
        return [NSString stringWithFormat:
                @"[autopilot] nothing to run (%lu lanes closed on this SKU)",
                (unsigned long)closed.count];
    NSMutableString *line = [NSMutableString stringWithFormat:@"[autopilot] next: %@", top[0]];
    if (top.count > 1) {
        [line appendString:@"  then: "];
        [line appendString:[[top subarrayWithRange:NSMakeRange(1, top.count - 1)]
                           componentsJoinedByString:@", "]];
    }
    if (closed.count) {
        [line appendString:@"  | closed on this SKU: "];
        [line appendString:[closed componentsJoinedByString:@", "]];
    }
    return line;
}

@end
