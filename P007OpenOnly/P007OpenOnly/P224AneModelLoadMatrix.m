// P224AneModelLoadMatrix.m — p224: iPhone13,2 / 23F77 ONLY ordinary ANE model compile+load+predict matrix
// on Apple system .mlmodelc bundles staged via AFC into Documents/usr_models/.
//
// Why this exists (VERIFIED in notes 342/343):
// - Both routes into kernel ProgramCreateInstance (ANE sel 8 Table A) are entitlement-gated on 23F77:
//     raw IOServiceOpen Table A UC init checks code-signing entitlement com.apple.ane.iokit-user-access (0x87522b4 -> 0x2c7 on fail);
//     aned XPC loadModelNewInstance requires caller entitlement com.apple.aned.private.adapterWeight.allow (valueForEntitlement -> Code=21).
//   p223 device-proven loadModelNewInstance fails at that daemon entitlement gate (Code 21) with zero kernel ProgramCreateInstance calls.
// - Ordinary loadModel IS reachable from our app sandbox (p223 bases all compile=1 load=1 kr=0, clean unloadModel ok=1), and
//   goes through createProgramInstanceForModel -> ANEProgramCreate (not ProgramCreateNewInstance).
// - The 35 .mlmodelc bundles in /usr/libexec of 23F77 rootfs have ZERO precompiled model.hwx files (source-stage Espresso/MIL/pipeline
//   bundles). p224 loads AFC-staged copies from OUR Documents/usr_models (no sandbox extension path issues on /usr) using the exact
//   proven _ANEClient compileModel + loadModel flow, logs programHandle/attributes and attempts ONE small public CoreML prediction
//   per model (zeros input, @try/@catch guarded), then cleanly unloads. Kernel IOLog (pulled afterwards via logarchive) tells us which
//   models produced mutable kernel sections / Zin section layouts or ANE hardware work.
// - Unarmed: no arm file needed, no OOB sizes, no races, no ProgramCreateInstance calls. Kill p223/p224 via Documents/p224_noarm.txt.
//   Once-latch per process, mid-run kill checks, O_APPEND log, 45s overall watchdog (leaves state/log untouched on timeout).
//   hasKread stays NO always.

#import "P224AneModelLoadMatrix.h"
#import "LabDeviceProfile.h"
#include <fcntl.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <string.h>

static int p224_fd = -1;
static volatile int p224_abort = 0;

static void p224_log(NSString *fmt, ...) {
    if (p224_fd < 0) return;
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSData *d = [[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (!d.length) return;
    ssize_t w = write(p224_fd, d.bytes, d.length);
    (void)w;
    fcntl(p224_fd, F_FULLFSYNC);
}

static BOOL p224_kill_present(void) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [[NSFileManager defaultManager] fileExistsAtPath:[docs stringByAppendingPathComponent:@"p224_noarm.txt"]];
}

static uint64_t p224_u64_get(id obj, const char *selName) {
    if (!obj) return 0;
    SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
    if (![obj respondsToSelector:s]) return 0;
    return ((uint64_t (*)(id, SEL))objc_msgSend)(obj, s);
}

static id p224_id_get(id obj, const char *selName) {
    if (!obj) return nil;
    SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
    if (![obj respondsToSelector:s]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, s);
}

static NSString *p224_err_str(NSError *e) {
    if (!e) return @"nil";
    NSString *d = e.localizedDescription ?: @"";
    if (d.length > 180) d = [[d substringToIndex:180] stringByAppendingString:@"..."];
    return [NSString stringWithFormat:@"%@/%ld '%@'", e.domain ?: @"?", (long)e.code, d];
}

@interface P224Runner : NSObject
@property (nonatomic, strong) id client;
@property (nonatomic, strong) Class ModelCls;
@end

@implementation P224Runner

- (void)tryPublicPredictionOnURL:(NSURL *)u label:(NSString *)label {
    Class MLModelC = NSClassFromString(@"MLModel");
    Class FVCls = NSClassFromString(@"MLFeatureValue");
    Class MACCls = NSClassFromString(@"MLMultiArray");
    Class DPCCls = NSClassFromString(@"MLDictionaryFeatureProvider");
    if (!MLModelC || !FVCls || !DPCCls) {
        p224_log(@"  [%@] public CoreML classes missing (%@ %@ %@) — skipping predict", label, MLModelC, FVCls, DPCCls);
        return;
    }
    @try {
        SEL initSel = NSSelectorFromString(@"initWithContentsOfURL:error:");
        if (![MLModelC instancesRespondToSelector:initSel]) {
            p224_log(@"  [%@] MLModel lacks initWithContentsOfURL:error: — skipping", label);
            return;
        }
        NSError *le = nil;
        id ml = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(((id (*)(id, SEL))objc_msgSend)(MLModelC, @selector(alloc)), initSel, u, &le);
        if (!ml) {
            p224_log(@"  [%@] MLModel initWithContentsOfURL failed: %@", label, p224_err_str(le));
            return;
        }
        id desc = p224_id_get(ml, "modelDescription");
        NSDictionary *inputs = [p224_id_get(desc, "inputDescriptionsByName") isKindOfClass:[NSDictionary class]] ? p224_id_get(desc, "inputDescriptionsByName") : nil;
        NSMutableDictionary *fvals = [NSMutableDictionary dictionary];
        NSMutableString *typeSummary = [NSMutableString string];
        NSArray *keys = [inputs allKeys] ?: @[];
        for (id k in keys) {
            id fd = [inputs objectForKey:k];
            long ftype = [fd respondsToSelector:@selector(type)] ? ((long (*)(id, SEL))objc_msgSend)(fd, @selector(type)) : -1;
            [typeSummary appendFormat:@"%@(t=%ld) ", [k description], ftype];
            id fv = nil;
            @try {
                if (ftype == 3 && [FVCls respondsToSelector:NSSelectorFromString(@"featureValueWithString:")]) {
                    fv = ((id (*)(id, SEL, id))objc_msgSend)(FVCls, NSSelectorFromString(@"featureValueWithString:"), @"0");
                } else {
                    // Try multiArrayConstraint first (covers MultiArray and sequence-like numeric arrays)
                    id mac = p224_id_get(fd, "multiArrayConstraint");
                    NSArray *shape = [p224_id_get(mac, "shape") isKindOfClass:[NSArray class]] ? p224_id_get(mac, "shape") : nil;
                    if (mac && shape.count > 0 && shape.count <= 8 && MACCls && [MACCls instancesRespondToSelector:NSSelectorFromString(@"initWithShape:dataType:error:")]) {
                        long long prod = 1;
                        for (id dim in shape) {
                            long long dv = [dim respondsToSelector:@selector(longLongValue)] ? [((NSNumber *)dim) longLongValue] : 0;
                            if (dv <= 0 || prod > 65536 / dv) { prod = 999999999; break; }
                            prod *= dv;
                        }
                        if (prod > 0 && prod <= 65536) {
                            long dt = [mac respondsToSelector:NSSelectorFromString(@"dataType")] ? ((long (*)(id, SEL))objc_msgSend)(mac, NSSelectorFromString(@"dataType")) : 65536;
                            NSError *me = nil;
                            id ma = ((id (*)(id, SEL, id, long, NSError **))objc_msgSend)(((id (*)(id, SEL))objc_msgSend)(MACCls, @selector(alloc)), NSSelectorFromString(@"initWithShape:dataType:error:"), shape, dt, &me);
                            if (ma && [FVCls respondsToSelector:NSSelectorFromString(@"featureValueWithMultiArray:")]) {
                                fv = ((id (*)(id, SEL, id))objc_msgSend)(FVCls, NSSelectorFromString(@"featureValueWithMultiArray:"), ma);
                            }
                        }
                    }
                    if (!fv && [FVCls respondsToSelector:NSSelectorFromString(@"featureValueWithDouble:")]) {
                        fv = ((id (*)(id, SEL, double))objc_msgSend)(FVCls, NSSelectorFromString(@"featureValueWithDouble:"), 0.0);
                    } else if (!fv && [FVCls respondsToSelector:NSSelectorFromString(@"featureValueWithInt64:")]) {
                        fv = ((id (*)(id, SEL, long long))objc_msgSend)(FVCls, NSSelectorFromString(@"featureValueWithInt64:"), 0LL);
                    }
                }
            } @catch (NSException *ex) {
                p224_log(@"  [%@] input %@ fv build exception: %@ (continuing without)", label, k, ex.reason ?: @"?");
            }
            if (fv && k) [fvals setObject:fv forKey:k];
        }
        p224_log(@"  [%@] MLModel loaded OK; inputs=%lu (%@) builtFeatureVals=%lu", label, (unsigned long)keys.count, typeSummary ?: @"", (unsigned long)fvals.count);
        if (keys.count > 0 && fvals.count != keys.count) {
            p224_log(@"  [%@] partial feature dict — skipping predict to avoid shape mismatch", label);
            return;
        }
        NSError *pe = nil;
        SEL psel = NSSelectorFromString(@"predictionFromFeatures:error:");
        if (![ml respondsToSelector:psel]) {
            p224_log(@"  [%@] MLModel lacks predictionFromFeatures:error:", label);
            return;
        }
        id prov = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(((id (*)(id, SEL))objc_msgSend)(DPCCls, @selector(alloc)), NSSelectorFromString(@"initWithDictionary:error:"), fvals, &pe);
        if (!prov) {
            p224_log(@"  [%@] MLDictionaryFeatureProvider init failed: %@", label, p224_err_str(pe));
            return;
        }
        uint64_t t0 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
        id pred = nil; NSError *pre = nil;
        @try {
            pred = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(ml, psel, prov, &pre);
        } @catch (NSException *ex2) {
            pre = [NSError errorWithDomain:@"P224PredictExc" code:-1 userInfo:@{NSLocalizedDescriptionKey: ex2.reason ?: @"exc"}];
        }
        uint64_t t1 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
        p224_log(@"  [%@] MLModel predict -> nonNil=%d ms=%llu err=%@ (check kernel IOLog WorkSubmitted for ANE hardware engagement)", label, pred != nil, (unsigned long long)(t1 - t0), p224_err_str(pre));
    } @catch (NSException *e) {
        p224_log(@"  [%@] MLModel outer exception: %@", label, e.reason ?: @"?");
    }
}

- (void)runMatrix {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *dir = [docs stringByAppendingPathComponent:@"usr_models"];
    NSArray *all = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil];
    NSMutableArray<NSURL *> *urls = [NSMutableArray array];
    for (NSString *n in [all sortedArrayUsingSelector:@selector(compare:)]) {
        if ([n hasSuffix:@".mlmodelc"]) [urls addObject:[NSURL fileURLWithPath:[dir stringByAppendingPathComponent:n] isDirectory:YES]];
    }
    p224_log(@"Enumerated %lu .mlmodelc bundles in Documents/usr_models (dir=%@ exists=%d)", (unsigned long)urls.count, dir, [[NSFileManager defaultManager] fileExistsAtPath:dir]);
    if (urls.count == 0) {
        NSURL *b = [[NSBundle mainBundle] URLForResource:@"simple_1in1out" withExtension:@"mlmodelc"];
        if (b) [urls addObject:b];
        p224_log(@"Fallback to bundle simple_1in1out (%@)", b.path);
    }

    Class ClientCls = NSClassFromString(@"_ANEClient");
    self.client = ((id (*)(id, SEL))objc_msgSend)(ClientCls, NSSelectorFromString(@"sharedConnection"));
    self.ModelCls = NSClassFromString(@"_ANEModel");
    p224_log(@"_ANEClient=%@ _ANEModel=%@", self.client, self.ModelCls);

    SEL mkSel = NSSelectorFromString(@"modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:");
    SEL cSel = NSSelectorFromString(@"compileModel:options:qos:error:");
    SEL lSel = NSSelectorFromString(@"loadModel:options:qos:error:");
    SEL uSel = NSSelectorFromString(@"unloadModel:options:qos:error:");

    int compiledOK = 0, loadedOK = 0, unloadedOK = 0;
    for (NSURL *murl in urls) {
        if (p224_abort) { p224_log(@"abort flag set — stopping before next model"); break; }
        if (p224_kill_present()) { p224_log(@"MID-RUN KILL: p224_noarm.txt appeared — stopping before next model. hasKread=NO"); break; }
        @autoreleasepool {
            NSString *bn = murl.lastPathComponent ?: @"model";
            NSString *uk = [NSString stringWithFormat:@"p224-%@-%d", [[bn stringByDeletingPathExtension] substringToIndex:MIN((NSUInteger)12, (NSUInteger)[bn stringByDeletingPathExtension].length)], (int)getpid()];
            id m = nil;
            if (self.ModelCls && [self.ModelCls respondsToSelector:mkSel]) {
                m = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(self.ModelCls, mkSel, murl, murl, uk, uk);
            }
            if (!m) {
                p224_log(@"[%@] factory modelAtURLWithSourceURL returned nil", bn);
                continue;
            }
            NSError *ce = nil, *le = nil;
            BOOL cok = NO, lok = NO;
            uint64_t c0 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
            @try {
                if (self.client && [self.client respondsToSelector:cSel])
                    cok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, cSel, m, @{}, 2u, &ce);
            } @catch (NSException *ex) {
                p224_log(@"[%@] compile exception: %@", bn, ex.reason ?: @"?");
            }
            uint64_t c1 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
            uint64_t h = 0;
            if (cok) {
                compiledOK++;
                @try {
                    if (self.client && [self.client respondsToSelector:lSel])
                        lok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, lSel, m, @{}, 2u, &le);
                } @catch (NSException *ex2) {
                    p224_log(@"[%@] load exception: %@", bn, ex2.reason ?: @"?");
                }
                h = p224_u64_get(m, "programHandle");
            }
            NSDictionary *mattrs = [p224_id_get(m, "modelAttributes") isKindOfClass:[NSDictionary class]] ? p224_id_get(m, "modelAttributes") : nil;
            id anef = [mattrs objectForKey:@"ANEFModelDescription"];
            NSString *mt = nil;
            if ([anef isKindOfClass:[NSDictionary class]]) {
                id v = [(NSDictionary *)anef objectForKey:@"kANEFModelTypeKey"];
                mt = [v description];
            }
            p224_log(@"[%@] compile=%d (%llums) cErr=%@ | load=%d lErr=%@ | handle=0x%llx cacheIdent='%@' ANEFType=%@ mAttrsKeys=%lu",
                     bn, (int)cok, (unsigned long long)(c1 - c0), p224_err_str(ce), (int)lok, p224_err_str(le), (unsigned long long)h,
                     [p224_id_get(m, "getCacheURLIdentifier") description] ?: @"nil", mt ?: @"?", (unsigned long)mattrs.count);
            if (lok) loadedOK++;

            // Try one small public CoreML predict on compiled model directory (may engage ANE hardware — check kernel IOLog WorkSubmitted delta)
            [self tryPublicPredictionOnURL:murl label:bn];

            if (lok && self.client && [self.client respondsToSelector:uSel]) {
                @try {
                    NSError *ue = nil;
                    BOOL uok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, uSel, m, @{}, 2u, &ue);
                    if (uok) unloadedOK++;
                    p224_log(@"  [%@] cleanup unloadModel -> ok=%d uErr=%@ (handle now=0x%llx)", bn, (int)uok, p224_err_str(ue), (unsigned long long)p224_u64_get(m, "programHandle"));
                } @catch (NSException *uex) {
                    p224_log(@"  [%@] unload exception: %@", bn, uex.reason ?: @"?");
                }
            }
        }
    }
    p224_log(@"Matrix summary: compiledOK=%d loadedOK=%d unloadedOK=%d. hasKread=NO.", compiledOK, loadedOK, unloadedOK);
}

@end

@implementation P224AneModelLoadMatrix

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([[NSFileManager defaultManager] fileExistsAtPath:[docs stringByAppendingPathComponent:@"p224_noarm.txt"]]) {
        return @"p224 KILLED by Documents/p224_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p224_once = 0;
    if (s_p224_once) return @"p224 already ran in this process — force-quit before re-run (log NOT wiped). hasKread=NO";
    s_p224_once = 1;

    NSString *gate = [LabDeviceProfile stopUnlessA14_23F77:@"p224"];
    if (gate) return gate;

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    if (strcmp(machn, "iPhone13,2") != 0 || strcmp(osv, "23F77") != 0) {
        return [NSString stringWithFormat:@"p224 SKU gate iPhone13,2/23F77 only (got %s/%s) — skipped. hasKread=NO", machn, osv];
    }

    p224_fd = open([[docs stringByAppendingPathComponent:@"p224_ane_model_load_log.txt"] UTF8String], O_CREAT | O_APPEND | O_WRONLY, 0644);
    if (p224_fd < 0) return @"p224 log open failed. hasKread=NO";

    p224_log(@"=== P224 ordinary ANE loadModel matrix on extracted /usr/libexec models (unarmed, 23F77) ===");
    p224_log(@"IDENT device=%s os=%s hasKread=NO", machn, osv);

    dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    dlopen("/System/Library/Frameworks/CoreML.framework/CoreML", RTLD_NOW | RTLD_LOCAL);
    P224Runner *r = [P224Runner new];

    __block BOOL finished = NO;
    dispatch_semaphore_t doneSem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @try {
            [r runMatrix];
        } @catch (NSException *e) {
            p224_log(@"UNCAUGHT runMatrix exception: %@", e.reason ?: @"?");
        }
        finished = YES;
        dispatch_semaphore_signal(doneSem);
    });
    long w = dispatch_semaphore_wait(doneSem, dispatch_time(DISPATCH_TIME_NOW, 45LL * NSEC_PER_SEC));
    if (w != 0 || !finished) {
        p224_abort = 1;
        p224_log(@"WATCHDOG 45s TIMEOUT — halting further cases, LEAVING log and ANE/model objects untouched on timeout. hasKread=NO");
        p224_fd = -1;  // intentional fd leak on wedge so late worker never writes closed fd
        return @"p224 timed out after 45s — left ANE state and log open. hasKread=NO. Log p224_ane_model_load_log.txt";
    }

    close(p224_fd); p224_fd = -1;
    return @"p224 done (matrix finished cleanly). hasKread=NO. Log p224_ane_model_load_log.txt";
}

@end
