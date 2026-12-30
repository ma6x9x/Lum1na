// P224AneModelLoadMatrix.m — p224 v2: iPhone13,2 / 23F77 ordinary model load+predict matrix
// on Apple system .mlmodelc bundles staged via AFC into Documents/usr_models/.
//
// v1 result (ipa-508 on 23F77, unarmed, hasKread=NO, 0 panics):
// - aned cloned all 5 AFC bundles into /var/mobile/Library/Caches/com.apple.aned/clones/<hash>/ (sandbox extension OK).
// - Default compileModel options route everything into legacy _ANEEspressoIRTranslator:
//     MIL bundles (ocv_drift, state_estimation, tt80_lstm): "Cannot load network" (text MIL program(1.0) not Espresso .net).
//     Recipe (CoreML pipeline/embedding coremldata.bin spec): "Cannot load network".
//     battery_analysis Espresso net uses nd_mode:true elementwise operation:33 -> "Cannot serialize ANEC_IR_repr".
// - Probe bug in v1: checked instancesRespondToSelector on MLModel for initWithContentsOfURL:error:, whereas
//   public CoreML constructor is class method +[MLModel modelWithContentsOfURL:error:] (or -initWithContentsOfURL:configuration:error:).
//
// v2 fixes:
// - MIL bundles (model.mil at bundle root): try kANEFModelType=kANEFModelMIL transport options (same family as P044 MIL opts)
//   via ordinary compileModel + loadModel on _ANEClient (NO ProgramCreateInstance / NO loadModelNewInstance).
// - ALL 5 bundles: public CoreML path via +[MLModel modelWithContentsOfURL:error:] (fallback initWithContentsOfURL:configuration:error:),
//   log real loaded class (MLPModel vs pipeline/etc.), input description types, run ONE small guarded zero-input prediction
//   (MLMultiArray/MLFeatureValue/MLDictionaryFeatureProvider), so CoreML lowers via ANECompilerService (daemon entitled) or its
//   native Espresso/MIL runtime. Kernel IOLog pulled afterwards via logarchive checks ANE WorkSubmitted and mutable kernel sections.
// - Clean unloadModel for every _ANEClient model whose load succeeded.
// - Unarmed: no arm file needed, no OOB sizes, no races. Kill via Documents/p224_noarm.txt before log open and between models.
//   Once-latch per process, O_APPEND log, 90s budget with per-model budget guard, 100s watchdog (leaves state/log untouched on timeout).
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
#include <stdarg.h>

static int p224_fd = -1;
static volatile int p224_abort = 0;
static uint64_t p224_t_start_ms = 0;

static uint64_t p224_now_ms(void) {
    return (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
}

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
    if (d.length > 220) d = [[d substringToIndex:220] stringByAppendingString:@"..."];
    return [NSString stringWithFormat:@"%@/%ld '%@'", e.domain ?: @"?", (long)e.code, d];
}

@interface P224Runner : NSObject
@property (nonatomic, strong) id client;
@property (nonatomic, strong) Class ModelCls;
@property (nonatomic, strong) Class CoreMLModelCls;
@property (nonatomic, strong) Class CoreMLCfgCls;
@end

@implementation P224Runner

- (void)tryPublicCoreMLLoadAndPredictOnURL:(NSURL *)u label:(NSString *)label {
    Class MLModelC = self.CoreMLModelCls ?: NSClassFromString(@"MLModel");
    Class FVCls = NSClassFromString(@"MLFeatureValue");
    Class MACCls = NSClassFromString(@"MLMultiArray");
    Class DPCCls = NSClassFromString(@"MLDictionaryFeatureProvider");
    if (!MLModelC || !FVCls || !DPCCls) {
        p224_log(@"  [%@][CoreML] missing classes (%@ %@ %@) — skip", label, MLModelC, FVCls, DPCCls);
        return;
    }
    @try {
        id ml = nil;
        NSError *le = nil;
        // 1) Public factory +[MLModel modelWithContentsOfURL:error:]
        // v3: MLModelConfiguration with computeUnits = MLComputeUnitsCPUAndNeuralEngine (3) so GPU fallback is excluded
        id cfg = nil;
        if (self.CoreMLCfgCls) {
            cfg = ((id (*)(id, SEL))objc_msgSend)([self.CoreMLCfgCls alloc], @selector(init));
            @try { [cfg setValue:@3 forKey:@"computeUnits"]; } @catch (__unused NSException *ce) {}
        }
        SEL facCfgSel = NSSelectorFromString(@"modelWithContentsOfURL:configuration:error:");
        SEL facSel = NSSelectorFromString(@"modelWithContentsOfURL:error:");
        SEL initCfgSel = NSSelectorFromString(@"initWithContentsOfURL:configuration:error:");
        if (cfg && [MLModelC respondsToSelector:facCfgSel]) {
            ml = ((id (*)(id, SEL, id, id, NSError **))objc_msgSend)(MLModelC, facCfgSel, u, cfg, &le);
        } else if (cfg && [MLModelC instancesRespondToSelector:initCfgSel]) {
            ml = ((id (*)(id, SEL, id, id, NSError **))objc_msgSend)([MLModelC alloc], initCfgSel, u, cfg, &le);
        } else if ([MLModelC respondsToSelector:facSel]) {
            ml = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(MLModelC, facSel, u, &le);
        }
        if (!ml) {
            p224_log(@"  [%@][CoreML] MLModel load failed: %@", label, p224_err_str(le));
            return;
        }
        NSString *clsName = NSStringFromClass(object_getClass(ml)) ?: @"?";
        id desc = p224_id_get(ml, "modelDescription");
        NSDictionary *inputs = [p224_id_get(desc, "inputDescriptionsByName") isKindOfClass:[NSDictionary class]] ? p224_id_get(desc, "inputDescriptionsByName") : nil;
        NSArray *keys = [inputs allKeys] ?: @[];
        NSMutableDictionary *fvals = [NSMutableDictionary dictionary];
        NSMutableString *typeSummary = [NSMutableString string];
        for (id k in keys) {
            id fd = [inputs objectForKey:k];
            long ftype = [fd respondsToSelector:@selector(type)] ? ((long (*)(id, SEL))objc_msgSend)(fd, @selector(type)) : -1;
            [typeSummary appendFormat:@"%@(t=%ld) ", [k description], ftype];
            id fv = nil;
            @try {
                // MLFeatureType: Int64=1? Double=2? MultiArray=5? String=4? Use constraint presence rather than hardcoded enum first:
                id mac = p224_id_get(fd, "multiArrayConstraint");
                NSArray *shape = [p224_id_get(mac, "shape") isKindOfClass:[NSArray class]] ? p224_id_get(mac, "shape") : nil;
                if (mac && shape.count > 0 && shape.count <= 8 && MACCls) {
                    long long prod = 1;
                    for (id dim in shape) {
                        long long dv = [dim respondsToSelector:@selector(longLongValue)] ? [((NSNumber *)dim) longLongValue] : 0;
                        if (dv <= 0 || prod > 65536 / dv) { prod = 999999999; break; }
                        prod *= dv;
                    }
                    if (prod > 0 && prod <= 65536 &&
                        [MACCls instancesRespondToSelector:NSSelectorFromString(@"initWithShape:dataType:error:")]) {
                        long dt = [mac respondsToSelector:NSSelectorFromString(@"dataType")] ? ((long (*)(id, SEL))objc_msgSend)(mac, NSSelectorFromString(@"dataType")) : 65536;
                        NSError *me = nil;
                        id ma = ((id (*)(id, SEL, id, long, NSError **))objc_msgSend)([MACCls alloc], NSSelectorFromString(@"initWithShape:dataType:error:"), shape, dt, &me);
                        if (ma && [FVCls respondsToSelector:NSSelectorFromString(@"featureValueWithMultiArray:")]) {
                            fv = ((id (*)(id, SEL, id))objc_msgSend)(FVCls, NSSelectorFromString(@"featureValueWithMultiArray:"), ma);
                        }
                    }
                }
                if (!fv) {
                    if (ftype == 3) {  // MLFeatureTypeString = 3 (proven on Recipe 'text' feature t=3)
                        SEL ss = NSSelectorFromString(@"featureValueWithString:");
                        if ([FVCls respondsToSelector:ss]) fv = ((id (*)(id, SEL, id))objc_msgSend)(FVCls, ss, @"test recipe string");
                    }
                }
                if (!fv && [FVCls respondsToSelector:NSSelectorFromString(@"featureValueWithDouble:")]) {
                    fv = ((id (*)(id, SEL, double))objc_msgSend)(FVCls, NSSelectorFromString(@"featureValueWithDouble:"), 0.0);
                }
            } @catch (NSException *ex) {
                p224_log(@"  [%@][CoreML] input %@ fv exception: %@", label, k, ex.reason ?: @"?");
            }
            if (fv && k) [fvals setObject:fv forKey:k];
        }
        p224_log(@"  [%@][CoreML] MLModel loaded OK class=%@ inputs=%lu (%@) builtFV=%lu",
                 label, clsName, (unsigned long)keys.count, typeSummary ?: @"", (unsigned long)fvals.count);
        if (keys.count > 0 && fvals.count != keys.count) {
            p224_log(@"  [%@][CoreML] partial feature dict — skipping predict", label);
            return;
        }
        if (keys.count == 0) {
            p224_log(@"  [%@][CoreML] 0 inputs — skipping predict", label);
            return;
        }
        SEL psel = NSSelectorFromString(@"predictionFromFeatures:error:");
        if (![ml respondsToSelector:psel]) {
            p224_log(@"  [%@][CoreML] lacks predictionFromFeatures:error:", label);
            return;
        }
        NSError *pe = nil;
        SEL isel = NSSelectorFromString(@"initWithDictionary:error:");
        id prov = ((id (*)(id, SEL, id, NSError **))objc_msgSend)([DPCCls alloc], isel, fvals, &pe);
        if (!prov) {
            p224_log(@"  [%@][CoreML] MLDictionaryFeatureProvider init failed: %@", label, p224_err_str(pe));
            return;
        }
        uint64_t t0 = p224_now_ms();
        id pred = nil; NSError *pre = nil;
        @try {
            pred = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(ml, psel, prov, &pre);
        } @catch (NSException *ex2) {
            pre = [NSError errorWithDomain:@"P224PredictExc" code:-1 userInfo:@{NSLocalizedDescriptionKey: ex2.reason ?: @"exc"}];
        }
        uint64_t dt = p224_now_ms() - t0;
        id outDesc = p224_id_get(pred, "featureNames");
        p224_log(@"  [%@][CoreML] predict -> nonNil=%d ms=%llu err=%@ outFeatures=%@ (kernel IOLog WorkSubmitted/ANE_ProgramCreate shows ANE vs CPU/GPU)",
                 label, pred != nil, (unsigned long long)dt, p224_err_str(pre),
                 [outDesc respondsToSelector:@selector(count)] ? [NSString stringWithFormat:@"%lu", (unsigned long)[outDesc count]] : @"?");
    } @catch (NSException *e) {
        p224_log(@"  [%@][CoreML] outer exception: %@", label, e.reason ?: @"?");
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
    p224_log(@"Enumerated %lu .mlmodelc bundles in Documents/usr_models (exists=%d)",
             (unsigned long)urls.count, [[NSFileManager defaultManager] fileExistsAtPath:dir]);
    if (urls.count == 0) {
        NSURL *b = [[NSBundle mainBundle] URLForResource:@"simple_1in1out" withExtension:@"mlmodelc"];
        if (b) [urls addObject:b];
    }

    Class ClientCls = NSClassFromString(@"_ANEClient");
    self.client = ((id (*)(id, SEL))objc_msgSend)(ClientCls, NSSelectorFromString(@"sharedConnection"));
    self.ModelCls = NSClassFromString(@"_ANEModel");
    self.CoreMLModelCls = NSClassFromString(@"MLModel");
    self.CoreMLCfgCls = NSClassFromString(@"MLModelConfiguration");
    p224_log(@"_ANEClient=%@ _ANEModel=%@ MLModel=%@ MLModelConfiguration=%@", self.client, self.ModelCls, self.CoreMLModelCls, self.CoreMLCfgCls);

    SEL mkSel = NSSelectorFromString(@"modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:");
    SEL cSel = NSSelectorFromString(@"compileModel:options:qos:error:");
    SEL lSel = NSSelectorFromString(@"loadModel:options:qos:error:");
    SEL uSel = NSSelectorFromString(@"unloadModel:options:qos:error:");

    int milLoaded = 0, coreMLLoaded = 0, predictOK = 0;
    for (NSURL *murl in urls) {
        if (p224_abort) { p224_log(@"abort flag set — stopping before next model"); break; }
        if (p224_kill_present()) { p224_log(@"MID-RUN KILL: p224_noarm.txt appeared — stopping. hasKread=NO"); break; }
        uint64_t elapsed = (p224_now_ms() - p224_t_start_ms) / 1000;
        if (elapsed > 100) { p224_log(@"per-model budget guard (>100s elapsed) — stopping before next model"); break; }

        @autoreleasepool {
            NSString *bn = murl.lastPathComponent ?: @"model";
            NSString *baseName = [bn stringByDeletingPathExtension];
            NSString *shortTag = [baseName substringToIndex:MIN((NSUInteger)10, baseName.length)];
            p224_log(@"=== Bundle %@ ===", bn);

            // (A) MIL-specific _ANEClient compile+load only when model.mil exists at bundle root
            NSString *milPath = [murl.path stringByAppendingPathComponent:@"model.mil"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:milPath]) {
                // v3: dropped kANEFCompilerOptionsFilenameKey — bundles have no options.plist and ANECompilerService failed
                // at 'retrieving compiler options' before even compiling.
                NSDictionary *milOpts = @{
                    @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
                    @"kANEFCompilationInitiatedByE5MLKey": @YES,
                    @"kANEFModelType": @"kANEFModelMIL",
                    @"kANEFNetPlistFilenameKey": @"model.mil",
                };
                NSString *key = [NSString stringWithFormat:@"p224v2-%@-%d.anehash", shortTag, (int)getpid()];
                NSString *cid = [NSString stringWithFormat:@"p224v2-%@-%d-cid", shortTag, (int)getpid()];
                id m = nil;
                if (self.ModelCls && [self.ModelCls respondsToSelector:mkSel]) {
                    m = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(self.ModelCls, mkSel, murl, murl, key, cid);
                }
                if (m && self.client) {
                    NSError *ce = nil, *le = nil;
                    BOOL cok = NO, lok = NO;
                    uint64_t c0 = p224_now_ms();
                    @try {
                        if ([self.client respondsToSelector:cSel])
                            cok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, cSel, m, milOpts, 2u, &ce);
                    } @catch (NSException *ex) { p224_log(@"  MIL compile exception: %@", ex.reason ?: @"?"); }
                    uint64_t c1 = p224_now_ms();
                    if (cok) {
                        @try {
                            if ([self.client respondsToSelector:lSel])
                                lok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, lSel, m, milOpts, 2u, &le);
                        } @catch (NSException *ex2) { p224_log(@"  MIL load exception: %@", ex2.reason ?: @"?"); }
                    }
                    uint64_t h = p224_u64_get(m, "programHandle");
                    NSDictionary *mattrs = [p224_id_get(m, "modelAttributes") isKindOfClass:[NSDictionary class]] ? p224_id_get(m, "modelAttributes") : nil;
                    id anef = [mattrs objectForKey:@"ANEFModelDescription"];
                    id mt = [anef isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)anef objectForKey:@"kANEFModelType"] : nil;
                    p224_log(@"  [MIL transport] compile=%d (%llums) cErr=%@ | load=%d lErr=%@ | handle=0x%llx ANEFType='%@' procs=%@",
                             (int)cok, (unsigned long long)(c1 - c0), p224_err_str(ce), (int)lok, p224_err_str(le),
                             (unsigned long long)h, [mt description] ?: @"?", [[anef objectForKey:@"ANEFModelProcedures"] description] ?: @"?");
                    if (lok) {
                        milLoaded++;
                        if (lok && self.client && [self.client respondsToSelector:uSel]) {
                            @try {
                                NSError *ue = nil;
                                BOOL uok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, uSel, m, milOpts, 2u, &ue);
                                p224_log(@"  [MIL transport] clean unloadModel -> ok=%d uErr=%@ (handle now=0x%llx)", (int)uok, p224_err_str(ue), (unsigned long long)p224_u64_get(m, "programHandle"));
                            } @catch (NSException *uex) { p224_log(@"  unload exception: %@", uex.reason ?: @"?"); }
                        }
                    }
                } else {
                    p224_log(@"  [MIL transport] _ANEModel factory returned nil");
                }
            }

            // (B) Public CoreML MLModel load + zero-input prediction on ALL bundles
            if (p224_kill_present()) { p224_log(@"MID-RUN KILL before CoreML %@ — stopping", bn); break; }
            id beforeCls = nil;
            [self tryPublicCoreMLLoadAndPredictOnURL:murl label:bn];
            (void)beforeCls;
        }
    }
    p224_log(@"Matrix v2 summary: milLoaded=%d. hasKread=NO.", milLoaded);
    (void)coreMLLoaded; (void)predictOK;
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

    p224_t_start_ms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
    p224_log(@"=== P224 v3 ordinary ANE MIL + public CoreML matrix on extracted /usr/libexec models (unarmed, 23F77) ===");
    p224_log(@"IDENT device=%s os=%s pid=%d docs=%@ hasKread=NO", machn, osv, (int)getpid(), docs);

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
    long w = dispatch_semaphore_wait(doneSem, dispatch_time(DISPATCH_TIME_NOW, 100LL * NSEC_PER_SEC));
    if (w != 0 || !finished) {
        p224_abort = 1;
        p224_log(@"WATCHDOG 100s TIMEOUT — halting further cases, LEAVING log and model objects untouched on timeout. hasKread=NO");
        p224_fd = -1;
        return @"p224 timed out after 100s — left model state and log open. hasKread=NO. Log p224_ane_model_load_log.txt";
    }

    close(p224_fd); p224_fd = -1;
    return @"p224 v2 done (matrix finished cleanly). hasKread=NO. Log p224_ane_model_load_log.txt";
}

@end
