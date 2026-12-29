// P223AneNewInstance.m — p223: iPhone13,2 / 23F77 ONLY official ANE instance-creation bridge reachability.
// Background (VERIFIED STATIC via ipsw vtables + MetaPtr and DEVICE kernel IOLog + IOServiceOpen):
//   - Raw IOServiceOpen from our app sandbox can ONLY open DirectPath clients on 23F77:
//       H11ANEIn type 1 / type 4  -> H11ANEInDirectPathClient (MetaPtr 0xa9de968)      -> Table B (9 methods, 0x7cbfcd8)
//       ANEDriver type 1          -> H1xANELoadBalancerDirectPathClient (0xa9de9b8)    -> Table B (sel8 = ChainingSetActiveProcedure)
//     (Device IOLog proved H11ANEIn 1/4 and ANEDriver 1 sel 8 call ANE_ProgramChainingSetActiveProcedure_gated.)
//   - Table A 17-method client (ProgramCreateInstance at sel 8, wrapper 0x875887c -> 0x8754198 -> device vt+0x568 ->
//     0x73ac64 -> 0x73adb8 ANE_ProgramCreateInstance_gated) belongs to H11ANEInUserClient / H1xANELoadBalancerClient,
//     whose raw types (H11ANEIn 0,2,3,5 and ANEDriver 0,2,3) ALL return 0xe00002c7 on raw IOServiceOpen from our sandbox.
//   - Official bridge into ProgramCreateInstance through aned (which owns the entitled loading client):
//       [_ANEClient loadModelNewInstance:model options:options modelInstParams:params qos:qos error:&err]
//     (Verified in 23F77 AppleNeuralEngine: _ANEClient loadModelNewInstance -> doLoadModelNewInstance -> [self virtualClient]
//      -> _ANEVirtualClient loadModelNewInstance -> serializer -> host daemon call.)
//   - Verified 23F77 pre-checks in _ANEVirtualClient:
//       model non-null, modelInstParams non-null, options[@"kANEFBaseModelIdentifierKey"] non-nil, and
//       [model getCacheURLIdentifier] NON-nil (cold.15 = "model cacheURLIdentifier is nil!").
//     Verified factory layout via ivar offsets in init methods and getters:
//       _ANEModelInstanceParameters +withProcedureData:<instanceName NSString> procedureArray:<NSArray of _ANEProcedureData>
//         (arg1 stored at +8 = instanceName getter offset; arg2 at +0x10 = procedureArray getter offset)
//       _ANEProcedureData initWithProcedure:<procedureSymbol NSString> weightArray:<NSArray of _ANEWeight>
//         (arg1 at +8 = procedureSymbol; arg2 at +0x10 = weightArray)
//       _ANEWeight initWithWeightSymbolAndURL:<weightSymbol NSString> weightURL:<NSURL>
//   - Unarmed: benign instance parameters, empty weightArray (skips .bin loop in kernel patcher at 0x7c808c), no OOB,
//     no races. Strict kill p223_noarm.txt before once-latch/log open, mid-run kill checks, O_APPEND log, 45s overall
//     watchdog (leaves log and model objects open on timeout — never tears down in-flight ANE state). hasKread=NO always.

#import "P223AneNewInstance.h"
#import "LabDeviceProfile.h"
#include <fcntl.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <string.h>

static int p223_fd = -1;
static volatile int p223_abort = 0;

static void p223_log(NSString *fmt, ...) {
    if (p223_fd < 0) return;
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSData *d = [[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (!d.length) return;
    ssize_t w = write(p223_fd, d.bytes, d.length);
    (void)w;
    fcntl(p223_fd, F_FULLFSYNC);
}

static BOOL p223_kill_file_present(void) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [[NSFileManager defaultManager] fileExistsAtPath:[docs stringByAppendingPathComponent:@"p223_noarm.txt"]];
}

static uint64_t p223_sel_u64(id obj, const char *selName) {
    if (!obj) return 0;
    SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
    if (![obj respondsToSelector:s]) return 0;
    return ((uint64_t (*)(id, SEL))objc_msgSend)(obj, s);
}

static NSString *p223_sel_str(id obj, const char *selName) {
    if (!obj) return nil;
    SEL s = NSSelectorFromString([NSString stringWithUTF8String:selName]);
    if (![obj respondsToSelector:s]) return nil;
    id r = ((id (*)(id, SEL))objc_msgSend)(obj, s);
    return [r isKindOfClass:[NSString class]] ? (NSString *)r : nil;
}

static NSString *p223_err_desc(NSError *e) {
    if (!e) return @"nil";
    NSString *u = [[e userInfo] description] ?: @"";
    if (u.length > 260) u = [[u substringToIndex:260] stringByAppendingString:@"..."];
    return [NSString stringWithFormat:@"%@ code=%ld desc='%@' ui=%@", e.domain ?: @"?", (long)e.code, e.localizedDescription ?: @"", u];
}

static void p223_unload_model(id client, id model) {
    if (!client || !model) return;
    SEL us = NSSelectorFromString(@"unloadModel:options:qos:error:");
    if ([client respondsToSelector:us]) {
        NSError *ue = nil;
        BOOL uok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(client, us, model, @{}, 2u, &ue);
        p223_log(@"  cleanup unloadModel -> ok=%d %@ (handle now=0x%llx)", (int)uok, p223_err_desc(ue), (unsigned long long)p223_sel_u64(model, "programHandle"));
    } else {
        p223_log(@"  cleanup: client lacks unloadModel:options:qos:error:");
    }
}

@interface P223Runner : NSObject
@property (nonatomic, strong) id client;
@property (nonatomic, strong) Class ModelCls;
@property (nonatomic, strong) Class ParamsCls;
@property (nonatomic, strong) Class ProcDataCls;
@property (nonatomic, strong) Class WeightCls;
@property (nonatomic, strong) NSURL *murl;
@property (nonatomic, strong) NSMutableArray<id> *loadedBaseModels;
@property (nonatomic, strong) NSMutableArray<id> *maybeInstanceModels;
@end

@implementation P223Runner

- (id)newLoadedBaseModelWithTag:(NSString *)tag handleOut:(uint64_t *)hOut {
    if (!self.client || !self.ModelCls || !self.murl) return nil;
    SEL mkSel = NSSelectorFromString(@"modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:");
    if (![self.ModelCls respondsToSelector:mkSel]) return nil;
    // cacheURLIdentifier MUST be non-nil for loadModelNewInstance (cold.15 checks getCacheURLIdentifier != nil)
    NSString *uk = [NSString stringWithFormat:@"%@-%d", tag, (int)getpid()];
    id m = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(self.ModelCls, mkSel, self.murl, self.murl, uk, uk);
    if (!m) return nil;
    SEL cSel = NSSelectorFromString(@"compileModel:options:qos:error:");
    SEL lSel = NSSelectorFromString(@"loadModel:options:qos:error:");
    NSError *ce = nil, *le = nil;
    BOOL cok = NO, lok = NO;
    if ([self.client respondsToSelector:cSel])
        cok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, cSel, m, @{}, 2u, &ce);
    if (cok && [self.client respondsToSelector:lSel])
        lok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(self.client, lSel, m, @{}, 2u, &le);
    uint64_t h = p223_sel_u64(m, "programHandle");
    NSString *cu = p223_sel_str(m, "getCacheURLIdentifier") ?: (p223_sel_str(m, "cacheURLIdentifier") ?: @"nil");
    p223_log(@"  base %@: compile=%d load=%d handle=0x%llx cacheURLIdent='%@' cErr=%@ lErr=%@", tag, (int)cok, (int)lok,
             (unsigned long long)h, cu, p223_err_desc(ce), p223_err_desc(le));
    if (lok) [self.loadedBaseModels addObject:m];
    if (hOut) *hOut = h;
    return lok ? m : nil;
}

- (id)makeInstParams:(NSString *)instName procSyms:(NSArray<NSString *> *)procSyms weightsPerProc:(NSArray<NSArray *> *)weights {
    SEL allocS = NSSelectorFromString(@"alloc");
    SEL initPD = NSSelectorFromString(@"initWithProcedure:weightArray:");
    NSMutableArray *pdArr = [NSMutableArray array];
    for (NSUInteger i = 0; i < procSyms.count; i++) {
        id pdAlloc = ((id (*)(id, SEL))objc_msgSend)(self.ProcDataCls, allocS);
        NSArray *wa = (i < weights.count) ? weights[i] : @[];
        id pd = ((id (*)(id, SEL, id, id))objc_msgSend)(pdAlloc, initPD, procSyms[i], wa);
        if (pd) [pdArr addObject:pd];
    }
    id params = ((id (*)(id, SEL, id, id))objc_msgSend)(self.ParamsCls,
                    NSSelectorFromString(@"withProcedureData:procedureArray:"), instName, pdArr);
    // Self-verify field mapping
    id gotName = nil, gotArr = nil;
    SEL gn = NSSelectorFromString(@"instanceName"), ga = NSSelectorFromString(@"procedureArray");
    if (params && [params respondsToSelector:gn]) gotName = ((id (*)(id, SEL))objc_msgSend)(params, gn);
    if (params && [params respondsToSelector:ga]) gotArr = ((id (*)(id, SEL))objc_msgSend)(params, ga);
    NSUInteger gotCount = [gotArr respondsToSelector:@selector(count)] ? ((NSUInteger (*)(id, SEL))objc_msgSend)(gotArr, @selector(count)) : 9999;
    p223_log(@"  params factory self-check: obj=%p instanceName=%@ (expect %@) procCount=%lu (expect %lu)",
             params, gotName ?: @"nil", instName, (unsigned long)gotCount, (unsigned long)procSyms.count);
    return params;
}

- (void)runMatrix {
    if (!self.ParamsCls || !self.ProcDataCls) {
        p223_log(@"Missing ParamsCls=%@ or ProcDataCls=%@ — abort", self.ParamsCls, self.ProcDataCls);
        return;
    }
    p223_log(@"Classes Model=%@ Params=%@ ProcData=%@ Weight=%@", self.ModelCls, self.ParamsCls, self.ProcDataCls, self.WeightCls);

    // Base A: inspect modelAttributes for proc names / procedure symbols / base identifiers
    uint64_t hA = 0;
    id mA = [self newLoadedBaseModelWithTag:@"p223baseA" handleOut:&hA];
    NSMutableArray<NSString *> *procCands = [NSMutableArray array];
    NSMutableArray<NSString *> *identCands = [NSMutableArray array];
    if (mA) {
        NSString *cu = p223_sel_str(mA, "getCacheURLIdentifier");
        if (cu.length) [identCands addObject:cu];
        NSDictionary *mAttrs = nil;
        SEL maS = NSSelectorFromString(@"modelAttributes");
        if ([mA respondsToSelector:maS]) mAttrs = ((id (*)(id, SEL))objc_msgSend)(mA, maS);
        NSDictionary *anef = [mAttrs[@"ANEFModelDescription"] isKindOfClass:[NSDictionary class]] ? mAttrs[@"ANEFModelDescription"] : nil;
        id pmap = anef[@"kANEFModelProcedureNameToIDMapKey"];
        p223_log(@"mA procMap=%@ | anef keys=%@", pmap ?: @"nil", anef ? [[anef allKeys] sortedArrayUsingSelector:@selector(compare:)] : @[]);
        if ([pmap isKindOfClass:[NSDictionary class]]) {
            for (id k in [(NSDictionary *)pmap allKeys]) if ([k isKindOfClass:[NSString class]] && ![procCands containsObject:k]) [procCands addObject:k];
        }
        id procsInfo = anef[@"ANEFModelProcedures"];
        NSString *pDesc = [procsInfo isKindOfClass:[NSObject class]] ? [procsInfo description] : @"nil";
        if (pDesc.length > 500) pDesc = [[pDesc substringToIndex:500] stringByAppendingString:@"..."];
        p223_log(@"ANEFModelProcedures class=%@ summary=%@", procsInfo ? NSStringFromClass([procsInfo class]) : @"nil", pDesc);
        if ([procsInfo isKindOfClass:[NSDictionary class]]) {
            for (id k in [(NSDictionary *)procsInfo allKeys]) {
                if ([k isKindOfClass:[NSString class]]) {
                    if (![procCands containsObject:k]) [procCands addObject:k];
                    id v = procsInfo[k];
                    if ([v isKindOfClass:[NSString class]] && ![procCands containsObject:v]) [procCands addObject:v];
                }
            }
        } else if ([procsInfo isKindOfClass:[NSArray class]]) {
            for (id item in (NSArray *)procsInfo) {
                if ([item isKindOfClass:[NSDictionary class]]) {
                    for (NSString *k in @[@"Symbol", @"ProcedureSymbol", @"Name", @"ProcedureName"]) {
                        id v = item[k];
                        if ([v isKindOfClass:[NSString class]] && ![procCands containsObject:v]) [procCands addObject:v];
                    }
                } else if ([item isKindOfClass:[NSString class]] && ![procCands containsObject:item]) {
                    [procCands addObject:item];
                }
            }
        }
        if (![identCands containsObject:@"default"]) [identCands addObject:@"default"];
        p223_log(@"procCands=%@ identCands=%@", procCands, identCands);
    }
    if (procCands.count == 0) [procCands addObject:@"p0"];

    NSString *realProc = procCands.firstObject;
    NSString *secondProc = procCands.count > 1 ? procCands[1] : realProc;
    NSString *id0 = identCands.count > 0 ? identCands[0] : @"default";
    NSString *id1 = identCands.count > 1 ? identCands[1] : @"default";

    // Build list of case descriptors: [label, modelIdx (0=mA,1=fresh mB per case), procSyms array, baseIdent, includeKey]
    struct {
        const char *tag;
        int freshModel;
        NSArray<NSString *> *procs;
        NSString *baseIdent;
        BOOL includeKey;
    } plan[7] = {
        { "neg missing baseIdent key in options", 0, @[realProc], id0, NO },
        { "empty procedureArray", 0, @[], id0, YES },
        { "real proc[0] weights=0 baseIdent0", 1, @[realProc], id0, YES },
        { "wrong proc control weights=0", 1, @[@"no_such_proc_zzz"], id0, YES },
        { "real proc[0] baseIdent1 variant", 1, @[realProc], id1, YES },
        { "2 procs weights=0", 1, @[realProc, secondProc], id0, YES },
        { "repeat real proc[0] confirm on mA", 0, @[realProc], id0, YES },
    };

    int successCount = 0;
    for (int i = 0; i < 7; i++) {
        if (p223_abort) { p223_log(@"abort flag set — stopping before case %d", i); break; }
        if (p223_kill_file_present()) { p223_log(@"MID-RUN KILL: p223_noarm.txt appeared — stopping before case %d. hasKread=NO", i); break; }

        id model = (plan[i].freshModel == 1) ? [self newLoadedBaseModelWithTag:[NSString stringWithFormat:@"p223case%d", i] handleOut:NULL] : mA;
        if (!model) { p223_log(@"case %d skip: model load failed", i); continue; }
        uint64_t hBefore = p223_sel_u64(model, "programHandle");
        uint64_t ibBefore = p223_sel_u64(model, "intermediateBufferHandle");

        NSDictionary *opts = plan[i].includeKey ? @{@"kANEFBaseModelIdentifierKey": plan[i].baseIdent} : @{};
        id instParams = [self makeInstParams:[NSString stringWithFormat:@"p223inst%d", i] procSyms:plan[i].procs weightsPerProc:@[]];

        SEL s = NSSelectorFromString(@"loadModelNewInstance:options:modelInstParams:qos:error:");
        BOOL ok = NO; NSError *err = nil;
        uint64_t wall0 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
        @try {
            if ([self.client respondsToSelector:s]) {
                ok = ((BOOL (*)(id, SEL, id, id, id, unsigned int, NSError **))objc_msgSend)(self.client, s, model, opts, instParams, 2u, &err);
            } else {
                p223_log(@"  client lacks loadModelNewInstance:options:modelInstParams:qos:error:");
            }
        } @catch (NSException *e) {
            err = [NSError errorWithDomain:@"P223Exc" code:-1 userInfo:@{NSLocalizedDescriptionKey: e.reason ?: @"exc"}];
        }
        uint64_t wall1 = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
        uint64_t hAfter = p223_sel_u64(model, "programHandle");
        uint64_t ibAfter = p223_sel_u64(model, "intermediateBufferHandle");
        p223_log(@"CASE %d [%s] -> ok=%d ms=%llu err=%@", i, plan[i].tag, (int)ok, (unsigned long long)(wall1 - wall0), p223_err_desc(err));
        p223_log(@"   model handle 0x%llx -> 0x%llx | intermediateBufferHandle 0x%llx -> 0x%llx | baseIdent='%@'",
                 (unsigned long long)hBefore, (unsigned long long)hAfter, (unsigned long long)ibBefore, (unsigned long long)ibAfter, plan[i].baseIdent);

        if (ok || (hAfter != hBefore && hAfter != 0)) {
            successCount++;
            p223_log(@"   <OFFICIAL INSTANCE BRIDGE SUCCESS SIGNAL #%d> — unloading instance model cleanly", successCount);
            p223_unload_model(self.client, model);
        }
        if (p223_abort) break;
    }
    p223_log(@"Matrix finished: %d success-signal case(s).", successCount);
}

@end

@implementation P223AneNewInstance

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([[NSFileManager defaultManager] fileExistsAtPath:[docs stringByAppendingPathComponent:@"p223_noarm.txt"]]) {
        return @"p223 KILLED by Documents/p223_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p223_once = 0;
    if (s_p223_once) return @"p223 already ran in this process — force-quit before re-run (log NOT wiped). hasKread=NO";
    s_p223_once = 1;

    NSString *gate = [LabDeviceProfile stopUnlessA14_23F77:@"p223"];
    if (gate) return gate;

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    if (strcmp(machn, "iPhone13,2") != 0 || strcmp(osv, "23F77") != 0) {
        return [NSString stringWithFormat:@"p223 SKU gate iPhone13,2/23F77 only (got %s/%s) — skipped. hasKread=NO", machn, osv];
    }

    p223_fd = open([[docs stringByAppendingPathComponent:@"p223_ane_newinst_log.txt"] UTF8String], O_CREAT | O_APPEND | O_WRONLY, 0644);
    if (p223_fd < 0) return @"p223 log open failed. hasKread=NO";

    p223_log(@"=== P223 official _ANEClient loadModelNewInstance bridge probe (unarmed, 23F77) ===");
    p223_log(@"IDENT device=%s os=%s hasKread=NO", machn, osv);

    dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    P223Runner *r = [P223Runner new];
    r.client = ((id (*)(id, SEL))objc_msgSend)(NSClassFromString(@"_ANEClient"), NSSelectorFromString(@"sharedConnection"));
    r.ModelCls = NSClassFromString(@"_ANEModel");
    r.ParamsCls = NSClassFromString(@"_ANEModelInstanceParameters");
    r.ProcDataCls = NSClassFromString(@"_ANEProcedureData");
    r.WeightCls = NSClassFromString(@"_ANEWeight");
    r.murl = [[NSBundle mainBundle] URLForResource:@"simple_1in1out" withExtension:@"mlmodelc"];
    r.loadedBaseModels = [NSMutableArray array];
    p223_log(@"_ANEClient=%@ murl=%@", r.client, r.murl.path);

    __block BOOL finished = NO;
    dispatch_semaphore_t doneSem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @try {
            [r runMatrix];
        } @catch (NSException *e) {
            p223_log(@"UNCAUGHT matrix exception: %@", e.reason ?: @"?");
        }
        finished = YES;
        dispatch_semaphore_signal(doneSem);
    });
    long w = dispatch_semaphore_wait(doneSem, dispatch_time(DISPATCH_TIME_NOW, 45LL * NSEC_PER_SEC));
    if (w != 0 || !finished) {
        p223_abort = 1;
        p223_log(@"WATCHDOG 45s TIMEOUT — setting abort flag, halting further cases, LEAVING log and model objects open (no teardown during in-flight ANE call). hasKread=NO");
        p223_fd = -1;   // leave fd open (intentional small fd leak on wedge so late worker logs never hit closed fd)
        return @"p223 timed out after 45s — left ANE state untouched and unclosed. hasKread=NO. Log p223_ane_newinst_log.txt";
    }

    // Clean unload of all loaded base models (skip on abort or kill-file appearance? Cleanly unload live bases is safe)
    for (id m in r.loadedBaseModels) p223_unload_model(r.client, m);
    p223_log(@"Cleanup done. hasKread=NO. DONE p223.");
    close(p223_fd); p223_fd = -1;
    return [NSString stringWithFormat:@"p223 done (matrix finished, cleanup complete). hasKread=NO. Log p223_ane_newinst_log.txt"];
}

@end
