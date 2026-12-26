//
//  P202AneStageTransport.m — P202: ANE transport / stage-telemetry / HWX bridge probe.
//
//  PURPOSE (connects Terminus's transport mechanics to our own ANE leads on both
//  24C65 and 23F77, WITHOUT firing any crafted OOB index or kernel write):
//
//  1. S0 Transport census (always, pure metadata):
//     - dlopen AppleNeuralEngine; _ANEModel / _ANEClient / _ANEQoSMapper.
//     - Resolve exported option key/value NSString constants via dlsym so exact
//       OS-build strings are used (with literal fallbacks).
//     - List loadModel* / compileModel* / unloadModel* / connectionForLoadingModel*
//       selectors present on _ANEClient (tells us which transport doors exist on
//       24C65 vs 23F77 before calling anything).
//
//  2. S1 Benign .mlmodelc baseline via OUR P044 loader pattern (always, benign):
//     - Bundle `simple_1in1out.mlmodelc` (fallback XVRC27_127in_1out.mlmodelc),
//       _ANEModel modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier: with
//       a per-tap unique cache URL id (P044 jitter law — avoids stale cached
//       procedure reuse), opts @{}, qos = 2 (P044-proven).
//     - compileModel -> read model.modelAttributes[@"CompiledInputSourceFileName"]
//       and neighbors (pure reads). Probe its parent directory (and parent-of-parent
//       one level) with contentsOfDirectoryAtPath: for *.hwx files (model.hwx,
//       *.espresso.hwx), check readability via NSFileManager, and test writability
//       by creating and immediately unlinking ONLY our own uniquely-named file
//       (never touches aned's files). If an *.hwx file is readable, copy it to
//       Documents/p202_apple_model.hwx and run the clean-room PlanarMap inspector.
//     - Load via BOTH doors on fresh model objects: doLoadModel:options:qos:error:
//       and loadModel:options:qos:error: (P044's daemon door) -> log programHandle,
//       numInputs/numOutputs, and FULL NSError chain (domain, code,
//       _ANEErrorLoadStage, _ANEErrorUnderlyingStatus, NSUnderlyingErrorKey) so
//       baseline good-model stage codes are known on this exact OS build.
//       Unload cleanly after each load (unloadModel/doUnloadModel — whichever
//       responds).
//
//  3. S2 HWX PlanarMap inspector (always, pure userspace bytes over our own copy):
//     - Scans an *.hwx (0xbeefface) for __runtime LC_SEGMENT_64 section and locates
//       PlanarMap records (>=0xdc bytes, opcode u32 @+0x24 == 4, sizeWords @+4 in
//       [0x37..0x400], mapType>>16 @+0x34 in {6,7,8}) reporting plane @+0x64 and
//       assignment @+0x9c. Also inspects any AFC-pushed Documents/p202_model.hwx.
//
//  4. S3 Raw precompiled HWX load via loadModel:options:qos:error: (ARM-GATED by
//     p202_arm.txt; kill switch p202_noarm.txt): loads an UNMODIFIED HWX from
//     Documents (p202_apple_model.hwx or p202_model.hwx) with options
//     kANEFModelType = PreCompiled value + PerformanceStatsMask=2 via loadModel
//     AND via the aned connectionForLoadingModel:options: + XPC
//     loadModel:sandboxExtension:options:qos:withReply: (sandboxExtension=nil
//     when path sits in an aned-owned dir; for app-container path we pass an
//     explicit literal to report the exact reject). Unmodified model only — v1
//     measures delivery & stage codes; turning plane indices is v2 after baseline
//     receipts. Unloads cleanly afterwards.
//
//  hasKread stays NO (kread32(kbase)==0xfeedfacf law). No kernel writes; only
//  userspace writes are our own temp marker file (immediately unlinked) and our
//  own Documents log/copied model. One tap per force-quit.
//

#import "P202AneStageTransport.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <stdint.h>
#import <time.h>

#define P202_BUILD @"p202-ane-stage-transport-v1-cleanroom"

static uint32_t p202_r32(const uint8_t *b, size_t n, size_t off) {
    if (off + 4 > n) return 0;
    uint32_t v; memcpy(&v, b + off, 4); return v;
}
static uint64_t p202_r64(const uint8_t *b, size_t n, size_t off) {
    if (off + 8 > n) return 0;
    uint64_t v; memcpy(&v, b + off, 8); return v;
}

/* Clean-room string constant resolver: dlsym returns address of an NSString * slot. */
static NSString *p202_str_const(void *h, const char *sym, NSString *fallback) {
    if (!h || !sym) return fallback;
    void *slot = dlsym(h, sym);
    if (!slot) return fallback;
    id val = *(id __unsafe_unretained *)slot;
    if ([val isKindOfClass:[NSString class]]) return (NSString *)val;
    return fallback;
}

static NSString *p202_nsval(id v) {
    if (!v) return @"<nil>";
    if ([v isKindOfClass:[NSString class]]) return (NSString *)v;
    if ([v isKindOfClass:[NSNumber class]]) return [(NSNumber *)v stringValue];
    return [v description] ?: @"<desc-nil>";
}

static void p202_log_error(NSString *tag, NSError *err, void (^L)(NSString *)) {
    if (!err) { L([NSString stringWithFormat:@"%@ err=nil", tag]); return; }
    NSNumber *stage = [err.userInfo[@"_ANEErrorLoadStage"] isKindOfClass:[NSNumber class]]
        ? err.userInfo[@"_ANEErrorLoadStage"] : nil;
    NSNumber *ustat = [err.userInfo[@"_ANEErrorUnderlyingStatus"] isKindOfClass:[NSNumber class]]
        ? err.userInfo[@"_ANEErrorUnderlyingStatus"] : nil;
    L([NSString stringWithFormat:@"%@ err domain=%@ code=%ld stage=%@ ustat=%@ desc=%@",
       tag, err.domain ?: @"?", (long)err.code,
       stage ? stage.stringValue : @"-", ustat ? ustat.stringValue : @"-",
       err.localizedDescription ?: @"?"]);
    NSError *u = err.userInfo[NSUnderlyingErrorKey];
    int depth = 0;
    while ([u isKindOfClass:[NSError class]] && depth < 3) {
        L([NSString stringWithFormat:@"  %@ under[%d] domain=%@ code=%ld stage=%@ ustat=%@ desc=%@",
           tag, depth, u.domain ?: @"?", (long)u.code,
           [p202_nsval(u.userInfo[@"_ANEErrorLoadStage"]) isEqualToString:@"<nil>"] ? @"-" : p202_nsval(u.userInfo[@"_ANEErrorLoadStage"]),
           [p202_nsval(u.userInfo[@"_ANEErrorUnderlyingStatus"]) isEqualToString:@"<nil>"] ? @"-" : p202_nsval(u.userInfo[@"_ANEErrorUnderlyingStatus"]),
           u.localizedDescription ?: @"?"]);
        u = u.userInfo[NSUnderlyingErrorKey];
        depth++;
    }
}

static uint64_t p202_prog_handle(id model) {
    SEL s = NSSelectorFromString(@"programHandle");
    if ([model respondsToSelector:s]) {
        return ((uint64_t (*)(id, SEL))objc_msgSend)(model, s);
    }
    return 0;
}

static void p202_safe_unload(id client, id model, NSDictionary *opts, unsigned int qos) {
    if (!client || !model) return;
    SEL sels[2] = { NSSelectorFromString(@"unloadModel:options:qos:error:"),
                    NSSelectorFromString(@"doUnloadModel:options:qos:error:") };
    for (int i = 0; i < 2; i++) {
        if ([client respondsToSelector:sels[i]]) {
            @try {
                NSError *ue = nil;
                ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(
                    client, sels[i], model, opts ?: @{}, qos, &ue);
            } @catch (__unused NSException *e) {}
            return;
        }
    }
}

/* Clean-room PlanarMap inspector on raw HWX bytes (0xbeefface Mach-O-like container). */
static NSString *p202_inspect_hwx(NSData *d) {
    NSUInteger n = d.length;
    const uint8_t *b = (const uint8_t *)d.bytes;
    if (n < 72) return @"too small for HWX header";
    uint32_t magic = p202_r32(b, n, 0);
    uint32_t ncmds = p202_r32(b, n, 16);
    uint32_t sizeofcmds = p202_r32(b, n, 20);
    if (magic != 0xbeeffaceu) {
        return [NSString stringWithFormat:@"magic=0x%08x (NOT 0xbeefface HWX)", magic];
    }
    size_t rtOff = 0, rtSize = 0;
    if (ncmds < 64 && 32u + sizeofcmds <= n) {
        size_t cur = 32;
        for (uint32_t i = 0; i < ncmds && cur + 72 <= n; i++) {
            uint32_t cmd = p202_r32(b, n, cur);
            uint32_t csz = p202_r32(b, n, cur + 4);
            if (csz < 8 || cur + csz > n) break;
            if (cmd == 0x19) {
                uint32_t nsects = p202_r32(b, n, cur + 64);
                for (uint32_t s = 0; s < nsects && s < 64; s++) {
                    size_t sc = cur + 72 + (size_t)s * 80;
                    if (sc + 80 > cur + csz || sc + 80 > n) break;
                    char sec[17] = {0};
                    memcpy(sec, b + sc, 16);
                    if (strcmp(sec, "__runtime") == 0) {
                        rtSize = (size_t)p202_r64(b, n, sc + 40);
                        rtOff  = (size_t)p202_r32(b, n, sc + 48);
                    }
                }
            }
            cur += csz;
        }
    }
    NSMutableString *r = [NSMutableString stringWithFormat:
        @"HWX 0xbeefface size=%lu ncmds=%u rtOff=0x%zx rtSize=0x%zx",
        (unsigned long)n, ncmds, rtOff, rtSize];
    if (rtSize == 0 || rtOff + rtSize > n) {
        [r appendString:@" (NO __runtime section found in LC_SEGMENT_64 sections — older/different HWX layout?)"];
        return r;
    }
    int mapCount = 0;
    NSMutableString *samples = [NSMutableString string];
    for (size_t off = 0; off + 0xdc <= rtSize; off += 4) {
        uint32_t sw = p202_r32(b, n, rtOff + off + 4);
        uint32_t op = p202_r32(b, n, rtOff + off + 0x24);
        uint32_t mt = p202_r32(b, n, rtOff + off + 0x34);
        uint32_t fam = mt >> 16;
        if (sw >= 0x37 && sw <= 0x1000 && op == 4 && (fam == 6 || fam == 7 || fam == 8)) {
            uint32_t plane = p202_r32(b, n, rtOff + off + 0x64);
            uint32_t asg   = p202_r32(b, n, rtOff + off + 0x9c);
            uint32_t add   = p202_r32(b, n, rtOff + off + 0xb8);
            if (mapCount < 14) {
                [samples appendFormat:@"  map[%d] @rt+0x%zx: plane(0x64)=%u asg(0x9c)=0x%x add(0xb8)=0x%x type=0x%x sw=0x%x\n",
                 mapCount, off, plane, asg, add, mt, sw];
            }
            mapCount++;
        }
    }
    [r appendFormat:@" PlanarMaps found=%d\n%@", mapCount, samples];
    return r;
}

@implementation P202AneStageTransport

+ (NSString *)tap {
    NSMutableString *out = [NSMutableString string];
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: @"" copy];
    NSString *lp = [docs stringByAppendingPathComponent:@"p202_stage_log.txt"];
    int lfd = open(lp.fileSystemRepresentation, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    void (^L)(NSString *) = ^(NSString *s) {
        [out appendString:s]; [out appendString:@"\n"];
        if (lfd >= 0) {
            const char *c = s.UTF8String;
            if (c) { write(lfd, c, strlen(c)); write(lfd, "\n", 1); }
            fcntl(lfd, F_FULLFSYNC);
        }
    };

    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL killSwitch = [fm fileExistsAtPath:[docs stringByAppendingPathComponent:@"p202_noarm.txt"]];
    BOOL armS3 = !killSwitch && [fm fileExistsAtPath:[docs stringByAppendingPathComponent:@"p202_arm.txt"]];

    L([NSString stringWithFormat:@"=== p202 session %@ BUILD %@ ===", LabLocalMilitaryNow() ?: @"?", P202_BUILD]);
    L([NSString stringWithFormat:@"machine %@  os %@", [LabDeviceProfile machine] ?: @"?", [LabDeviceProfile osversion] ?: @"?"]);
    L(@"P202 v1 clean-room ANE transport + stage telemetry (mechanism concepts from Terminus's public transport + our own P044 loader; ZERO Terminus code). Benign .mlmodelc loads only when unarmed; S3 loads an UNMODIFIED HWX behind p202_arm.txt. Logs _ANEErrorLoadStage/_ANEErrorUnderlyingStatus on every NSError so post-store-reject is separable from pre-parser admission reject. hasKread=NO always.");
    L([NSString stringWithFormat:@"[gate] p202_noarm.txt=%@  p202_arm.txt(S3 unmodified HWX load)=%@",
       killSwitch ? @"PRESENT-ABORT-ALL" : @"absent", armS3 ? @"ARMED" : @"off"]);
    if (killSwitch) {
        L(@"kill switch present — exiting. hasKread=NO.");
        if (lfd >= 0) close(lfd);
        return out;
    }

    void *h = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
                     RTLD_NOW | RTLD_LOCAL);
    L([NSString stringWithFormat:@"[S0] dlopen AppleNeuralEngine = %p", h]);
    Class ModelCls = NSClassFromString(@"_ANEModel");
    Class ClientCls = NSClassFromString(@"_ANEClient");
    Class QosCls = NSClassFromString(@"_ANEQoSMapper");
    if (!ModelCls || !ClientCls) {
        L(@"[S0] STOP: _ANEModel or _ANEClient class unavailable on this build. hasKread=NO.");
        if (lfd >= 0) close(lfd);
        return out;
    }

    NSString *kModelTypeKey = p202_str_const(h, "kANEFModelTypeKey", @"kANEFModelType");
    NSString *vPreCompiled  = p202_str_const(h, "kANEFModelPreCompiledValue", @"kANEFModelPreCompiled");
    NSString *vANECIR       = p202_str_const(h, "kANEFModelANECIRValue", @"kANEFModelANECIR");
    NSString *kPerfKey      = p202_str_const(h, "kANEFPerformanceStatsMaskKey", @"kANEFPerformanceStatsMask");
    L([NSString stringWithFormat:@"[S0] resolved strings: ModelTypeKey='%@' PreCompiledVal='%@' ANECIRVal='%@' PerfKey='%@'",
       kModelTypeKey, vPreCompiled, vANECIR, kPerfKey]);

    unsigned int defaultQos = 0;
    SEL dqSel = NSSelectorFromString(@"aneDefaultTaskQoS");
    if (QosCls && [QosCls respondsToSelector:dqSel]) {
        defaultQos = ((unsigned int (*)(id, SEL))objc_msgSend)(QosCls, dqSel);
    }
    id client = ((id (*)(id, SEL))objc_msgSend)(ClientCls, NSSelectorFromString(@"sharedConnection"));
    L([NSString stringWithFormat:@"[S0] aneDefaultTaskQoS=0x%x (%u), sharedConnection=%@", defaultQos, defaultQos, client ?: @"<nil>"]);

    /* Selector census on _ANEClient instance methods matching our transport doors */
    {
        unsigned int mc = 0;
        Method *ml = class_copyMethodList(object_getClass(ClientCls), &mc); /* class methods */
        unsigned int ic = 0;
        Method *il = class_copyMethodList(ClientCls, &ic);
        NSMutableArray *names = [NSMutableArray array];
        for (unsigned int i = 0; i < mc; i++) {
            NSString *n = NSStringFromSelector(method_getName(ml[i]));
            if ([n hasPrefix:@"loadModel"] || [n hasPrefix:@"doLoadModel"] || [n hasPrefix:@"compileModel"] || [n hasPrefix:@"unloadModel"] || [n hasPrefix:@"connectionForLoading"]) [names addObject:[@"+" stringByAppendingString:n]];
        }
        for (unsigned int i = 0; i < ic; i++) {
            NSString *n = NSStringFromSelector(method_getName(il[i]));
            if ([n hasPrefix:@"loadModel"] || [n hasPrefix:@"doLoadModel"] || [n hasPrefix:@"compileModel"] || [n hasPrefix:@"unloadModel"] || [n hasPrefix:@"connectionForLoading"]) [names addObject:n];
        }
        if (ml) free(ml);
        if (il) free(il);
        [names sortUsingSelector:@selector(compare:)];
        L([NSString stringWithFormat:@"[S0] _ANEClient transport selectors (%lu): %@",
           (unsigned long)names.count, [names componentsJoinedByString:@", "]]);
    }

    SEL mkSel = NSSelectorFromString(@"modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:");
    /* ---- S1: benign .mlmodelc baseline through P044's pattern + both load doors ---- */
    NSString *modelName = @"simple_1in1out";
    NSURL *murl = [[NSBundle mainBundle] URLForResource:modelName withExtension:@"mlmodelc"];
    if (!murl) { modelName = @"XVRC27_127in_1out"; murl = [[NSBundle mainBundle] URLForResource:modelName withExtension:@"mlmodelc"]; }
    L([NSString stringWithFormat:@"[S1] baseline bundle model = %@ url=%@", modelName, murl.path ?: @"<nil>"]);

    if (murl && client) {
        NSString *uniqueKey = [NSString stringWithFormat:@"p202-%u-%u", (unsigned)getpid(), (unsigned)time(NULL)];
        NSDictionary *baseOpts = @{};
        unsigned int q = 2; /* P044's qos=2 proven on mlmodelc loads */

        /* Build and compile ONE model to learn modelAttributes + clone/compile directory */
        id mCompile = [ModelCls respondsToSelector:mkSel]
            ? ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(ModelCls, mkSel, murl, murl, uniqueKey, uniqueKey)
            : nil;
        if (!mCompile) {
            L(@"[S1] modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier: returned nil — baseline URL path differs on this build");
        } else {
            NSError *cErr = nil;
            SEL compSel = NSSelectorFromString(@"compileModel:options:qos:error:");
            BOOL cOk = NO;
            if ([client respondsToSelector:compSel]) {
                @try { cOk = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(client, compSel, mCompile, baseOpts, q, &cErr); }
                @catch (NSException *ex) { L([NSString stringWithFormat:@"[S1] compile exception %@", ex.reason ?: @"?"]); }
            }
            L([NSString stringWithFormat:@"[S1] compileModel ok=%d handle=0x%llx", cOk, (unsigned long long)p202_prog_handle(mCompile)]);
            p202_log_error(@"[S1-compile]", cErr, L);

            id attrs = nil;
            @try { attrs = [mCompile valueForKey:@"modelAttributes"]; } @catch (__unused NSException *e) {}
            if ([attrs isKindOfClass:[NSDictionary class]]) {
                NSDictionary *ad = (NSDictionary *)attrs;
                L([NSString stringWithFormat:@"[S1] modelAttributes keys=%@", [ad allKeys]]);
                NSString *cif = [p202_nsval(ad[@"CompiledInputSourceFileName"]) isEqualToString:@"<nil>"] ? nil : p202_nsval(ad[@"CompiledInputSourceFileName"]);
                L([NSString stringWithFormat:@"[S1] CompiledInputSourceFileName = %@", cif ?: @"<nil>"]);
                if (cif.length > 0) {
                    NSString *dir = [cif stringByDeletingLastPathComponent];
                    NSArray<NSString *> *dirs = @[dir, [dir stringByDeletingLastPathComponent]];
                    for (NSString *d in dirs) {
                        NSArray *items = [fm contentsOfDirectoryAtPath:d error:nil];
                        BOOL isDir = NO;
                        BOOL exists = [fm fileExistsAtPath:d isDirectory:&isDir];
                        L([NSString stringWithFormat:@"[S1-dir] %@ exists=%d isDir=%d listable=%d count=%lu",
                           d, exists, isDir, items != nil, (unsigned long)items.count]);
                        for (NSString *fn in items) {
                            if ([fn hasSuffix:@".hwx"]) {
                                NSString *full = [d stringByAppendingPathComponent:fn];
                                BOOL rd = [fm isReadableFileAtPath:full];
                                unsigned long long fsz = [[fm attributesOfItemAtPath:full error:nil][NSFileSize] unsignedLongLongValue];
                                L([NSString stringWithFormat:@"[S1-hwx] FOUND %@ size=%llu readable=%d", full, fsz, rd]);
                                if (rd) {
                                    NSData *hd = [NSData dataWithContentsOfFile:full];
                                    L([NSString stringWithFormat:@"[S2-inspect] %@", p202_inspect_hwx(hd)]);
                                    if (hd.length > 0) {
                                        NSString *dst = [docs stringByAppendingPathComponent:@"p202_apple_model.hwx"];
                                        [hd writeToFile:dst atomically:YES];
                                        L([NSString stringWithFormat:@"[S2] copied readable Apple-compiled HWX to Documents/p202_apple_model.hwx (%lu bytes)", (unsigned long)hd.length]);
                                    }
                                }
                            }
                        }
                    }
                    /* Non-destructive write test of OUR OWN uniquely named temp file in that dir */
                    NSString *tw = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@".p202_wtest_%u.tmp", (unsigned)getpid()]];
                    NSError *wErr = nil;
                    BOOL wrote = [@"p202" writeToFile:tw atomically:NO encoding:NSUTF8StringEncoding error:&wErr];
                    L([NSString stringWithFormat:@"[S1-wtest] temp create in clone dir %@ -> %@ (err=%@) [Terminus sibling-copy prerequisite]", dir, wrote ? @"WRITABLE" : @"DENIED", wErr.localizedDescription ?: @"none"]);
                    if (wrote) unlink(tw.fileSystemRepresentation);
                }
            } else {
                L([NSString stringWithFormat:@"[S1] modelAttributes not NSDictionary: %@", [p202_nsval(attrs) substringToIndex:MIN((NSUInteger)160, [p202_nsval(attrs) length])]]);
            }

            /* Load baseline via both doors on fresh _ANEModel instances; clean unload after each */
            NSArray *doors = @[@"loadModel:options:qos:error:", @"doLoadModel:options:qos:error:"];
            for (NSUInteger di = 0; di < doors.count; di++) {
                NSString *selName = doors[di];
                SEL ls = NSSelectorFromString(selName);
                if (![client respondsToSelector:ls]) {
                    L([NSString stringWithFormat:@"[S1-load] %@ NOT implemented on this _ANEClient", selName]);
                    continue;
                }
                NSString *k2 = [NSString stringWithFormat:@"%@-d%lu", uniqueKey, (unsigned long)di];
                id m2 = [ModelCls respondsToSelector:mkSel]
                    ? ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(ModelCls, mkSel, murl, murl, k2, k2) : nil;
                if (!m2) { L([NSString stringWithFormat:@"[S1-load] %@ model create nil", selName]); continue; }
                NSError *lErr = nil; BOOL ok = NO;
                @try { ok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(client, ls, m2, baseOpts, q, &lErr); }
                @catch (NSException *ex) { L([NSString stringWithFormat:@"[S1-load] %@ EXCEPTION %@", selName, ex.reason ?: @"?"]); }
                uint64_t hnd = p202_prog_handle(m2);
                unsigned int nIn = 0, nOut = 0;
                SEL si = NSSelectorFromString(@"numInputs"), so = NSSelectorFromString(@"numOutputs");
                if ([m2 respondsToSelector:si]) nIn = ((unsigned int (*)(id, SEL))objc_msgSend)(m2, si);
                if ([m2 respondsToSelector:so]) nOut = ((unsigned int (*)(id, SEL))objc_msgSend)(m2, so);
                L([NSString stringWithFormat:@"[S1-load] %@ -> ok=%d handle=0x%llx nIn=%u nOut=%u (stage 4 code 53/59 ustat 1 = post-store-reject per Terminus; compare baseline stage on rejects below)",
                   selName, ok, (unsigned long long)hnd, nIn, nOut]);
                p202_log_error([NSString stringWithFormat:@"[S1-load %@]", selName], lErr, L);
                if (hnd != 0 || ok) p202_safe_unload(client, m2, baseOpts, q);
            }
        }
    }

    /* Inspect any AFC-pushed p202_model.hwx (always, read-only userspace bytes) */
    NSString *userHwx = [docs stringByAppendingPathComponent:@"p202_model.hwx"];
    if ([fm fileExistsAtPath:userHwx]) {
        NSData *ud = [NSData dataWithContentsOfFile:userHwx];
        L([NSString stringWithFormat:@"[S2-user] Documents/p202_model.hwx -> %@", p202_inspect_hwx(ud)]);
    } else {
        L(@"[S2-user] no Documents/p202_model.hwx (optional: push a clean-room HWX via afcclient put to Documents root)");
    }

    /* ---- S3: ARM-GATED raw precompiled HWX load (UNMODIFIED bytes only in v1) ---- */
    if (armS3) {
        NSString *cand1 = [docs stringByAppendingPathComponent:@"p202_model.hwx"];
        NSString *cand2 = [docs stringByAppendingPathComponent:@"p202_apple_model.hwx"];
        NSString *hpath = [fm fileExistsAtPath:cand1] ? cand1 : ([fm fileExistsAtPath:cand2] ? cand2 : nil);
        if (!hpath) {
            L(@"[S3] ARMED but no Documents/p202_model.hwx or p202_apple_model.hwx available — nothing loaded.");
        } else {
            NSURL *hu = [NSURL fileURLWithPath:hpath];
            NSDictionary *hopts = @{kModelTypeKey: vPreCompiled, kPerfKey: @2};
            L([NSString stringWithFormat:@"[S3] loading UNMODIFIED %@ via PreCompiled options %@", hpath.lastPathComponent, hopts]);
            for (NSString *selName in @[@"loadModel:options:qos:error:", @"doLoadModel:options:qos:error:"]) {
                SEL ls = NSSelectorFromString(selName);
                if (![client respondsToSelector:ls]) continue;
                id hm = ((id (*)(id, SEL, id, id))objc_msgSend)(ModelCls, NSSelectorFromString(@"modelAtURL:key:"), hu, [NSString stringWithFormat:@"p202-hwx-%u", (unsigned)time(NULL)]);
                if (!hm) { L([NSString stringWithFormat:@"[S3] %@ modelAtURL:nil (modelAtURL: URL rejected) — trying modelAtURLWithSourceURL variant", selName]); }
                if (!hm && [ModelCls respondsToSelector:mkSel]) {
                    hm = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(ModelCls, mkSel, hu, hu, @"p202h", [NSString stringWithFormat:@"p202h-%u", (unsigned)time(NULL)]);
                }
                if (!hm) { L([NSString stringWithFormat:@"[S3] %@ _ANEModel creation failed", selName]); continue; }
                NSError *he = nil; BOOL hok = NO;
                @try { hok = ((BOOL (*)(id, SEL, id, id, unsigned int, NSError **))objc_msgSend)(client, ls, hm, hopts, defaultQos, &he); }
                @catch (NSException *ex) { L([NSString stringWithFormat:@"[S3] %@ EXC %@", selName, ex.reason ?: @"?"]); }
                L([NSString stringWithFormat:@"[S3] %@ -> ok=%d handle=0x%llx", selName, hok, (unsigned long long)p202_prog_handle(hm)]);
                p202_log_error([NSString stringWithFormat:@"[S3 %@]", selName], he, L);
                p202_safe_unload(client, hm, hopts, defaultQos);
            }

            /* Third door: aned connection via connectionForLoadingModel:options: +
             * XPC loadModel:sandboxExtension:options:qos:withReply: (Terminus's clone
             * connection door). sandboxExtension = nil (works when path sits in an
             * aned-trusted dir; for app-container path this call ALSO measures
             * whether nil-extension is accepted or rejected with exact stage code). */
            SEL fcSel = NSSelectorFromString(@"connectionForLoadingModel:options:");
            if ([client respondsToSelector:fcSel]) {
                id hm = ((id (*)(id, SEL, id, id))objc_msgSend)(ModelCls, NSSelectorFromString(@"modelAtURL:key:"), hu, [NSString stringWithFormat:@"p202-xpc-%u", (unsigned)time(NULL)]);
                id conn = hm ? ((id (*)(id, SEL, id, id))objc_msgSend)(client, fcSel, hm, hopts) : nil;
                SEL xlSel = NSSelectorFromString(@"loadModel:sandboxExtension:options:qos:withReply:");
                L([NSString stringWithFormat:@"[S3-xpc] connectionForLoadingModel -> %@, responds to XPC loadModel:sandboxExtension: = %d", conn ?: @"<nil>", conn ? [conn respondsToSelector:xlSel] : 0]);
                if (conn && [conn respondsToSelector:xlSel] && hm) {
                    __block BOOL xok = NO; __block uint64_t xh = 0; __block NSError *xe = nil;
                    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                    void (^reply)(BOOL, NSDictionary *, uint64_t, uint64_t, char, unsigned int, unsigned int, NSString *, NSError *) =
                        ^(BOOL ok, NSDictionary *attrs, uint64_t hnd, uint64_t ihnd, char qd, unsigned int ni, unsigned int no, NSString *cid, NSError *err) {
                            xok = ok; xh = hnd; xe = err;
                            dispatch_semaphore_signal(sem);
                        };
                    @try {
                        ((void (*)(id, SEL, id, id, NSDictionary *, unsigned int, id))objc_msgSend)(
                            conn, xlSel, hm, nil, hopts, defaultQos, reply);
                    } @catch (NSException *ex) {
                        L([NSString stringWithFormat:@"[S3-xpc] threw %@", ex.reason ?: @"?"]);
                        dispatch_semaphore_signal(sem);
                    }
                    long wr = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC));
                    if (wr != 0) L(@"[S3-xpc] timed out after 20s (no reply)");
                    else {
                        L([NSString stringWithFormat:@"[S3-xpc] loadModel:sandboxExtension:nil reply ok=%d handle=0x%llx", xok, (unsigned long long)xh]);
                        p202_log_error(@"[S3-xpc]", xe, L);
                    }
                    p202_safe_unload(client, hm, hopts, defaultQos);
                }
            } else {
                L(@"[S3-xpc] _ANEClient does not respond to connectionForLoadingModel:options: on this build");
            }
        }
    } else {
        L(@"[S3] off (unarmed — S3 loads only UNMODIFIED HWX; set p202_arm.txt via Armory after reviewing S1/S2).");
    }

    L(@"VERDICT GUIDE: S1 tells baseline loadModel vs doLoadModel handles & good-stage errors; S1-dir/wtest tell whether aned clone dirs are listable/readable/WRITABLE for Terminus's sibling-copy clone route; S2 shows real PlanarMap +0x64 plane fields. hasKread=NO (gate kread32(kbase)==0xfeedfacf). Log p202_stage_log.txt.");
    if (lfd >= 0) close(lfd);
    return out;
}

@end
