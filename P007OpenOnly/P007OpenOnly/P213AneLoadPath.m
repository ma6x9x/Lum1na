//
//  P213AneLoadPath.m — p213: ANE load-path reachability on 23F77 (clean-room, unarmed).
//
//  Static ground truth from 23F77 AppleH11ANEInterface binary diff (26.5 vs 26.7.2):
//   - H11ANEInUserClient table 0x7cbfa30 (17 distinct entries, stride 0x28):
//       sel 3 = programCreate wrapper 0xfffffff0087582d0 -> 0xfffffff008753574
//       sel 8 = programCreateInstance wrapper 0xfffffff00875887c
//     Wrappers take a 0x20-byte input struct {u64 paramsUaddr, u64 paramsSize,
//     u64 outUaddr, u64 outSize} and map paramsSize (0xd88 / 0x35e18) and outSize
//     (0xac738) via IOMemoryDescriptor_withAddressRange of user RAM.
//   - initMutableKernelSections (23F77 0xfffffff0086fdcbc, fixed in 26.7.2):
//     writes u32 [lookup+0xc] to [out_struct + 0x52e44 + procid*0xb48]; 23F77 only
//     rejects procid == -1. procid=128 lands past 0xac738 struct end.
//
//  SAFETY: p213 is UNARMED and non-destructive by construction. Every params and
//  output buffer is zero-filled RAM, so programAddress == 0 and all mutable
//  flags == 0 -> handlers exit cleanly before any model parse or OOB store.
//  No doEvaluate, no loadModelNewInstance, no crafted HWX loaded. hasKread=NO.
//
//  Law compliance: kill switch p213_noarm.txt AND static once latch checked
//  BEFORE O_TRUNC log open. SKU-gated to 23F77. Never CFRelease IOServiceMatching
//  dict (law 20). Emits MIND_V2 tap_records JSONL to Documents/lumina_mind/.
//

#import "P213AneLoadPath.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>
#import <IOKit/IOKitLib.h>

kern_return_t mach_vm_allocate(vm_map_t target, mach_vm_address_t *address,
                               mach_vm_size_t size, int flags);
kern_return_t mach_vm_deallocate(vm_map_t target, mach_vm_address_t address,
                                 mach_vm_size_t size);

static int p213_log_fd = -1;

static void p213_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void p213_log(const char *fmt, ...) {
    if (p213_log_fd < 0) return;
    char buf[1600];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    buf[n++] = '\n';
    ssize_t wr = write(p213_log_fd, buf, (size_t)n);
    (void)wr;
}

static void p213_flush(void) {
    if (p213_log_fd >= 0) fcntl(p213_log_fd, F_FULLFSYNC);
}

static void p213_write_jsonl(NSString *path, NSDictionary *obj) {
    if (![NSJSONSerialization isValidJSONObject:obj]) return;
    NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (!d) return;
    NSMutableData *line = [d mutableCopy];
    [line appendBytes:"\n" length:1];
    NSString *dir = [path stringByDeletingLastPathComponent];
    [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    int fd2 = open(path.UTF8String, O_CREAT | O_APPEND | O_WRONLY, 0644);
    if (fd2 >= 0) {
        const uint8_t *p = (const uint8_t *)line.bytes;
        NSUInteger left = line.length;
        while (left > 0) {
            ssize_t w = write(fd2, p, left);
            if (w <= 0) break;
            p += w; left -= (NSUInteger)w;
        }
        fcntl(fd2, F_FULLFSYNC);
        close(fd2);
    }
}

// Table 0x7cbfa30 entries 0..16 (IOExternalMethodDispatch2022 shape)
static const struct { uint32_t c0, stIn, c2, stOut; } kP213Table[17] = {
    {0, 0x68,  0, 0x68}, {0, 0,     0, 0},     {1, 0x948, 0, 0x28},
    {0, 0x20,  0, 0},    {0, 0x38,  0, 0x38},  {0, 0x38,  0, 0},
    {0, 0x10,  0, 0},    {0, 0,     0, 0x20},  {0, 0x20,  0, 0},
    {0, 0x10,  0, 0x18}, {0, 0,     1, 0},     {0, 0x18,  0, 0},
    {0, 0,     0, 0},    {2, 0,     0, 0},     {2, 0,     0, 0},
    {0, 0,     0, 0},    {3, 0,     0, 0},
};

static int p213_nonzero_bytes(const uint8_t *b, size_t n) {
    int c = 0;
    for (size_t i = 0; i < n; i++) if (b[i]) c++;
    return c;
}

static void p213_uc_probe_type(uint32_t type, int service, NSMutableArray *jsonSeq, NSMutableDictionary *summary) {
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), type, &conn);
    p213_log("[open] H11ANEIn type=%u kr=0x%x conn=0x%x", type, kr, conn);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) {
        summary[[NSString stringWithFormat:@"open_type_%u_kr", type]] = [NSString stringWithFormat:@"0x%x", kr];
        return;
    }

    // Control sel 0 (0x68 / 0x68) — p109 saw 2f0 on type 1 (proves handler reach).
    uint8_t in0[0x68]; memset(in0, 0, sizeof(in0));
    uint8_t out0[0x68]; memset(out0, 0, sizeof(out0));
    size_t outSz0 = sizeof(out0);
    kern_return_t ckr = IOConnectCallMethod(conn, 0, NULL, 0, in0, sizeof(in0), NULL, NULL, out0, &outSz0);
    p213_log("  [ctrl sel0 0x68/0x68] kr=0x%x outSz=%zu", ckr, outSz0);
    [jsonSeq addObject:@{ @"step": @"ctrl_sel0", @"kr": [NSString stringWithFormat:@"0x%x", ckr], @"outSz": @(outSz0) }];
    summary[[NSString stringWithFormat:@"ctrl_sel0_t%u", type]] = [NSString stringWithFormat:@"0x%x", ckr];

    // Exact table-shape sweep sels 0..16 (all zero inputs -> benign).
    for (int s = 0; s < 17; s++) {
        uint8_t *ibuf = NULL;
        uint8_t *obuf = NULL;
        uint64_t sIn[4] = {0};
        uint64_t sOut[4] = {0};
        uint32_t sInCnt = kP213Table[s].c0;
        uint32_t sOutCnt = kP213Table[s].c2;
        if (kP213Table[s].stIn) ibuf = calloc(1, kP213Table[s].stIn);
        if (kP213Table[s].stOut) obuf = calloc(1, kP213Table[s].stOut);
        size_t osz = kP213Table[s].stOut;
        uint64_t *sOutP = sOutCnt ? sOut : NULL;
        uint32_t *sOutCntP = sOutCnt ? &sOutCnt : NULL;
        kern_return_t skr = IOConnectCallMethod(conn, (uint32_t)s,
            sInCnt ? sIn : NULL, sInCnt,
            ibuf, kP213Table[s].stIn,
            sOutP, sOutCntP,
            obuf, (kP213Table[s].stOut ? &osz : NULL));
        int nz = obuf ? p213_nonzero_bytes(obuf, kP213Table[s].stOut) : 0;
        p213_log("  [tbl sel %2d c0=%u stIn=0x%x c2=%u stOut=0x%x] kr=0x%x osz=%zu sOutCnt=%u outNz=%d",
                 s, kP213Table[s].c0, kP213Table[s].stIn, kP213Table[s].c2, kP213Table[s].stOut,
                 skr, osz, sOutCnt, nz);
        [jsonSeq addObject:@{
            @"step": [NSString stringWithFormat:@"tbl_sel_%d", s],
            @"kr": [NSString stringWithFormat:@"0x%x", skr],
            @"outNz": @(nz)
        }];
        if (s == 2 || s == 3 || s == 8) {
            summary[[NSString stringWithFormat:@"tbl_sel_%d_t%u_kr", s, type]] = [NSString stringWithFormat:@"0x%x", skr];
        }
        free(ibuf); free(obuf);
    }

    // Focused sel 3 (programCreate, params 0xd88) and sel 8 (programCreateInstance, params 0x35e18).
    // All buffers zero-filled -> programAddress NULL / mutable flags 0 -> clean early error.
    mach_vm_address_t paramsBuf = 0, outBuf = 0;
    mach_vm_allocate(mach_task_self(), &paramsBuf, 0x40000, VM_FLAGS_ANYWHERE);
    mach_vm_allocate(mach_task_self(), &outBuf, 0xb0000, VM_FLAGS_ANYWHERE);
    memset((void *)paramsBuf, 0, 0x40000);
    memset((void *)outBuf, 0, 0xb0000);

    struct { uint64_t sel; uint64_t psize; } focused[2] = { {3, 0xd88}, {8, 0x35e18} };
    for (int fi = 0; fi < 2; fi++) {
        uint64_t sel = focused[fi].sel;
        uint64_t psize = focused[fi].psize;
        struct P213In20 { uint64_t pa, psz, oa, osz; } s20 = { paramsBuf, psize, outBuf, 0xac738 };

        for (int v = 0; v < 3; v++) {
            memset((void *)paramsBuf, 0, 0x40000);
            memset((void *)outBuf, 0, 0xb0000);
            kern_return_t fkr = KERN_FAILURE;
            size_t oszRet = 0;
            if (v == 0) {
                fkr = IOConnectCallMethod(conn, (uint32_t)sel, NULL, 0, &s20, sizeof(s20), NULL, NULL, NULL, NULL);
            } else if (v == 1) {
                oszRet = 0xac738;
                fkr = IOConnectCallMethod(conn, (uint32_t)sel, NULL, 0, &s20, sizeof(s20), NULL, NULL, (void *)outBuf, &oszRet);
            } else {
                oszRet = 0xac738;
                fkr = IOConnectCallMethod(conn, (uint32_t)sel, NULL, 0, (void *)paramsBuf, (size_t)psize, NULL, NULL, (void *)outBuf, &oszRet);
            }
            int nzParams = p213_nonzero_bytes((const uint8_t *)paramsBuf, (size_t)psize);
            int nzOut = p213_nonzero_bytes((const uint8_t *)outBuf, 0x1000);
            p213_log("  [focus sel %llu v%d] kr=0x%x outSzRet=%zu outFirst1kNz=%d paramsChangedNz=%d",
                     (unsigned long long)sel, v, fkr, oszRet, nzOut, nzParams);
            [jsonSeq addObject:@{
                @"step": [NSString stringWithFormat:@"focus_sel%llu_v%d", (unsigned long long)sel, v],
                @"kr": [NSString stringWithFormat:@"0x%x", fkr],
                @"outSz": @(oszRet)
            }];
            summary[[NSString stringWithFormat:@"focus_sel%llu_v%d_t%u", (unsigned long long)sel, v, type]] = [NSString stringWithFormat:@"0x%x", fkr];
        }
    }

    mach_vm_deallocate(mach_task_self(), paramsBuf, 0x40000);
    mach_vm_deallocate(mach_task_self(), outBuf, 0xb0000);
    IOServiceClose(conn);
}

@implementation P213AneLoadPath

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([NSFileManager.defaultManager fileExistsAtPath:[docs stringByAppendingPathComponent:@"p213_noarm.txt"]]) {
        return @"p213 KILLED by Documents/p213_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p213_once = 0;
    if (s_p213_once) {
        return @"p213 already ran in this process — force-quit app before re-running (log NOT wiped). hasKread=NO";
    }
    s_p213_once = 1;

    NSString *lp = [docs stringByAppendingPathComponent:@"p213_ane_load_log.txt"];
    p213_log_fd = open([lp UTF8String], O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (p213_log_fd < 0) return @"p213 log open failed";

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    uint64_t bootSec = 0;
    struct timeval tv = {0, 0};
    size_t ltv = sizeof(tv);
    if (sysctlbyname("kern.boottime", &tv, &ltv, NULL, 0) == 0) bootSec = (uint64_t)tv.tv_sec;

    p213_log("=== P213 ANE load-path reachability (clean-room, unarmed, zeroed RAM) ===");
    p213_log("IDENT device=%s os=%s boottime=%llu hasKread=NO", machn, osv, (unsigned long long)bootSec);

    NSString *jsonlPath = [docs stringByAppendingPathComponent:@"lumina_mind/tap_records_p213.jsonl"];
    NSDictionary *baseRec = @{
        @"probe": @"p213", @"build": @"p213-ane-loadpath-v1",
        @"sku": [NSString stringWithUTF8String:machn], @"osbuild": [NSString stringWithUTF8String:osv],
        @"boot_time": @(bootSec)
    };

    if (strcmp(osv, "23F77") != 0) {
        p213_log("SKU gate: os=%s is not 23F77 — refusing ANE probes on non-target SKU (law advisory.149230).", osv);
        close(p213_log_fd); p213_log_fd = -1;
        return [NSString stringWithFormat:@"p213 skipped: build %s != 23F77 (SKU gate; no calls fired). hasKread=NO", osv];
    }

    NSMutableArray *seqA = [NSMutableArray array];
    NSMutableDictionary *sumA = [NSMutableDictionary dictionary];

    // Stage A: H11ANEIn direct UC types 1 and 4.
    CFMutableDictionaryRef match = IOServiceMatching("H11ANEIn");
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, match); // do NOT CFRelease match (law 20)
    if (!svc) {
        p213_log("[stageA] H11ANEIn service not found");
    } else {
        uint32_t types[2] = {1, 4};
        for (int ti = 0; ti < 2; ti++) {
            p213_uc_probe_type(types[ti], svc, seqA, sumA);
        }
        IOObjectRelease(svc);
    }
    p213_flush();

    // Stage B: aned loadModel compile path + cache URL metadata (unmodified bundled model).
    NSMutableDictionary *sumB = [NSMutableDictionary dictionary];
    NSMutableArray *seqB = [NSMutableArray array];
    @try {
        void *h = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", 2);
        p213_log("[stageB] AppleNeuralEngine dlopen=%p", h);
        Class ANEClient = NSClassFromString(@"_ANEClient");
        Class ANEModel = NSClassFromString(@"_ANEModel");
        SEL scSel = NSSelectorFromString(@"sharedConnection");
        id client = (ANEClient && [ANEClient respondsToSelector:scSel]) ? ((id (*)(id, SEL))objc_msgSend)(ANEClient, scSel) : nil;
        NSString *mlurl = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"simple_1in1out.mlmodelc"];
        NSURL *mu = [NSURL fileURLWithPath:mlurl];
        SEL mSel = NSSelectorFromString(@"modelAtURL:key:");
        id model = (ANEModel && [ANEModel respondsToSelector:mSel]) ? ((id (*)(id, SEL, id, id))objc_msgSend)(ANEModel, mSel, mu, @"p213-base") : nil;
        p213_log("[stageB] client=%p model=%p", (__bridge void *)client, (__bridge void *)model);

        if (client && model) {
            SEL compSel = NSSelectorFromString(@"compileModel:options:qos:error:");
            if ([client respondsToSelector:compSel]) {
                NSError *cErr = nil;
                BOOL cOk = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, compSel, model, @{}, 1, &cErr);
                SEL maSel = NSSelectorFromString(@"modelAttributes");
                NSDictionary *attrs = [model respondsToSelector:maSel] ? ((NSDictionary *(*)(id, SEL))objc_msgSend)(model, maSel) : nil;
                NSString *cin = attrs[@"CompiledInputSourceFileName"];
                SEL existsSel = NSSelectorFromString(@"compiledModelExistsFor:");
                BOOL exists = [client respondsToSelector:existsSel] ? ((BOOL (*)(id, SEL, id))objc_msgSend)(client, existsSel, model) : NO;
                p213_log("[stageB] compileModel ok=%d err=(%s code=%ld) CompiledInputSourceFileName=%s compiledModelExists=%d",
                         cOk, (cErr.domain ?: @"-").UTF8String, (long)cErr.code, (cin ?: @"nil").UTF8String, exists);
                NSString *attrStr = attrs ? [[attrs description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "] : @"nil";
                p213_log("[stageB] modelAttributes=%s", attrStr.UTF8String);
                sumB[@"compile_ok"] = @(cOk);
                sumB[@"compile_err_code"] = @(cErr.code);
                if (cin) sumB[@"compiled_input_name"] = cin;
                sumB[@"compiled_exists"] = @(exists);
            }
            SEL loadSel = NSSelectorFromString(@"loadModel:options:qos:error:");
            if ([client respondsToSelector:loadSel]) {
                NSError *lErr = nil;
                BOOL lOk = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, loadSel, model, @{}, 1, &lErr);
                SEL phSel = NSSelectorFromString(@"programHandle");
                uint64_t ph = [model respondsToSelector:phSel] ? ((unsigned long long (*)(id, SEL))objc_msgSend)(model, phSel) : 0;
                NSString *uiStr = lErr.userInfo ? [[lErr.userInfo description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "] : @"nil";
                p213_log("[stageB] loadModel ok=%d programHandle=0x%llx err=(%s code=%ld userInfo=%s)",
                         lOk, (unsigned long long)ph, (lErr.domain ?: @"-").UTF8String, (long)lErr.code, uiStr.UTF8String);
                sumB[@"load_ok"] = @(lOk);
                sumB[@"load_handle"] = @(ph);
                sumB[@"load_err_code"] = @(lErr.code);
                sumB[@"load_err_domain"] = lErr.domain ?: @"-";
                [seqB addObject:@{ @"step": @"loadModel", @"ok": @(lOk), @"kr_or_err": [NSString stringWithFormat:@"%ld", (long)lErr.code], @"handle": [NSString stringWithFormat:@"0x%llx", (unsigned long long)ph] }];
                if (lOk || ph) {
                    SEL ulSel = NSSelectorFromString(@"unloadModel:options:qos:error:");
                    if ([client respondsToSelector:ulSel]) {
                        NSError *uErr = nil;
                        BOOL uOk = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, ulSel, model, @{}, 1, &uErr);
                        p213_log("[stageB] unloadModel ok=%d err=%s", uOk, (uErr.localizedDescription ?: @"nil").UTF8String);
                    }
                }
            }
        }

        // Enumerate interesting method names on _ANEModel / _ANEClient for cache/URL/HWX access.
        Class classes[2] = { ANEModel ?: [NSObject class], ANEClient ?: [NSObject class] };
        for (int ci = 0; ci < 2; ci++) {
            Class cls = classes[ci];
            unsigned int mc = 0;
            Method *ml = class_copyMethodList(cls, &mc);
            NSMutableArray *names = [NSMutableArray array];
            for (unsigned int i = 0; i < mc; i++) {
                SEL ms = method_getName(ml[i]);
                NSString *n = NSStringFromSelector(ms);
                NSString *nl = n.lowercaseString;
                if ([nl containsString:@"cache"] || [nl containsString:@"url"] || [nl containsString:@"hwx"] || [nl containsString:@"clone"] || [nl containsString:@"path"] || [nl containsString:@"load"]) {
                    if (names.count < 60) [names addObject:n];
                }
            }
            free(ml);
            p213_log("[methods %s] %s", class_getName(cls), [[names componentsJoinedByString:@", "] UTF8String]);
            sumB[[NSString stringWithFormat:@"methods_%s", class_getName(cls)]] = [names componentsJoinedByString:@", "];
        }
    } @catch (NSException *ex) {
        p213_log("[stageB] exception caught: %s %s", ex.name.UTF8String, (ex.reason ?: @"").UTF8String);
        sumB[@"exception"] = ex.name ?: @"unknown";
    }
    p213_flush();

    // Emit MIND_V2 structured tap records (append-only, clean-room local schema).
    NSMutableDictionary *rA = [baseRec mutableCopy];
    rA[@"arm"] = @{ @"stage": @"A_UC_H11ANEIn_shapes" };
    rA[@"sequence"] = seqA;
    rA[@"state"] = sumA;
    rA[@"verdict"] = @"negative-plain";
    rA[@"decode"] = @"Unarmed table-shape + zeroed-RAM programCreate/Instance reachability on 23F77; see kr codes per selector.";
    p213_write_jsonl(jsonlPath, rA);

    NSMutableDictionary *rB = [baseRec mutableCopy];
    rB[@"arm"] = @{ @"stage": @"B_aned_loadModel_cache" };
    rB[@"sequence"] = seqB;
    rB[@"state"] = sumB;
    rB[@"verdict"] = (sumB[@"load_ok"] && [sumB[@"load_ok"] boolValue]) ? @"receipt" : @"negative-plain";
    rB[@"decode"] = @"Baseline unmodified loadModel/compileModel path and aned cache attributes on 23F77.";
    p213_write_jsonl(jsonlPath, rB);

    p213_log("DONE hasKread=NO. Log p213_ane_load_log.txt");
    p213_flush();
    close(p213_log_fd); p213_log_fd = -1;

    return [NSString stringWithFormat:
            @"p213 23F77 done: t1 ctrlSel0=%@ sel3=%@ sel8=%@ focus3v0=%@ focus8v0=%@; t4 ctrlSel0=%@ focus3v0=%@; loadModel ok=%@ handle=0x%llx. hasKread=NO. Pull p213_ane_load_log.txt",
            sumA[@"ctrl_sel0_t1"] ?: @"-", sumA[@"tbl_sel_3_t1_kr"] ?: @"-", sumA[@"tbl_sel_8_t1_kr"] ?: @"-",
            sumA[@"focus_sel3_v0_t1"] ?: @"-", sumA[@"focus_sel8_v0_t1"] ?: @"-",
            sumA[@"ctrl_sel0_t4"] ?: @"-", sumA[@"focus_sel3_v0_t4"] ?: @"-",
            sumB[@"load_ok"] ?: @"-", (unsigned long long)[sumB[@"load_handle"] unsignedLongLongValue]];
}

@end
