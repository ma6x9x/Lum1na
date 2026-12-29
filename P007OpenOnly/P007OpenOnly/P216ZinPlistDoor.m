//
//  P216ZinPlistDoor.m — p216: AFC-overridable Zin IR net.plist door probe via
//  _ANEInMemoryModel (Door B with exact decoded recipe from 23F77 AppleNeuralEngine):
//    desc = [_ANEInMemoryModelDescriptor modelWithNetworkDescription:netData
//              weights:weightsDict optionsPlist:optData]
//      - networkText -> saved as net.plist (kANEFModelType = kANEFModelANECIR)
//      - optionsPlist -> saved as compiler_options.plist (kANEFCompilerOptionsFilenameKey)
//      - weights = { outerKey: { "<filename>": NSData } } -> each inner first key
//        written as <localModelPath>/<filename>
//    inMem = [_ANEInMemoryModel inMemoryModelWithDescriptor:desc]
//    [inMem compileWithQoS:1 options:copts error:&ce]
//    [inMem loadWithQoS:1 options:lopts error:&le]
//    [inMem unloadWithQoS:1 error:&ue] (clean unload always)
//
//  SAFETY: unarmed format/door finder. Candidate specs live in AFC-overridable
//  Documents/p216_specs/<case>/ (net.plist, optional opts.plist, compile_opts.plist,
//  load_opts.plist, and weight files under w/). Only benign small unmodified graphs
//  should be staged while unarmed. Never evaluates requests. Cleans up loaded models.
//  Kill switch p216_noarm.txt and once-latch BEFORE O_TRUNC log. SKU gate 23F77.
//  hasKread=NO always.
//

#import "P216ZinPlistDoor.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int p216_log_fd = -1;
static pthread_mutex_t p216_log_mu = PTHREAD_MUTEX_INITIALIZER;

static double p216_now_ms(void) {
    static mach_timebase_info_data_t tb;
    static dispatch_once_t onceTok;
    dispatch_once(&onceTok, ^{ mach_timebase_info(&tb); });
    return (double)mach_absolute_time() * (double)tb.numer / (double)tb.denom / 1000000.0;
}

static void p216_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void p216_log(const char *fmt, ...) {
    char buf[4600];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    buf[n++] = '\n';
    pthread_mutex_lock(&p216_log_mu);
    if (p216_log_fd >= 0) {
        ssize_t wr = write(p216_log_fd, buf, (size_t)n);
        (void)wr;
        fcntl(p216_log_fd, F_FULLFSYNC);
    }
    pthread_mutex_unlock(&p216_log_mu);
}

static void p216_flush(void) {
    pthread_mutex_lock(&p216_log_mu);
    if (p216_log_fd >= 0) fcntl(p216_log_fd, F_FULLFSYNC);
    pthread_mutex_unlock(&p216_log_mu);
}

static void p216_close_log(void) {
    pthread_mutex_lock(&p216_log_mu);
    if (p216_log_fd >= 0) {
        close(p216_log_fd);
        p216_log_fd = -1;
    }
    pthread_mutex_unlock(&p216_log_mu);
}

static void p216_write_jsonl(NSString *path, NSDictionary *obj) {
    if (![NSJSONSerialization isValidJSONObject:obj]) return;
    NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:nil];
    if (!d) return;
    NSMutableData *line = [d mutableCopy];
    [line appendBytes:"\n" length:1];
    [NSFileManager.defaultManager createDirectoryAtPath:[path stringByDeletingLastPathComponent]
                            withIntermediateDirectories:YES attributes:nil error:nil];
    int fd = open(path.UTF8String, O_CREAT | O_APPEND | O_WRONLY, 0644);
    if (fd < 0) return;
    const uint8_t *p = (const uint8_t *)line.bytes;
    NSUInteger left = line.length;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) break;
        p += w; left -= (NSUInteger)w;
    }
    fcntl(fd, F_FULLFSYNC);
    close(fd);
}

static NSString *p216_clean(NSString *s, NSUInteger maxLen) {
    if (!s) return @"nil";
    NSString *one = [[s stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                     stringByReplacingOccurrencesOfString:@"\r" withString:@" "];
    if (one.length > maxLen) return [[one substringToIndex:maxLen] stringByAppendingString:@"..."];
    return one;
}

static NSString *p216_err_full(NSError *err) {
    if (!err) return @"nil";
    return [NSString stringWithFormat:@"%@ code=%ld desc=%s userInfo=%s",
            err.domain ?: @"?", (long)err.code,
            p216_clean(err.localizedDescription, 500).UTF8String,
            p216_clean(err.userInfo.description, 1500).UTF8String];
}

static id p216_msg0(id obj, const char *selName) {
    if (!obj) return nil;
    SEL s = NSSelectorFromString(@(selName));
    return [obj respondsToSelector:s] ? ((id (*)(id, SEL))objc_msgSend)(obj, s) : nil;
}

static void p216_log_local_dir(id inMem, NSString *caseName, NSString *docs, NSString *phase) {
    NSString *lp = [p216_msg0(inMem, "localModelPath") isKindOfClass:[NSString class]] ? p216_msg0(inMem, "localModelPath") : nil;
    if (!lp) { p216_log("    [localDir] %s nil localModelPath", phase.UTF8String); return; }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *ents = [fm contentsOfDirectoryAtPath:lp error:nil];
    NSMutableArray *descs = [NSMutableArray array];
    for (NSString *e in ents ?: @[]) {
        NSNumber *sz = nil;
        NSDictionary *at = [fm attributesOfItemAtPath:[lp stringByAppendingPathComponent:e] error:nil];
        sz = at[NSFileSize];
        [descs addObject:[NSString stringWithFormat:@"%@(%@)", e, sz ?: @0]];
        if ([e.pathExtension.lowercaseString isEqualToString:@"hwx"]) {
            NSData *hd = [NSData dataWithContentsOfFile:[lp stringByAppendingPathComponent:e] options:0 error:nil];
            if (hd.length > 0) {
                NSString *outD = [docs stringByAppendingPathComponent:@"p216_hwx"];
                [fm createDirectoryAtPath:outD withIntermediateDirectories:YES attributes:nil error:nil];
                NSString *outP = [outD stringByAppendingPathComponent:[NSString stringWithFormat:@"%@_%@_%@", caseName, phase, e]];
                [hd writeToFile:outP options:NSDataWritingAtomic error:nil];
                p216_log("    [localDir] COPIED hwx to %s", outP.UTF8String);
            }
        }
    }
    p216_log("    [localDir] %s path=%s count=%lu entries=%s", phase.UTF8String, lp.UTF8String, (unsigned long)ents.count,
             p216_clean([descs componentsJoinedByString:@","], 600).UTF8String);
}

@implementation P216ZinPlistDoor

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([NSFileManager.defaultManager fileExistsAtPath:[docs stringByAppendingPathComponent:@"p216_noarm.txt"]]) {
        return @"p216 KILLED by Documents/p216_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p216_once = 0;
    if (s_p216_once) {
        return @"p216 already ran in this process — force-quit app before re-running (log NOT wiped). hasKread=NO";
    }
    s_p216_once = 1;

    NSString *lp = [docs stringByAppendingPathComponent:@"p216_zin_door_log.txt"];
    p216_log_fd = open([lp UTF8String], O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (p216_log_fd < 0) return @"p216 log open failed";

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    p216_log("=== P216 Zin IR net.plist _ANEInMemoryModel door probe (unarmed, small benign specs) ===");
    p216_log("IDENT device=%s os=%s hasKread=NO", machn, osv);

    if (strcmp(osv, "23F77") != 0) {
        p216_log("SKU gate: os=%s != 23F77 — skipped.", osv);
        close(p216_log_fd); p216_log_fd = -1;
        return [NSString stringWithFormat:@"p216 skipped: build %s != 23F77. hasKread=NO", osv];
    }

    double deadlineMs = p216_now_ms() + 112000.0;
    dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    Class DescCls = NSClassFromString(@"_ANEInMemoryModelDescriptor");
    Class InMemCls = NSClassFromString(@"_ANEInMemoryModel");

    NSString *specRoot = [docs stringByAppendingPathComponent:@"p216_specs"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *allEnts = [[fm contentsOfDirectoryAtPath:specRoot error:nil] sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray *cases = [NSMutableArray array];
    for (NSString *e in allEnts) {
        BOOL isDir = NO;
        if ([fm fileExistsAtPath:[specRoot stringByAppendingPathComponent:e] isDirectory:&isDir] && isDir) {
            if ([fm fileExistsAtPath:[[specRoot stringByAppendingPathComponent:e] stringByAppendingPathComponent:@"net.plist"]]) {
                [cases addObject:e];
            }
        }
    }
    p216_log("spec cases in p216_specs (%lu): %s", (unsigned long)cases.count, [[cases componentsJoinedByString:@", "] UTF8String]);

    NSMutableArray *records = [NSMutableArray array];
    int compileOkN = 0, loadOkN = 0;
    NSData *defaultOptData = [NSPropertyListSerialization dataWithPropertyList:@{} format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];

    for (NSString *cn in cases) {
        if (p216_now_ms() > deadlineMs) { p216_log("budget reached — stopping case loop"); break; }
        NSString *cdir = [specRoot stringByAppendingPathComponent:cn];
        NSData *netData = [NSData dataWithContentsOfFile:[cdir stringByAppendingPathComponent:@"net.plist"] options:0 error:nil];
        NSData *optData = [NSData dataWithContentsOfFile:[cdir stringByAppendingPathComponent:@"opts.plist"] options:0 error:nil] ?: defaultOptData;
        NSData *cOptRaw = [NSData dataWithContentsOfFile:[cdir stringByAppendingPathComponent:@"compile_opts.plist"] options:0 error:nil];
        NSDictionary *compileOpts = cOptRaw ? [NSPropertyListSerialization propertyListWithData:cOptRaw options:NSPropertyListImmutable format:nil error:nil] : nil;
        if (![compileOpts isKindOfClass:[NSDictionary class]]) compileOpts = @{};
        NSData *lOptRaw = [NSData dataWithContentsOfFile:[cdir stringByAppendingPathComponent:@"load_opts.plist"] options:0 error:nil];
        NSDictionary *loadOpts = lOptRaw ? [NSPropertyListSerialization propertyListWithData:lOptRaw options:NSPropertyListImmutable format:nil error:nil] : nil;
        if (![loadOpts isKindOfClass:[NSDictionary class]]) loadOpts = @{};

        NSMutableDictionary *weightsDict = [NSMutableDictionary dictionary];
        NSString *wDir = [cdir stringByAppendingPathComponent:@"w"];
        NSArray *wFiles = [[fm contentsOfDirectoryAtPath:wDir error:nil] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *wf in wFiles ?: @[]) {
            NSData *wd = [NSData dataWithContentsOfFile:[wDir stringByAppendingPathComponent:wf] options:0 error:nil];
            if (wd) weightsDict[wf] = @{ wf: wd };
        }

        p216_log("--- Case %s (net=%luB opt=%luB weightsFiles=%lu) ---", cn.UTF8String, (unsigned long)netData.length, (unsigned long)optData.length, (unsigned long)weightsDict.count);

        // Run each case on a concurrent worker with hard timeouts so a wedged ANECompilerService
        // (or launchd respawn throttle after repeated crashes) can never block all later cases.
        __block NSMutableDictionary *res = [@{ @"case": cn, @"compileOk": @NO, @"loadOk": @NO } mutableCopy];
        __block NSString *resCErr = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            id desc = nil, inMem = nil;
            @try {
                SEL mkD = NSSelectorFromString(@"modelWithNetworkDescription:weights:optionsPlist:");
                desc = ((id (*)(id, SEL, id, id, id))objc_msgSend)(DescCls, mkD, netData, weightsDict, optData);
                SEL mkI = NSSelectorFromString(@"inMemoryModelWithDescriptor:");
                inMem = desc ? ((id (*)(id, SEL, id))objc_msgSend)(InMemCls, mkI, desc) : nil;
            } @catch (NSException *e) {
                p216_log("  descriptor/inMem exception %s: %s", e.name.UTF8String, p216_clean(e.reason, 200).UTF8String);
            }
            if (!inMem) {
                p216_log("  desc=%p inMem=nil — skipping", (__bridge void *)desc);
                res[@"note"] = @"nil inMem/desc";
                dispatch_semaphore_signal(sem);
                return;
            }

            SEL cSel = NSSelectorFromString(@"compileWithQoS:options:error:");
            SEL lSel = NSSelectorFromString(@"loadWithQoS:options:error:");
            SEL uSel = NSSelectorFromString(@"unloadWithQoS:error:");

            NSError *ce = nil;
            BOOL cok = NO;
            double ct0 = p216_now_ms();
            p216_log("  compile start");
            @try {
                cok = ((BOOL (*)(id, SEL, unsigned long, id, NSError **))objc_msgSend)(inMem, cSel, 1, compileOpts, &ce);
            } @catch (NSException *e) {
                p216_log("  compileWithQoS exception %s: %s", e.name.UTF8String, p216_clean(e.reason, 200).UTF8String);
            }
            double cdt = p216_now_ms() - ct0;
            BOOL compExists = [inMem respondsToSelector:NSSelectorFromString(@"compiledModelExists")]
                ? ((BOOL (*)(id, SEL))objc_msgSend)(inMem, NSSelectorFromString(@"compiledModelExists")) : NO;
            id mdl = p216_msg0(inMem, "model");
            NSDictionary *mAttrs = [p216_msg0(mdl, "modelAttributes") isKindOfClass:[NSDictionary class]] ? p216_msg0(mdl, "modelAttributes") : nil;
            id errList = mAttrs[@"ErrorList"];
            p216_log("  compileWithQoS ok=%d (%.0fms) compiledExists=%d handle=0x%llx err=(%s)",
                     cok, cdt, compExists, (unsigned long long)((uint64_t (*)(id, SEL))objc_msgSend)(inMem, NSSelectorFromString(@"programHandle")),
                     p216_err_full(ce).UTF8String);
            p216_log("  modelAttributes keys=%s ErrorList=%s", [[mAttrs.allKeys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","].UTF8String,
                     p216_clean([errList description], 2200).UTF8String);
            p216_log_local_dir(inMem, cn, docs, @"postCompile");

            BOOL lok = NO;
            uint64_t hh = 0;
            int procCount = -1;
            if (cok || compExists) {
                NSError *le = nil;
                double lt0 = p216_now_ms();
                @try {
                    lok = ((BOOL (*)(id, SEL, unsigned long, id, NSError **))objc_msgSend)(inMem, lSel, 1, loadOpts, &le);
                } @catch (NSException *e) {
                    p216_log("  loadWithQoS exception %s: %s", e.name.UTF8String, p216_clean(e.reason, 200).UTF8String);
                }
                double ldt = p216_now_ms() - lt0;
                hh = ((uint64_t (*)(id, SEL))objc_msgSend)(inMem, NSSelectorFromString(@"programHandle"));
                NSDictionary *la = [p216_msg0(inMem, "modelAttributes") isKindOfClass:[NSDictionary class]] ? p216_msg0(inMem, "modelAttributes") : nil;
                NSDictionary *anef = [la[@"ANEFModelDescription"] isKindOfClass:[NSDictionary class]] ? la[@"ANEFModelDescription"] : nil;
                NSArray *procs = [anef[@"ANEFModelProcedures"] isKindOfClass:[NSArray class]] ? anef[@"ANEFModelProcedures"] : nil;
                if (procs) procCount = (int)procs.count;
                id mapKeys = anef[@"kANEFModelProcedureNameToIDMapKey"];
                p216_log("  loadWithQoS ok=%d (%.0fms) handle=0x%llx procCount=%d procMap=%s err=(%s)",
                         lok, ldt, (unsigned long long)hh, procCount, p216_clean([mapKeys description], 700).UTF8String, p216_err_full(le).UTF8String);
                p216_log_local_dir(inMem, cn, docs, @"postLoad");

                // Unload cleanly — never leave handles open.
                @try {
                    NSError *ue = nil;
                    BOOL uok = ((BOOL (*)(id, SEL, unsigned long, NSError **))objc_msgSend)(inMem, uSel, 1, &ue);
                    p216_log("  unloadWithQoS ok=%d err=(%s)", uok, p216_err_full(ue).UTF8String);
                } @catch (NSException *e) {
                    p216_log("  unloadWithQoS exception %s", e.name.UTF8String);
                }
            } else {
                p216_log("  loadWithQoS skipped (compile failed and no compiled cache)");
            }

            res[@"compileOk"] = @(cok);
            res[@"loadOk"] = @(lok);
            res[@"handle"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)hh];
            res[@"procCount"] = @(procCount);
            res[@"compileErr"] = p216_clean(p216_err_full(ce), 900);
            res[@"compileMs"] = @((int)cdt);
            dispatch_semaphore_signal(sem);
        });

        // Outer per-case timeout: compile+load+unload normally takes <5s; 25s cap catches wedged service.
        long wres = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25.0 * NSEC_PER_SEC)));
        if (wres == 0) {
            BOOL cok = [res[@"compileOk"] boolValue];
            BOOL lok = [res[@"loadOk"] boolValue];
            if (cok) compileOkN++;
            if (lok) loadOkN++;
            resCErr = res[@"compileErr"];
            [records addObject:res];
        } else {
            p216_log("  [TIMEOUT] case exceeded 25000ms — abandoning worker, continuing to next case");
            [records addObject:@{ @"case": cn, @"compileOk": @NO, @"loadOk": @NO, @"note": @"outer 25s timeout" }];
        }
        p216_flush();
        // Cooldown so repeated ANECompilerService crashes don't trip launchd respawn penalty box.
        usleep((useconds_t)((resCErr.length || wres != 0) ? 3.0 : 0.5) * 1000000.0);
    }

    p216_log("DONE hasKread=NO compileOkCases=%d loadOkCases=%d total=%lu. Log p216_zin_door_log.txt", compileOkN, loadOkN, (unsigned long)cases.count);
    p216_close_log();

    NSString *jp = [docs stringByAppendingPathComponent:@"lumina_mind/tap_records_p216.jsonl"];
    p216_write_jsonl(jp, @{
        @"probe": @"p216", @"sku": @"iPhone13,2/23F77", @"hasKread": @NO,
        @"compileOkCases": @(compileOkN), @"loadOkCases": @(loadOkN), @"cases": records,
        @"decode": @"AFC-overridable Zin IR net.plist + compiler_options.plist + weight file candidates compiled/loaded/unloaded via _ANEInMemoryModel Door B on 23F77; logs Zin ErrorList, procedure count and procID map."
    });
    return [NSString stringWithFormat:@"p216 done: %d/%lu compile ok, %d load ok (unarmed, hasKread=NO). Log p216_zin_door_log.txt",
            compileOkN, (unsigned long)cases.count, loadOkN];
}

@end
