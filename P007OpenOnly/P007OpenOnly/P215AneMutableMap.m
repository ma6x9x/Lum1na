//
//  P215AneMutableMap.m — p215: follow-up to p214 Door A (which succeeded compiling
//  and loading all four AFC-pushed *.mlmodel DIRECTORY packages on 23F77 with
//  compileModel ok=1, loadModel ok=1 and non-zero programHandle).
//
//  What p215 measures (unarmed, benign unmodified models ONLY, never evaluates):
//   1. Actual procedure count of loaded models via procedureInfoForProcedureIndex:
//      sweep (0..600 plus explicit probes at 127/128/129/255) and dumps procedure 0
//      and last info dictionaries to see per-procedure metadata fields.
//   2. Full modelAttributes + ANEFModelDescription contents (bounded strings).
//   3. Whether CompiledInputSourceFileName (aned tmp net.plist) and its sibling
//      compiled .hwx / model.hwx are readable from app sandbox. If a compiled
//      model.hwx is readable, copies it into Documents/p215_hwx/<tag>.hwx for
//      read-only offline analysis (initInfo version, section flags) and logs size.
//   4. Door B fixed types for _ANEInMemoryModelDescriptor: networkText as NSData,
//      weights as NSDictionary (@{}), optionsPlist as NSData (XML plist of @{}),
//      plus initWithNetworkText:...:isMILModel: fallback, then _ANEInMemoryModel
//      via inMemoryModelWithDescriptor: and loadModel with default / in-memory opts.
//
//  Gates: p215_noarm.txt kill switch and static once-latch run BEFORE O_TRUNC log.
//  SKU-gated to 23F77. One tap per force-quit. hasKread=NO always.
//

#import "P215AneMutableMap.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int p215_log_fd = -1;

static double p215_now_ms(void) {
    static mach_timebase_info_data_t tb;
    static dispatch_once_t onceTok;
    dispatch_once(&onceTok, ^{ mach_timebase_info(&tb); });
    return (double)mach_absolute_time() * (double)tb.numer / (double)tb.denom / 1000000.0;
}

static void p215_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void p215_log(const char *fmt, ...) {
    if (p215_log_fd < 0) return;
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    buf[n++] = '\n';
    ssize_t wr = write(p215_log_fd, buf, (size_t)n);
    (void)wr;
}

static void p215_flush(void) {
    if (p215_log_fd >= 0) fcntl(p215_log_fd, F_FULLFSYNC);
}

static void p215_write_jsonl(NSString *path, NSDictionary *obj) {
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

static NSString *p215_str_const(void *h, const char *sym, NSString *fallback) {
    if (!h || !sym) return fallback;
    void *slot = dlsym(h, sym);
    if (!slot) return fallback;
    id val = *(id __unsafe_unretained *)slot;
    if ([val isKindOfClass:[NSString class]]) return (NSString *)val;
    return fallback;
}

static NSString *p215_clean(NSString *s, NSUInteger maxLen) {
    if (!s) return @"nil";
    NSString *one = [[s stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                     stringByReplacingOccurrencesOfString:@"\r" withString:@" "];
    if (one.length > maxLen) return [[one substringToIndex:maxLen] stringByAppendingString:@"..."];
    return one;
}

static NSString *p215_err_brief(NSError *err) {
    if (!err) return @"nil";
    return [NSString stringWithFormat:@"%@ code=%ld %s", err.domain ?: @"?", (long)err.code,
            p215_clean(err.userInfo.description, 360).UTF8String];
}

static uint64_t p215_handle(id model) {
    if (!model) return 0;
    SEL ph = NSSelectorFromString(@"programHandle");
    return [model respondsToSelector:ph] ? ((uint64_t (*)(id, SEL))objc_msgSend)(model, ph) : 0;
}

static NSDictionary *p215_attrs(id model) {
    if (!model) return nil;
    SEL s = NSSelectorFromString(@"modelAttributes");
    id a = [model respondsToSelector:s] ? ((id (*)(id, SEL))objc_msgSend)(model, s) : nil;
    return [a isKindOfClass:[NSDictionary class]] ? (NSDictionary *)a : nil;
}

static void p215_unload_clean(id client, id model) {
    if (!client || !model) return;
    SEL ul = NSSelectorFromString(@"unloadModel:options:qos:error:");
    if (![client respondsToSelector:ul]) return;
    @try {
        NSError *uerr = nil;
        BOOL ok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, ul, model, @{}, 1, &uerr);
        p215_log("    unloadModel ok=%d err=(%s)", ok, p215_err_brief(uerr).UTF8String);
    } @catch (NSException *e) {
        p215_log("    unload exception %s", e.name.UTF8String);
    }
}

static id p215_proc_info(id model, NSUInteger idx) {
    SEL piSel = NSSelectorFromString(@"procedureInfoForProcedureIndex:");
    if (![model respondsToSelector:piSel]) return nil;
    @try {
        return ((id (*)(id, SEL, unsigned long))objc_msgSend)(model, piSel, (unsigned long)idx);
    } @catch (NSException *e) {
        return nil;
    }
}

static void p215_probe_file_readable(NSString *path, NSString *tag, NSString *docs, BOOL tryHwxCopy) {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (!path.length) return;
    NSError *rerr = nil;
    NSData *d = [NSData dataWithContentsOfFile:path options:0 error:&rerr];
    p215_log("    [read] %s path=%s readable=%d bytes=%lu err=%s",
             tag.UTF8String, path.UTF8String, d != nil, (unsigned long)d.length,
             rerr ? p215_err_brief(rerr).UTF8String : "nil");
    if (d && [path hasSuffix:@".plist"]) {
        id pl = [NSPropertyListSerialization propertyListWithData:d options:NSPropertyListImmutable format:nil error:nil];
        p215_log("    [read] plist class=%s brief=%s",
                 pl ? object_getClassName(pl) : "nil",
                 p215_clean([pl description], 700).UTF8String);
    }
    NSString *dir = [path stringByDeletingLastPathComponent];
    NSError *derr = nil;
    NSArray *list = [fm contentsOfDirectoryAtPath:dir error:&derr];
    p215_log("    [read] dir=%s listCount=%lu listErr=%s entries=%s",
             dir.UTF8String, (unsigned long)list.count,
             derr ? p215_err_brief(derr).UTF8String : "nil",
             p215_clean(list ? [list componentsJoinedByString:@","] : nil, 900).UTF8String);
    if (tryHwxCopy && list) {
        for (NSString *fn in list) {
            if (![fn.pathExtension.lowercaseString isEqualToString:@"hwx"]) continue;
            NSString *full = [dir stringByAppendingPathComponent:fn];
            NSData *hwx = [NSData dataWithContentsOfFile:full options:0 error:nil];
            if (hwx.length > 0) {
                NSString *outDir = [docs stringByAppendingPathComponent:@"p215_hwx"];
                [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
                NSString *cleanTag = [[tag componentsSeparatedByCharactersInSet:[NSCharacterSet alphanumericCharacterSet]] componentsJoinedByString:@""];
                NSString *dst = [outDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@_%@", cleanTag, fn]];
                BOOL wr = [hwx writeToFile:dst options:NSDataWritingAtomic error:nil];
                p215_log("    [read] COPIED hwx %s -> %s bytes=%lu writeOk=%d (first u32s: %08x %08x)",
                         full.UTF8String, dst.UTF8String, (unsigned long)hwx.length, wr,
                         hwx.length >= 4 ? *(const uint32_t *)hwx.bytes : 0,
                         hwx.length >= 8 ? *(const uint32_t *)((const uint8_t *)hwx.bytes + 4) : 0);
            } else {
                p215_log("    [read] hwx sibling %s present but read failed (bytes=%lu)", full.UTF8String, (unsigned long)hwx.length);
            }
        }
    }
}

static void p215_inspect_loaded_model(id model, NSString *fn, double deadlineMs) {
    NSDictionary *attrs = p215_attrs(model);
    if (attrs) {
        p215_log("    [loaded] modelAttributes=%s", p215_clean(attrs.description, 1600).UTF8String);
        id descObj = attrs[@"ANEFModelDescription"];
        p215_log("    [loaded] ANEFModelDescription class=%s isData=%d isDict=%d isStr=%d",
                 descObj ? object_getClassName(descObj) : "nil",
                 [descObj isKindOfClass:[NSData class]],
                 [descObj isKindOfClass:[NSDictionary class]],
                 [descObj isKindOfClass:[NSString class]]);
        if ([descObj isKindOfClass:[NSData class]]) {
            NSData *dd = (NSData *)descObj;
            id pl = [NSPropertyListSerialization propertyListWithData:dd options:NSPropertyListImmutable format:nil error:nil];
            if (pl) {
                p215_log("    [loaded] ANEFModelDescription as plist: %s", p215_clean([pl description], 1400).UTF8String);
            } else {
                NSString *s = [[NSString alloc] initWithData:dd encoding:NSUTF8StringEncoding];
                p215_log("    [loaded] ANEFModelDescription len=%lu utf8/str=%s",
                         (unsigned long)dd.length, p215_clean(s ?: [dd description], 1200).UTF8String);
            }
        } else if (descObj) {
            p215_log("    [loaded] ANEFModelDescription desc=%s", p215_clean([descObj description], 1400).UTF8String);
        }
    }

    // Procedure sweep (contiguous run + explicit high probes).
    int lastContig = -1;
    for (NSUInteger i = 0; i < 600; i++) {
        if (i % 32 == 0 && p215_now_ms() > deadlineMs) { p215_log("    proc sweep budget stop at %lu", (unsigned long)i); break; }
        id pi = p215_proc_info(model, i);
        if (pi) lastContig = (int)i; else break;
    }
    int n128 = p215_proc_info(model, 128) != nil;
    int n127 = p215_proc_info(model, 127) != nil;
    int n129 = p215_proc_info(model, 129) != nil;
    int n255 = p215_proc_info(model, 255) != nil;
    p215_log("    [proc] %s maxContiguousIdx=%d pi127=%d pi128=%d pi129=%d pi255=%d",
             fn.UTF8String, lastContig, n127, n128, n129, n255);
    id pi0 = p215_proc_info(model, 0);
    if (pi0) p215_log("    [proc] pi[0] class=%s = %s", object_getClassName(pi0), p215_clean([pi0 description], 1500).UTF8String);
    if (n128) {
        id pi128 = p215_proc_info(model, 128);
        p215_log("    [proc] pi[128] = %s", p215_clean([pi128 description], 1200).UTF8String);
    }
}

@implementation P215AneMutableMap

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([NSFileManager.defaultManager fileExistsAtPath:[docs stringByAppendingPathComponent:@"p215_noarm.txt"]]) {
        return @"p215 KILLED by Documents/p215_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p215_once = 0;
    if (s_p215_once) {
        return @"p215 already ran in this process — force-quit app before re-running (log NOT wiped). hasKread=NO";
    }
    s_p215_once = 1;

    NSString *lp = [docs stringByAppendingPathComponent:@"p215_mutable_map_log.txt"];
    p215_log_fd = open([lp UTF8String], O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (p215_log_fd < 0) return @"p215 log open failed";

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    p215_log("=== P215 ANE procedure/mutable map + fixed in-memory descriptor (unarmed, benign models only) ===");
    p215_log("IDENT device=%s os=%s hasKread=NO", machn, osv);

    NSMutableArray *records = [NSMutableArray array];
    if (strcmp(osv, "23F77") != 0) {
        p215_log("SKU gate: os=%s != 23F77 — skipped.", osv);
        close(p215_log_fd); p215_log_fd = -1;
        return [NSString stringWithFormat:@"p215 skipped: build %s != 23F77. hasKread=NO", osv];
    }

    double deadlineMs = p215_now_ms() + 110000.0;
    void *h = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    Class ModelCls = NSClassFromString(@"_ANEModel");
    Class ClientCls = NSClassFromString(@"_ANEClient");
    id client = (ClientCls && [ClientCls respondsToSelector:NSSelectorFromString(@"sharedConnection")])
        ? ((id (*)(id, SEL))objc_msgSend)(ClientCls, NSSelectorFromString(@"sharedConnection")) : nil;

    // List relevant _ANEClient methods for procedure/mutable/symbolic introspection doors.
    if (ClientCls) {
        unsigned int mc = 0;
        Method *ml = class_copyMethodList(ClientCls, &mc);
        NSMutableArray *names = [NSMutableArray array];
        for (unsigned int i = 0; i < mc; i++) {
            NSString *mn = NSStringFromSelector(method_getName(ml[i]));
            NSString *low = mn.lowercaseString;
            if ([low containsString:@"procedure"] || [low containsString:@"mutable"] || [low containsString:@"symbolic"] || [low containsString:@"initinfo"] || [low containsString:@"bufferinfo"]) {
                const char *enc = method_getTypeEncoding(ml[i]);
                [names addObject:[NSString stringWithFormat:@"%s(%s)", mn.UTF8String, enc ?: "?"]];
            }
        }
        free(ml);
        p215_log("[_ANEClient] relevant methods (%lu): %s", (unsigned long)names.count, p215_clean([names componentsJoinedByString:@" | "], 2400).UTF8String);
    }

    // DOOR A: compile+load packages in Documents/p214_inputs and introspect.
    NSString *inDir = [docs stringByAppendingPathComponent:@"p214_inputs"];
    NSArray *files = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:inDir error:nil] sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray *pkgs = [NSMutableArray array];
    for (NSString *f in files) if ([f hasSuffix:@".mlmodel"]) [pkgs addObject:f];

    for (NSString *fn in pkgs) {
        if (p215_now_ms() > deadlineMs) { p215_log("[DoorA] budget reached — stopping loop"); break; }
        p215_log("--- Pkg %s ---", fn.UTF8String);
        NSString *path = [inDir stringByAppendingPathComponent:fn];
        NSURL *url = [NSURL fileURLWithPath:path];
        id model = nil;
        @try {
            SEL mk = NSSelectorFromString(@"modelAtURL:key:");
            model = [ModelCls respondsToSelector:mk] ? ((id (*)(id, SEL, id, id))objc_msgSend)(ModelCls, mk, url, [@"p215-" stringByAppendingString:fn]) : nil;
        } @catch (NSException *e) {
            p215_log("  modelAtURL exception %s", e.name.UTF8String);
        }
        if (!model) { p215_log("  modelAtURL nil"); continue; }

        SEL compSel = NSSelectorFromString(@"compileModel:options:qos:error:");
        SEL loadSel = NSSelectorFromString(@"loadModel:options:qos:error:");
        NSError *ce = nil;
        BOOL cok = NO;
        @try {
            cok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, compSel, model, @{}, 1, &ce);
        } @catch (NSException *e) {
            p215_log("  compile exception %s", e.name.UTF8String);
        }
        NSDictionary *ca = p215_attrs(model);
        NSString *cin = [ca[@"CompiledInputSourceFileName"] isKindOfClass:[NSString class]] ? ca[@"CompiledInputSourceFileName"] : nil;
        p215_log("  compileModel ok=%d cin=%s err=(%s)", cok, (cin ?: @"nil").UTF8String, p215_err_brief(ce).UTF8String);
        if (cin) p215_probe_file_readable(cin, [fn stringByAppendingString:@"_postCompile"], docs, YES);

        NSError *le = nil;
        BOOL lok = NO;
        @try {
            lok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, loadSel, model, @{}, 1, &le);
        } @catch (NSException *e) {
            p215_log("  loadModel exception %s", e.name.UTF8String);
        }
        uint64_t handle = p215_handle(model);
        p215_log("  loadModel ok=%d handle=0x%llx err=(%s)", lok, (unsigned long long)handle, p215_err_brief(le).UTF8String);
        [records addObject:@{ @"step": [NSString stringWithFormat:@"%@_load", fn], @"ok": @(lok), @"handle": [NSString stringWithFormat:@"0x%llx", (unsigned long long)handle] }];
        if (lok || handle) {
            p215_inspect_loaded_model(model, fn, deadlineMs);
            p215_unload_clean(client, model);
        }
        // Post-load cin read (may differ or be cleaned up).
        if (cin) p215_probe_file_readable(cin, [fn stringByAppendingString:@"_postLoad"], docs, NO);
        p215_flush();
    }

    // DOOR B fixed types: NSData networkText, NSDictionary weights, NSData optionsPlist.
    Class DescCls = NSClassFromString(@"_ANEInMemoryModelDescriptor");
    Class InMemCls = NSClassFromString(@"_ANEInMemoryModel");
    p215_log("[DoorB] DescCls=%p InMemCls=%p", (__bridge void *)DescCls, (__bridge void *)InMemCls);
    NSString *netFile = [inDir stringByAppendingPathComponent:@"0_pkg_simple.mlmodel/model.espresso.net"];
    NSData *netData = [NSData dataWithContentsOfFile:netFile options:0 error:nil];
    if (!netData) {
        NSString *ntPath = [docs stringByAppendingPathComponent:@"network.txt"];
        NSString *nt = [NSString stringWithContentsOfFile:ntPath encoding:NSUTF8StringEncoding error:nil];
        netData = [nt dataUsingEncoding:NSUTF8StringEncoding];
    }
    NSData *optData = [NSPropertyListSerialization dataWithPropertyList:@{} format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    p215_log("[DoorB] netData=%lu bytes optData=%lu bytes", (unsigned long)netData.length, (unsigned long)optData.length);

    if (DescCls && netData) {
        id desc = nil;
        SEL mk1 = NSSelectorFromString(@"modelWithNetworkDescription:weights:optionsPlist:");
        @try {
            desc = [DescCls respondsToSelector:mk1] ? ((id (*)(id, SEL, id, id, id))objc_msgSend)(DescCls, mk1, netData, @{}, optData ?: (id)@"") : nil;
        } @catch (NSException *e) {
            p215_log("[DoorB] modelWithNetworkDescription(NSData) exception %s: %s", e.name.UTF8String, p215_clean(e.reason, 240).UTF8String);
        }
        p215_log("[DoorB] v1 desc=%p class=%s", (__bridge void *)desc, desc ? object_getClassName(desc) : "nil");

        if (!desc) {
            SEL initSel = NSSelectorFromString(@"initWithNetworkText:weights:optionsPlist:isMILModel:");
            @try {
                desc = ((id (*)(id, SEL, id, id, id, BOOL))objc_msgSend)([DescCls alloc], initSel, netData, @{}, optData, NO);
            } @catch (NSException *e) {
                p215_log("[DoorB] initWithNetworkText exception %s: %s", e.name.UTF8String, p215_clean(e.reason, 240).UTF8String);
            }
            p215_log("[DoorB] v2 init desc=%p class=%s", (__bridge void *)desc, desc ? object_getClassName(desc) : "nil");
        }

        if (desc && InMemCls) {
            id inMem = nil;
            SEL mkIn = NSSelectorFromString(@"inMemoryModelWithDescriptor:");
            @try {
                inMem = [InMemCls respondsToSelector:mkIn] ? ((id (*)(id, SEL, id))objc_msgSend)(InMemCls, mkIn, desc) : nil;
            } @catch (NSException *e) {
                p215_log("[DoorB] inMemoryModelWithDescriptor exception %s: %s", e.name.UTF8String, p215_clean(e.reason, 240).UTF8String);
            }
            p215_log("[DoorB] inMem=%p class=%s", (__bridge void *)inMem, inMem ? object_getClassName(inMem) : "nil");
            if (!inMem) {
                @try {
                    SEL initTypo = NSSelectorFromString(@"initWithDesctiptor:");
                    if ([InMemCls instancesRespondToSelector:initTypo]) {
                        inMem = ((id (*)(id, SEL, id))objc_msgSend)([InMemCls alloc], initTypo, desc);
                    }
                } @catch (NSException *e) {
                    p215_log("[DoorB] initWithDesctiptor exception %s", e.name.UTF8String);
                }
                p215_log("[DoorB] inMem (via initWithDesctiptor) = %p", (__bridge void *)inMem);
            }

            if (inMem) {
                id murl = [inMem respondsToSelector:NSSelectorFromString(@"modelURL")] ? ((id (*)(id, SEL))objc_msgSend)(inMem, NSSelectorFromString(@"modelURL")) : nil;
                id mObj = nil;
                @try { mObj = [inMem respondsToSelector:NSSelectorFromString(@"model")] ? ((id (*)(id, SEL))objc_msgSend)(inMem, NSSelectorFromString(@"model")) : nil; } @catch (__unused NSException *e) { mObj = nil; }
                p215_log("[DoorB] inMem modelURL=%s [inMem model] class=%s ptr=%p",
                         murl ? p215_clean([murl description], 200).UTF8String : "nil",
                         mObj ? object_getClassName(mObj) : "nil", (__bridge void *)mObj);

                NSString *kIsInMem = p215_str_const(h, "kANEFIsInMemoryModelTypeKey", @"kANEFIsInMemoryModelTypeKey");
                NSString *kInMemCached = p215_str_const(h, "kANEFInMemoryModelIsCachedKey", @"kANEFInMemoryModelIsCachedKey");
                NSString *mpath = [murl isKindOfClass:[NSURL class]] ? [(NSURL *)murl path] : nil;
                NSString *mPathVal = mpath ?: NSTemporaryDirectory();
                NSArray *optVariants = @[
                    @{},
                    @{ kIsInMem: mPathVal },
                    @{ kIsInMem: mPathVal, kInMemCached: @YES },
                ];
                id targets[2] = { inMem, mObj };
                for (int ti = 0; ti < 2; ti++) {
                    id tgt = targets[ti];
                    if (!tgt) continue;
                    for (NSUInteger oi = 0; oi < optVariants.count && p215_now_ms() < deadlineMs; oi++) {
                        NSDictionary *opts = optVariants[oi];
                        SEL compSel = NSSelectorFromString(@"compileModel:options:qos:error:");
                        SEL loadSel = NSSelectorFromString(@"loadModel:options:qos:error:");
                        NSError *ce = nil, *le = nil;
                        BOOL cok = NO, lok = NO;
                        @try { cok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, compSel, tgt, opts, 1, &ce); }
                        @catch (NSException *e) { p215_log("[DoorB] compile t%d o%lu ex %s", ti, (unsigned long)oi, e.name.UTF8String); }
                        p215_log("[DoorB] tgt=%d o%lu compile ok=%d handle=0x%llx err=(%s)", ti, (unsigned long)oi, cok, (unsigned long long)p215_handle(tgt), p215_err_brief(ce).UTF8String);
                        @try { lok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, loadSel, tgt, opts, 1, &le); }
                        @catch (NSException *e) { p215_log("[DoorB] load t%d o%lu ex %s", ti, (unsigned long)oi, e.name.UTF8String); }
                        uint64_t hh = p215_handle(tgt);
                        p215_log("[DoorB] tgt=%d o%lu load ok=%d handle=0x%llx err=(%s)", ti, (unsigned long)oi, lok, (unsigned long long)hh, p215_err_brief(le).UTF8String);
                        [records addObject:@{ @"step": [NSString stringWithFormat:@"doorB_t%d_o%lu_load", ti, (unsigned long)oi], @"ok": @(lok), @"handle": [NSString stringWithFormat:@"0x%llx", (unsigned long long)hh] }];
                        if (lok || hh) {
                            p215_unload_clean(client, tgt);
                            goto doorBDone; // one proven load config is enough in unarmed probe
                        }
                    }
                }
            }
        }
    }

doorBDone:
    p215_log("DONE hasKread=NO. Log p215_mutable_map_log.txt");
    close(p215_log_fd); p215_log_fd = -1;

    NSString *jp = [docs stringByAppendingPathComponent:@"lumina_mind/tap_records_p215.jsonl"];
    NSDictionary *rec = @{
        @"probe": @"p215", @"sku": @"iPhone13,2/23F77", @"hasKread": @NO,
        @"results": records,
        @"decode": @"Measures procedure counts + ANEFModelDescription on Door A compiled packages, tests app readability of aned tmp net.plist and model.hwx (copies readable hwx to Documents/p215_hwx), and tests _ANEInMemoryModelDescriptor with corrected NSData/NSDictionary/NSData types."
    };
    p215_write_jsonl(jp, rec);
    return @"p215 done (unarmed, hasKread=NO). Log p215_mutable_map_log.txt";
}

@end
