//
//  P214AneInMemModel.m — p214: find a trusted model delivery door for custom
//  graphs on 23F77 (clean-room, unarmed, loads only benign unmodified models).
//
//  Motivation: 23F77 load-time initMutableKernelSections (0xfffffff0086fdcbc)
//  has a fixed-in-26.7.2 OOB store (0xb48-stride u32 write into ANEProgramCreateArgsOutput
//  of size 0xac738 when procid >= 128; 23F77 rejects only procid == -1).
//  Patched unsigned .hwx on disk fails aneVnodeTrustVerification (0xe00002e2) or
//  AneMachoSignatureCheck CMS check (0xe00002e2). So custom models must be
//  compiled/loaded through a door aned trusts — either .mlmodel compiled on
//  device via compileModel, or _ANEInMemoryModel / _ANEInMemoryModelDescriptor.
//
//  SAFETY: loads ONLY benign test models (tiny_relu, chain_150ip — a plain CoreML
//  chain with NO mutable weights / mutable kernel sections — and bundled
//  simple_1in1out network description). Never evaluates requests, never calls
//  loadModelNewInstance, never loads a patched HWX. Unloads every loaded model.
//  Kill switch p214_noarm.txt and once-latch checked BEFORE O_TRUNC log open.
//  SKU-gated to 23F77. hasKread=NO always.
//
//  Model variants in Documents/p214_inputs/ are AFC-overridable without rebuild.
//

#import "P214AneInMemModel.h"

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

static int p214_log_fd = -1;

static double p214_now_ms(void) {
    static mach_timebase_info_data_t tb;
    static dispatch_once_t onceTok;
    dispatch_once(&onceTok, ^{ mach_timebase_info(&tb); });
    return (double)mach_absolute_time() * (double)tb.numer / (double)tb.denom / 1000000.0;
}

static void p214_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void p214_log(const char *fmt, ...) {
    if (p214_log_fd < 0) return;
    char buf[2400];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    buf[n++] = '\n';
    ssize_t wr = write(p214_log_fd, buf, (size_t)n);
    (void)wr;
}

static void p214_flush(void) {
    if (p214_log_fd >= 0) fcntl(p214_log_fd, F_FULLFSYNC);
}

static void p214_write_jsonl(NSString *path, NSDictionary *obj) {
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

static NSString *p214_str_const(void *h, const char *sym, NSString *fallback) {
    if (!h || !sym) return fallback;
    void *slot = dlsym(h, sym);
    if (!slot) return fallback;
    id val = *(id __unsafe_unretained *)slot;
    if ([val isKindOfClass:[NSString class]]) return (NSString *)val;
    return fallback;
}

static NSString *p214_err_brief(NSError *err) {
    if (!err) return @"nil";
    NSString *ui = [err.userInfo description];
    if (ui.length > 420) ui = [[ui substringToIndex:420] stringByAppendingString:@"..."];
    ui = [ui stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
    return [NSString stringWithFormat:@"%@ code=%ld %s", err.domain ?: @"?", (long)err.code, ui.UTF8String];
}

static uint64_t p214_handle(id model) {
    if (!model) return 0;
    SEL ph = NSSelectorFromString(@"programHandle");
    return [model respondsToSelector:ph] ? ((uint64_t (*)(id, SEL))objc_msgSend)(model, ph) : 0;
}

static NSDictionary *p214_attrs(id model) {
    if (!model) return nil;
    SEL s = NSSelectorFromString(@"modelAttributes");
    return [model respondsToSelector:s] ? ((NSDictionary *(*)(id, SEL))objc_msgSend)(model, s) : nil;
}

static NSString *p214_attrs_brief(id model) {
    NSDictionary *a = p214_attrs(model);
    if (!a) return @"attrs=nil";
    NSMutableArray *keys = [NSMutableArray arrayWithArray:a.allKeys];
    [keys sortUsingSelector:@selector(compare:)];
    NSString *cin = a[@"CompiledInputSourceFileName"] ?: @"";
    // Try procedureInfoForProcedureIndex:0 to see how many procedures exist (probe 0 and 128)
    id pi0 = nil;
    SEL piSel = NSSelectorFromString(@"procedureInfoForProcedureIndex:");
    if ([model respondsToSelector:piSel]) {
        @try {
            pi0 = ((id (*)(id, SEL, unsigned long))objc_msgSend)(model, piSel, (unsigned long)0);
        } @catch (__unused NSException *e) { pi0 = nil; }
    }
    return [NSString stringWithFormat:@"keys=%@ dram=%@ cin=%@ pi0=%@", [keys componentsJoinedByString:@","], a[@"ModelMaxDramUsage"] ?: @"?", cin, pi0 ? @"non-nil" : @"nil"];
}

static void p214_unload_clean(id client, id model) {
    if (!client || !model) return;
    SEL ul = NSSelectorFromString(@"unloadModel:options:qos:error:");
    if (![client respondsToSelector:ul]) return;
    @try {
        NSError *uerr = nil;
        BOOL ok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, ul, model, @{}, 1, &uerr);
        p214_log("    unloadModel ok=%d", ok);
    } @catch (NSException *e) {
        p214_log("    unload exception %s", e.name.UTF8String);
    }
}

static void p214_try_compile_and_load(id client, id model, NSDictionary *opts, const char *tag,
                                      double deadlineMs, NSMutableArray *seqOut) {
    if (!client || !model) return;
    if (p214_now_ms() > deadlineMs) { p214_log("    [%s] budget stop before compile", tag); return; }
    SEL compSel = NSSelectorFromString(@"compileModel:options:qos:error:");
    if ([client respondsToSelector:compSel]) {
        NSError *ce = nil;
        BOOL cok = NO;
        @try {
            cok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, compSel, model, opts, 1, &ce);
        } @catch (NSException *e) {
            p214_log("    [%s] compileModel EXCEPTION %s: %s", tag, e.name.UTF8String, (e.reason ?: @"").UTF8String);
            [seqOut addObject:@{ @"step": [NSString stringWithFormat:@"%s_compile", tag], @"kr": @"exception", @"note": e.name ?: @"ex" }];
            return;
        }
        p214_log("    [%s] compileModel ok=%d handle=0x%llx err=(%s) %s", tag, cok, (unsigned long long)p214_handle(model), p214_err_brief(ce).UTF8String, p214_attrs_brief(model).UTF8String);
        [seqOut addObject:@{ @"step": [NSString stringWithFormat:@"%s_compile", tag], @"kr": [NSString stringWithFormat:@"%ld", (long)ce.code], @"ok": @(cok) }];
        p214_flush();
        if (p214_handle(model)) p214_unload_clean(client, model);
    }

    if (p214_now_ms() > deadlineMs) { p214_log("    [%s] budget stop before loadModel", tag); return; }
    SEL loadSel = NSSelectorFromString(@"loadModel:options:qos:error:");
    if ([client respondsToSelector:loadSel]) {
        NSError *le = nil;
        BOOL lok = NO;
        @try {
            lok = ((BOOL (*)(id, SEL, id, id, unsigned long, NSError **))objc_msgSend)(client, loadSel, model, opts, 1, &le);
        } @catch (NSException *e) {
            p214_log("    [%s] loadModel EXCEPTION %s: %s", tag, e.name.UTF8String, (e.reason ?: @"").UTF8String);
            [seqOut addObject:@{ @"step": [NSString stringWithFormat:@"%s_load", tag], @"kr": @"exception", @"note": e.name ?: @"ex" }];
            return;
        }
        uint64_t h = p214_handle(model);
        p214_log("    [%s] loadModel ok=%d handle=0x%llx err=(%s) %s", tag, lok, (unsigned long long)h, p214_err_brief(le).UTF8String, p214_attrs_brief(model).UTF8String);
        [seqOut addObject:@{ @"step": [NSString stringWithFormat:@"%s_load", tag], @"kr": [NSString stringWithFormat:@"%ld", (long)le.code], @"ok": @(lok), @"handle": [NSString stringWithFormat:@"0x%llx", (unsigned long long)h] }];
        p214_flush();
        if (lok || h) p214_unload_clean(client, model);
    }
}

@implementation P214AneInMemModel

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([NSFileManager.defaultManager fileExistsAtPath:[docs stringByAppendingPathComponent:@"p214_noarm.txt"]]) {
        return @"p214 KILLED by Documents/p214_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p214_once = 0;
    if (s_p214_once) {
        return @"p214 already ran in this process — force-quit app before re-running (log NOT wiped). hasKread=NO";
    }
    s_p214_once = 1;

    NSString *lp = [docs stringByAppendingPathComponent:@"p214_model_door_log.txt"];
    p214_log_fd = open([lp UTF8String], O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (p214_log_fd < 0) return @"p214 log open failed";

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    p214_log("=== P214 ANE .mlmodel + in-memory model door probe (unarmed, benign models only) ===");
    p214_log("IDENT device=%s os=%s hasKread=NO", machn, osv);

    if (strcmp(osv, "23F77") != 0) {
        p214_log("SKU gate: os=%s != 23F77 — no models loaded.", osv);
        close(p214_log_fd); p214_log_fd = -1;
        return [NSString stringWithFormat:@"p214 skipped: build %s != 23F77. hasKread=NO", osv];
    }

    double deadlineMs = p214_now_ms() + 110000.0; // hard 110s budget
    void *h = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_NOW | RTLD_LOCAL);
    Class ModelCls = NSClassFromString(@"_ANEModel");
    Class ClientCls = NSClassFromString(@"_ANEClient");
    id client = (ClientCls && [ClientCls respondsToSelector:NSSelectorFromString(@"sharedConnection")])
        ? ((id (*)(id, SEL))objc_msgSend)(ClientCls, NSSelectorFromString(@"sharedConnection")) : nil;

    NSString *kModelTypeKey = p214_str_const(h, "kANEFModelType", @"kANEFModelType");
    NSString *vCoreML      = p214_str_const(h, "kANEFModelCoreML", @"CoreML");
    NSString *vANECIR      = p214_str_const(h, "kANEFModelANECIRValue", @"ANECIR");
    NSString *kPerfKey     = p214_str_const(h, "kANEFPerformanceStatsMask", @"kANEFPerformanceStatsMask");
    p214_log("[const] ModelTypeKey='%s' CoreMLVal='%s' ANECIRVal='%s' PerfKey='%s'",
             kModelTypeKey.UTF8String, vCoreML.UTF8String, vANECIR.UTF8String, kPerfKey.UTF8String);

    NSMutableArray *seq = [NSMutableArray array];
    NSDictionary *optDefault = @{};
    NSDictionary *optCoreML = @{ kModelTypeKey: vCoreML };
    NSDictionary *optANECIR = @{ kModelTypeKey: vANECIR };

    // DOOR A: .mlmodel files in Documents/p214_inputs/ (AFC-overridable)
    NSString *inDir = [docs stringByAppendingPathComponent:@"p214_inputs"];
    NSArray *files = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:inDir error:nil] sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray *mlmodels = [NSMutableArray array];
    for (NSString *f in files) if ([f hasSuffix:@".mlmodel"]) [mlmodels addObject:f];
    p214_log("[DoorA] .mlmodel files in Documents/p214_inputs: %s", [[mlmodels componentsJoinedByString:@", "] UTF8String]);

    for (NSString *fn in mlmodels) {
        if (p214_now_ms() > deadlineMs) { p214_log("[DoorA] budget reached — stopping model loop"); break; }
        p214_log("--- Model file %s ---", fn.UTF8String);
        NSString *path = [inDir stringByAppendingPathComponent:fn];
        NSURL *url = [NSURL fileURLWithPath:path];
        id model = nil;
        @try {
            SEL mk = NSSelectorFromString(@"modelAtURL:key:");
            model = [ModelCls respondsToSelector:mk] ? ((id (*)(id, SEL, id, id))objc_msgSend)(ModelCls, mk, url, [@"p214-" stringByAppendingString:fn]) : nil;
        } @catch (NSException *e) {
            p214_log("modelAtURL exception %s", e.name.UTF8String);
        }
        if (!model) { p214_log("  modelAtURL returned nil — skipping"); continue; }
        p214_try_compile_and_load(client, model, optDefault, "doorA_default", deadlineMs, seq);
        p214_try_compile_and_load(client, model, optCoreML, "doorA_coreml", deadlineMs, seq);
    }

    // DOOR B: _ANEInMemoryModelDescriptor (network description) + _ANEInMemoryModel
    Class DescCls = NSClassFromString(@"_ANEInMemoryModelDescriptor");
    Class InMemCls = NSClassFromString(@"_ANEInMemoryModel");
    p214_log("[DoorB] classes DescCls=%p InMemCls=%p", (__bridge void *)DescCls, (__bridge void *)InMemCls);
    p214_flush();

    if (InMemCls) {
        // Dump method signatures on _ANEInMemoryModel (instance + class) containing init/descriptor/model/load
        Method *ims = NULL; unsigned int imc = 0;
        ims = class_copyMethodList(InMemCls, &imc);
        NSMutableArray *sigs = [NSMutableArray array];
        for (unsigned int i = 0; i < imc && i < 60; i++) {
            SEL s = method_getName(ims[i]);
            NSString *n = NSStringFromSelector(s);
            const char *te = method_getTypeEncoding(ims[i]);
            if ([n hasPrefix:@"init"] || [n containsString:@"escriptor"] || [n containsString:@"nMemory"] || [n hasPrefix:@"model"]) {
                [sigs addObject:[NSString stringWithFormat:@"%s(%s)", n.UTF8String, te ?: "?"]];
            }
        }
        free(ims);
        Method *cms = NULL; unsigned int cmc = 0;
        cms = class_copyMethodList(object_getClass(InMemCls), &cmc);
        for (unsigned int i = 0; i < cmc && i < 60; i++) {
            SEL s = method_getName(cms[i]);
            const char *te = method_getTypeEncoding(cms[i]);
            [sigs addObject:[NSString stringWithFormat:@"+%s(%s)", NSStringFromSelector(s).UTF8String, te ?: "?"]];
        }
        free(cms);
        p214_log("[DoorB] _ANEInMemoryModel methods: %s", [[sigs componentsJoinedByString:@" | "] UTF8String]);
        p214_flush();
    }

    if (DescCls && InMemCls) {
        NSString *netPath = [inDir stringByAppendingPathComponent:@"network.txt"];
        NSString *netText = [NSString stringWithContentsOfFile:netPath encoding:NSUTF8StringEncoding error:nil];
        if (!netText) {
            NSString *bund = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"simple_1in1out.mlmodelc/model.espresso.net"];
            netText = [NSString stringWithContentsOfFile:bund encoding:NSUTF8StringEncoding error:nil];
        }
        p214_log("[DoorB] networkText length=%lu (source=%s)", (unsigned long)netText.length, [NSFileManager.defaultManager fileExistsAtPath:netPath] ? "Documents network.txt" : "bundle fallback");
        if (netText) {
            SEL mkDesc = NSSelectorFromString(@"modelWithNetworkDescription:weights:optionsPlist:");
            for (int ov = 0; ov < 2; ov++) {
                id optPlist = (ov == 0) ? (id)@{} : (id)@"{}\n";
                id desc = nil;
                @try {
                    desc = [DescCls respondsToSelector:mkDesc] ? ((id (*)(id, SEL, id, id, id))objc_msgSend)(DescCls, mkDesc, netText, @{}, optPlist) : nil;
                } @catch (NSException *e) {
                    p214_log("[DoorB] desc optPlist variant %d exception %s: %s", ov, e.name.UTF8String, (e.reason ?: @"").UTF8String);
                }
                p214_log("[DoorB] variant %d descriptor=%p class=%s", ov, (__bridge void *)desc, desc ? object_getClassName(desc) : "nil");
                if (!desc) continue;

                id inMem = nil;
                @try {
                    SEL imk = NSSelectorFromString(@"inMemoryModelWithDescriptor:");
                    if ([InMemCls respondsToSelector:imk]) {
                        inMem = ((id (*)(id, SEL, id))objc_msgSend)(InMemCls, imk, desc);
                        p214_log("[DoorB] inMemoryModelWithDescriptor: -> %p (isKindOf _ANEModel=%d)", (__bridge void *)inMem, [inMem isKindOfClass:ModelCls]);
                    } else {
                        p214_log("[DoorB] InMemCls does not respond to +inMemoryModelWithDescriptor:");
                    }
                } @catch (NSException *e) {
                    p214_log("[DoorB] inMemoryModelWithDescriptor: exception %s: %s", e.name.UTF8String, (e.reason ?: @"").UTF8String);
                }
                if (!inMem) continue;

                p214_try_compile_and_load(client, inMem, optDefault, "doorB_default", deadlineMs, seq);
                p214_try_compile_and_load(client, inMem, optANECIR, "doorB_anecir", deadlineMs, seq);
                p214_try_compile_and_load(client, inMem, optCoreML, "doorB_coreml", deadlineMs, seq);
                break; // one working descriptor wrap is enough; avoid repeat loads
            }
        }
    }

    p214_log("DONE hasKread=NO. Log p214_model_door_log.txt");
    p214_flush();
    close(p214_log_fd); p214_log_fd = -1;

    NSString *docs2 = [docs stringByAppendingPathComponent:@"lumina_mind/tap_records_p214.jsonl"];
    NSDictionary *rec = @{
        @"probe": @"p214", @"build": @"p214-model-door-v1",
        @"sku": [NSString stringWithUTF8String:machn], @"osbuild": [NSString stringWithUTF8String:osv],
        @"arm": @{ @"mode": @"unarmed-benign-models" },
        @"sequence": seq, @"verdict": @"transport-survey",
        @"decode": @"Surveys .mlmodel compileModel/loadModel and _ANEInMemoryModel doors on 23F77 using benign unmodified models only; no OOB shapes loaded."
    };
    p214_write_jsonl(docs2, rec);

    return [NSString stringWithFormat:@"p214 done (ran %d model steps, budgetOK=%d). Log p214_model_door_log.txt. hasKread=NO",
            (int)seq.count, p214_now_ms() < deadlineMs];
}

@end
