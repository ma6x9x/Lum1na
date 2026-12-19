//
//  P196GexDoorRecon.m — READ-ONLY door recon on generativeexperiencesd (note 296 §64).
//
//  From the chain-composition analysis (out/rc/CHAIN_COMPOSITION_ANALYSIS.md):
//  the #1 door target on 24C65 is com.apple.generativeexperiences.
//  externaltextcomposition — a root LaunchDaemon holding tcc.manager
//  modify/delete/read + the modelmanager.inference/.query gates, whose
//  client frameworks we already hold locally, and whose asset trees sit
//  inside hotd0g's writable root.
//
//  THIS PROBE (read-only, panic-free by construction — pure XPC + ObjC
//  introspection cannot panic the kernel):
//    A. dlopen the GenerativeExperiences client frameworks from the
//       shared cache; enumerate their classes and XPC-facing protocols;
//       log every @required method signature. F2 candidates = signatures
//       carrying file-URL / bookmark / asset-path / container params
//       (the confused-deputy candidate list).
//    B. liveness: NSXPCConnection to the door; record LIVE / INTERRUPTED
//       / INVALIDATED / TIMEOUT (the census one-sided law).
//    C. method INVOCATION is deliberately NOT in this tap — content-
//       bearing or argument-bearing calls are deferred to a gated v2
//       behind Documents/p196_arm.txt (the codebase law: composition is
//       gated). v1 enumerates the surface; F1 (a method answering
//       without an audit-token rejection) needs the gated tap.
//
//  hasKread stays NO (kread32 gate). One tap per force-quit.
//

#import "P196GexDoorRecon.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <string.h>
#import <objc/runtime.h>
#import <mach/bootstrap.h>
#import <mach/mach.h>
#import <unistd.h>
/* bootstrap.h is not in the iOS SDK — declare it ourselves (servers/bootstrap.h shape) */
typedef char p196_name_t[128];
extern kern_return_t bootstrap_look_up(mach_port_t, p196_name_t, mach_port_t *);

#define P196_BUILD @"p196-gex-doorrecon-v2-bootstrap"
#define P196_SERVICE @"com.apple.generativeexperiences.externaltextcomposition"

static const char *p196_frameworks[] = {
    "/System/Library/PrivateFrameworks/GenerativeExperiencesRuntime.framework/GenerativeExperiencesRuntime",
    "/System/Library/PrivateFrameworks/TokenGenerationInference.framework/TokenGenerationInference",
    "/System/Library/PrivateFrameworks/VisualGeneration.framework/VisualGeneration",
    "/System/Library/PrivateFrameworks/AlchemistBase.framework/AlchemistBase",
    NULL
};

/* F2: the confused-deputy candidate vocabulary (method names only) */
static BOOL p196_f2_selector(NSString *sel) {
    static NSArray *words;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        words = @[ @"url", @"bookmark", @"path", @"asset", @"container",
                   @"file", @"document", @"catalog", @"download", @"install",
                   @"stage", @"move", @"write", @"save", @"load", @"import" ];
    });
    NSString *low = sel.lowercaseString;
    for (NSString *w in words) if ([low containsString:w]) return YES;
    return NO;
}

@implementation P196GexDoorRecon

+ (NSString *)tap {
    NSMutableString *log = [NSMutableString string];
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *logPath = [docs stringByAppendingPathComponent:@"p196_gex_log.txt"];
    int lfd = open(logPath.UTF8String, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    void (^L)(NSString *) = ^(NSString *s) {
        [log appendString:s]; [log appendString:@"\n"];
        if (lfd >= 0) { const char *c = s.UTF8String; write(lfd, c, strlen(c)); write(lfd, "\n", 1); fcntl(lfd, F_FULLFSYNC); }
    };

    L([NSString stringWithFormat:@"=== p196 session %@ BUILD %@ ===",
       LabLocalMilitaryNow() ?: @"?", P196_BUILD]);
    L([NSString stringWithFormat:@"machine %@  os %@", [LabDeviceProfile machine] ?: @"?",
       [LabDeviceProfile osversion] ?: @"?"]);
    L([NSString stringWithFormat:@"DOOR: %@ (census #1 target — root daemon, tcc.manager "
      @"modify/delete/read + modelmanager gates)", P196_SERVICE]);
    L(@"READ-ONLY recon: enumerate the XPC surface + liveness. No writes, no "
      @"invocations (the gated v2 behind Documents/p196_arm.txt does those).");

    /* ---- A: load the client frameworks + enumerate their protocols ---- */
    L(@"--- A: client framework protocol enumeration ---");
    int loaded = 0;
    for (int i = 0; p196_frameworks[i]; i++) {
        void *h = dlopen(p196_frameworks[i], RTLD_LAZY | RTLD_NOLOAD);
        if (!h) h = dlopen(p196_frameworks[i], RTLD_LAZY);
        L([NSString stringWithFormat:@"  dlopen %s -> %s", p196_frameworks[i], h ? "OK" : "FAILED"]);
        if (h) loaded++;
    }
    int nClasses = objc_getClassList(NULL, 0);
    Class *classes = (Class *)malloc(sizeof(Class) * (nClasses ? nClasses : 1));
    nClasses = objc_getClassList(classes, nClasses);
    int nProto = 0, nMethods = 0, nF2 = 0;
    NSMutableArray *f2List = [NSMutableArray array];
    for (int i = 0; i < nClasses; i++) {
        const char *img = class_getImageName(classes[i]);
        if (!img) continue;
        NSString *image = [NSString stringWithUTF8String:img];
        BOOL ours = NO;
        for (int f = 0; p196_frameworks[f]; f++) {
            NSString *base = [NSString stringWithUTF8String:p196_frameworks[f]].lastPathComponent;
            if ([image containsString:base]) { ours = YES; break; }
        }
        if (!ours) continue;
        unsigned int nP = 0;
        Protocol *__unsafe_unretained *protos = class_copyProtocolList(classes[i], &nP);
        for (unsigned int p = 0; p < nP; p++) {
            const char *pn = protocol_getName(protos[p]);
            if (!strstr(pn, "XPC") && !strstr(pn, "Protocol")) continue;
            nProto++;
            struct objc_method_description *descs;
            unsigned int nD = 0;
            descs = protocol_copyMethodDescriptionList(protos[p], YES, YES, &nD);
            if (nD == 0) {
                free(descs);
                continue;
            }
            L([NSString stringWithFormat:@"  class %s conforms %s (%u required methods)",
               class_getName(classes[i]), pn, nD]);
            for (unsigned int d = 0; d < nD; d++) {
                nMethods++;
                NSString *sel = [NSString stringWithUTF8String:descs[d].name ?: "?"];
                BOOL f2 = p196_f2_selector(sel);
                if (f2) {
                    nF2++;
                    [f2List addObject:[NSString stringWithFormat:@"%s.%@", pn, sel]];
                }
                if (nMethods <= 60 || f2)
                    L([NSString stringWithFormat:@"    %@%@ (%@)", sel,
                       f2 ? @"   <-- F2 DEPUTY CANDIDATE" : @"",
                       descs[d].types ? [NSString stringWithUTF8String:descs[d].types] : @"?"]);
            }
            free(descs);
        }
        free(protos);
    }
    free(classes);
    L([NSString stringWithFormat:@"A: frameworks loaded=%d/4  xpc-protocols=%d  required-methods=%d  F2-candidates=%d",
       loaded, nProto, nMethods, nF2]);

    /* ---- B: liveness on the door ----
       v2: NSXPCConnection's initWithMachServiceName:options: is marked
       unavailable on the iOS SDK, so liveness uses the census oracle's own
       mechanism: bootstrap_look_up on the bootstrap port. FOUND (kr=0 with a
       live send right) is one-sided proof of reachability — identical
       semantics to the p181 door census. */
    L(@"--- B: door liveness via bootstrap_look_up (the census one-sided law) ---");
    {
        kern_return_t (*pBoot)(mach_port_t, p196_name_t, mach_port_t *) =
            (kern_return_t (*)(mach_port_t, p196_name_t, mach_port_t *))dlsym(RTLD_DEFAULT, "bootstrap_look_up");
        if (!pBoot) {
            L(@"  bootstrap_look_up dlsym FAILED");
        } else {
            mach_port_t mp = MACH_PORT_NULL;
            p196_name_t svcName;
            strncpy(svcName, [P196_SERVICE UTF8String], sizeof(svcName) - 1);
            svcName[sizeof(svcName) - 1] = 0;
            kern_return_t bkr = pBoot(bootstrap_port, svcName, &mp);
            int sendRight = 0;
            if (bkr == 0 && mp != MACH_PORT_NULL) {
                mach_port_type_t pt = 0;
                if (mach_port_type(mach_task_self(), mp, &pt) == KERN_SUCCESS)
                    sendRight = (pt & MACH_PORT_TYPE_SEND) ? 1 : 0;
            }
            L([NSString stringWithFormat:@"  %@: bootstrap kr=0x%x send-right=%d -> %@",
               P196_SERVICE, bkr, sendRight,
               (bkr == 0 && sendRight) ? @"LIVE (registered, live send right — the door is vended to this app)"
               : bkr == 1100 ? @"BOOTSTRAP_UNKNOWN_SERVICE (not registered / sandbox-denied — one-sided)"
               : bkr == 1102 ? @"BOOTSTRAP_NOT_PRIVILEGED (vended but gated)"
               : @"LOOKUP FAILED (record the kr)"]);
            if (mp != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mp);
        }
    }

    /* ---- verdict ---- */
    L(@"--- VERDICT ---");
    L([NSString stringWithFormat:@"surface: xpc-protocols=%d methods=%d F2-deputy-candidates=%d",
       nProto, nMethods, nF2]);
    if (nF2 > 0) {
        L(@"  F2 deputy candidates (the gated v2 call list):");
        for (NSString *f2 in f2List) L([NSString stringWithFormat:@"    %@", f2]);
    }
    L(@"  next: the gated v2 (Documents/p196_arm.txt) — benign empty-argument calls "
      @"into the F2 candidates; F1 = any method answering WITHOUT an audit-token "
      @"rejection (the siriactionsd signature). hasKread=NO (kread32 gate).");
    if (lfd >= 0) { fcntl(lfd, F_FULLFSYNC); close(lfd); }
    return log;
}

@end
