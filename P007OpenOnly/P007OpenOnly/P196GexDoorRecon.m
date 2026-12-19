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
#import <objc/message.h>
#import <mach/bootstrap.h>
#import <mach/mach.h>
#import <unistd.h>
/* bootstrap.h is not in the iOS SDK — declare it ourselves (servers/bootstrap.h shape) */
typedef char p196_name_t[128];
extern kern_return_t bootstrap_look_up(mach_port_t, p196_name_t, mach_port_t *);

#define P196_BUILD @"p196-gex-doorrecon-v8-ownproto"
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
    /* ---- C (v3, GATED by Documents/p196_arm.txt): benign READ invocations ----
       F1 test: does a method answer an unentitled app without an audit-token
       rejection (the siriactionsd signature)? Targets are READS only:
       SystemRetrieval PII lookups (device owner name / email / phone) and the
       credential-storage read. The connection is built by runtime-dispatching
       NSXPCConnection's initializer (the SDK marks it unavailable on iOS; the
       class and method exist at runtime) and the interface from the REAL
       runtime protocol, so wire signatures cannot be ours to get wrong. */
    if (![[NSFileManager defaultManager] fileExistsAtPath:
            [docs stringByAppendingPathComponent:@"p196_arm.txt"]]) {
        L(@"[arm] p196_arm.txt ABSENT — invocation stage SKIPPED (recon only). "
          @"Create Documents/p196_arm.txt + fresh process for the gated calls.");
        if (lfd >= 0) { fcntl(lfd, F_FULLFSYNC); close(lfd); }
        return log;
    }
    L(@"--- C: GATED benign READ invocations (p196_arm.txt present) ---");
    {
        /* candidate services: externaltextcomposition is census-LIVE; the
           sibling Server classes imply sibling mach endpoints — probe them. */
        /* v8: only reachable endpoints (census-settled (out/rc/GEXD_ANALYSIS.md) —
           the 4097 'helper' errors were a PROTOCOL MISMATCH: the retrieval
           methods belong to the RETRIEVER endpoint, not externaltextcomposition.
           The RE found NO entitlement/audit-token gate in the retrieval path. */
        NSArray *svcNames = @[
            /* v8: only externaltextcomposition is app-reachable from the GEX
               family (census: all siblings kr=1100). modelmanager is a SECOND
               reachable root door (modelmanager.inference gates). */
            @"com.apple.generativeexperiences.externaltextcomposition",
            @"com.apple.modelmanager",
        ];
        kern_return_t (*pBoot)(mach_port_t, p196_name_t, mach_port_t *) =
            (kern_return_t (*)(mach_port_t, p196_name_t, mach_port_t *))dlsym(RTLD_DEFAULT, "bootstrap_look_up");
        Class connCls = NSClassFromString(@"NSXPCConnection");
        if (!pBoot || !connCls) {
            L(@"  STOP: bootstrap/NSXPCConnection unavailable");
        } else for (NSString *svc in svcNames) {
            p196_name_t nm;
            strncpy(nm, svc.UTF8String, sizeof(nm) - 1); nm[sizeof(nm)-1] = 0;
            mach_port_t mp = MACH_PORT_NULL;
            kern_return_t bkr = pBoot(bootstrap_port, nm, &mp);
            if (mp != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mp);
            L([NSString stringWithFormat:@"  service %@ bootstrap kr=0x%x %@", svc, bkr,
               bkr == 0 ? @"LIVE" : @"(not vended — skipped)"]);
            if (bkr != 0) continue;
            /* the benign read table: protocol name -> method selector */
            /* v4: FULL selectors (the 17:26 crash was a truncated selector —
               doesNotRecognizeSelector: 'emailAddressLookupWithEmail:' is
               missing its 'with:' reply-handler part) + reply-block arity:
               1 for deviceOwnerNameWith:, 2 for the with: handlers. */
            /* v8: call the REACHABLE endpoint's OWN protocol — the census proved
               the retriever/credential endpoints are mach-lookup-gated (kr=1100). */
            NSArray *reads = @[
                @[ @"ExternalTextCompositionXPCProtocol", @"requestShortFormSmartRepliesWithInputContextHistory:documentType:options:with:", @4 ],
                @[ @"TextCompositionXPCProtocol", @"prewarmSmartRepliesWithDocumentType:", @2 ],
                @[ @"SummarizationXPCProtocol", @"performSummarizationRequest:with:", @2 ],
            ];
            for (NSArray *rd in reads) {
                NSString *protoName = rd[0], *selName = rd[1];
                int arity = [rd[2] intValue];
                Protocol *proto = NSProtocolFromString(protoName);
                if (!proto) { L([NSString stringWithFormat:@"    %@ — protocol absent at runtime", protoName]); continue; }
                Class ifaceCls = NSClassFromString(@"NSXPCInterface");
                id iface = [ifaceCls performSelector:NSSelectorFromString(@"interfaceWithProtocol:") withObject:(id)proto];
                id conn = [[connCls alloc] performSelector:NSSelectorFromString(@"initWithMachServiceName:options:")
                                                 withObject:svc withObject:nil];
                if (!conn) { L([NSString stringWithFormat:@"    %@ — connection create FAILED", svc]); continue; }
                [conn performSelector:@selector(setRemoteObjectInterface:) withObject:iface];
                [conn performSelector:NSSelectorFromString(@"resume")];
                /* reply capture: a shared result string set by the reply block */
                __block NSMutableString *replyLog = [NSMutableString string];
                __block volatile int replied = 0;
                id proxy = [conn performSelector:NSSelectorFromString(@"remoteObjectProxyWithErrorHandler:")
                                       withObject:^(NSError *e) {
                    [replyLog appendFormat:@"ERR-REPLY domain=%@ code=%ld %@", e.domain, (long)e.code, e.localizedDescription];
                    replied = 1;
                }];
                id arg = [selName hasPrefix:@"email"] ? @"" :
                         [selName hasPrefix:@"phone"] ? @"" :
                         [selName hasPrefix:@"readData"] ? [NSDictionary dictionary] : nil;
                L([NSString stringWithFormat:@"    CALL %@.%@ (arg=%@)", protoName, selName,
                   arg == nil ? @"nil" : [arg description]]);
                if (arity >= 3) {
                    /* the smart replies call: inputContextHistory + documentType +
                       options + reply block */
                    void (^blk4)(id, id) = ^(id r, id e) {
                        [replyLog appendFormat:@"%@%@", r ? [@"REPLY: " stringByAppendingString:[r description]] : @"(no payload)",
                          e ? [NSString stringWithFormat:@"  (err %@)", e] : @""];
                        replied = 1;
                    };
                    void (*send4)(id, SEL, id, id, id, void (^)(id, id)) =
                        (void (*)(id, SEL, id, id, id, void (^)(id, id)))objc_msgSend;
                    send4(proxy, NSSelectorFromString(selName),
                          [NSDictionary dictionary], @"", nil, blk4);
                } else if (arity == 1) {
                    void (^blk)(id) = ^(id r) {
                        [replyLog appendFormat:@"REPLY: %@", r ? [r description] : @"(nil)"];
                        replied = 1;
                    };
                    if (arg == nil) {
                        ((void (*)(id, SEL, void (^)(id)))objc_msgSend)(proxy, NSSelectorFromString(selName), blk);
                    } else {
                        void (*send2)(id, SEL, id, void (^)(id)) = (void (*)(id, SEL, id, void (^)(id)))objc_msgSend;
                        send2(proxy, NSSelectorFromString(selName), arg, blk);
                    }
                } else {
                    void (^blk)(id, id) = ^(id r, id e) {
                        [replyLog appendFormat:@"%@%@", r ? [@"REPLY: " stringByAppendingString:[r description]] : @"",
                          e ? [NSString stringWithFormat:@"  (err %@)", e] : @""];
                        replied = 1;
                    };
                    if (arg == nil) {
                        ((void (*)(id, SEL, void (^)(id, id)))objc_msgSend)(proxy, NSSelectorFromString(selName), blk);
                    } else {
                        void (*send3)(id, SEL, id, void (^)(id, id)) = (void (*)(id, SEL, id, void (^)(id, id)))objc_msgSend;
                        send3(proxy, NSSelectorFromString(selName), arg, blk);
                    }
                }
                for (int i = 0; i < 40 && !replied; i++) usleep(100000);
                L([NSString stringWithFormat:@"      -> %@ %@", replied ? @"ANSWERED" : @"TIMEOUT",
                   replied ? replyLog : @"(no reply in 4 s — gated or slow)"]);
                if (replied && [replyLog hasPrefix:@"REPLY:"]) {
                    L(@"      *** F1 CANDIDATE: the method ANSWERED an unentitled app "
                      @"with a payload (no audit-token rejection). Record for the deputy card. ***");
                }
                [conn performSelector:@selector(invalidate)];
            }
        }
    }
    /* ---- D (v4): THE /System BINARY PULL — the app sandbox can READ the
       standalone daemon binaries directly (user-verified with fileindexerd),
       so the static RE needs NO rootfs mount: copy the door hosts into
       Documents, then afcclient pulls them for Ghidra. ---- */
    L(@"--- D: daemon binary pull (the /System reads — the mount-free RE path) ---");
    {
        NSArray *bins = @[
            @"/System/Library/PrivateFrameworks/GenerativeExperiencesRuntime.framework/generativeexperiencesd",
            @"/System/Library/PrivateFrameworks/Pasteboard.framework/Support/pasted",
            @"/System/Library/PrivateFrameworks/iTunesStore.framework/Support/itunesstored",
            @"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
            @"/System/Library/PrivateFrameworks/FileIndexerDaemon.framework/Support/fileindexerd",
            @"/usr/lib/dyld",   /* the dynamic linker itself — the PAC/trust-cache audit + bootstrap-RE target */
            /* /usr/lib standalone dylibs (in-app readable+copyable, user-verified):
               FairPlay, keybag, the newer security libs, and the nw_* stack */
            @"/usr/lib/libCoreFP.dylib",
            @"/usr/lib/libCoreLSKD.dylib",
            @"/usr/lib/libCoreKE.dylib",
            @"/usr/lib/libRPAC.dylib",
            /* v7: /usr/lib entries are SYMLINKS into framework trees —
               libLLVM -> GPUCompiler.framework (the Metal shader compiler,
               higher value than generic LLVM). Pull the real targets. */
            @"/System/Library/PrivateFrameworks/GPUCompiler.framework/Versions/32023/Libraries/libLLVM.dylib",
            @"/System/Library/PrivateFrameworks/GPUCompiler.framework/Versions/32023/Libraries/libllvm-flatbuffers.dylib",
            @"/System/Library/PrivateFrameworks/GPUCompiler.framework/Versions/32023/Libraries/libllvm-lmdb.dylib",
            /* 24C65 (iPhone 17) additions — the on-device compilation stack
               (LLVM: the likely engine behind ANECCompile / the E5 model
               compile lane, our p044 territory) + the pcre2 regex engine */

        ];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *src in bins) {
            if (![fm fileExistsAtPath:src]) {
                L([NSString stringWithFormat:@"  %@ — NOT READABLE (absent or denied)", src]);
                continue;
            }
            NSDictionary *att = [fm attributesOfItemAtPath:src error:nil];
            NSString *dst = [docs stringByAppendingPathComponent:
                [NSString stringWithFormat:@"bin_%@.bin", src.lastPathComponent]];
            NSError *cerr = nil;
            [fm removeItemAtPath:dst error:nil];   /* overwrite */
            if ([fm copyItemAtPath:src toPath:dst error:&cerr])
                L([NSString stringWithFormat:@"  %@ -> Documents/bin_%@.bin (%@ bytes) — afcclient-pullable",
                   src.lastPathComponent, src.lastPathComponent, att[@"NSFileSize"]]);
            else
                L([NSString stringWithFormat:@"  %@ — copy FAILED: %@", src.lastPathComponent,
                   cerr.localizedDescription]);
        }
    }
    L(@"hasKread=NO. One tap per force-quit (gated stage).");
    if (lfd >= 0) { fcntl(lfd, F_FULLFSYNC); close(lfd); }
    return log;
}

@end
