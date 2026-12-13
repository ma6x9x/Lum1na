//
//  P190SandboxChollima.m — the five-tool composite: Files + symlink + X-sandbox
//  (deputy stage runs Swift-side) + Mind + Terminal (the log shape and the
//  LabSandboxRead engine the Terminal reads through).
//
//  Goal, stated honestly up front: a file-level sandbox census CANNOT be a
//  kernel primitive. Nothing read from disk locates the kernel in the current
//  boot. What this tap CAN do:
//    A. settle the open question from 2026-12-13: was the "paste the exact
//       path" trick an OS sandbox violation or our own tool bailing out early?
//       (same path, four access forms, errno of each — no early exits)
//    B. if CrashReporter is reachable, harvest panic .ips evidence in-app
//       (the death oracle without the Mac) and file kernel-band receipts.
//    C. run the P116 issue->swap->consume TOCTOU (deterministic, app-paced)
//       on every direct-denied target: a hit is a real out-of-container READ.
//    D. print the KRW gate law and what is still missing.
//
//  NEVER sets hasKread. Userland syscalls only; panic-free by construction.
//

#import "P190SandboxChollima.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"
#import "LabLearn.h"
#import "Lab/SandboxRead.h"

#import <Foundation/Foundation.h>
#import <dirent.h>
#import <errno.h>
#import <fcntl.h>
#import <signal.h>
#import <setjmp.h>
#import <string.h>
#import <unistd.h>

#define P190_BUILD @"p190-chollima-composite-v2"

/* guarded-fault plumbing (the class-13 fallback inside LabSandboxRead aborts
   with SIGTRAP on 24C65 — caught and recorded, the app survives) */
static sigjmp_buf p190_jmp;
static volatile int p190_in = 0;
static void p190_fault(int sig) {
    if (p190_in) { p190_in = 0; siglongjmp(p190_jmp, sig); }
    signal(sig, SIG_DFL);
    raise(sig);
}
static void p190_install_guards(void) {
    signal(SIGTRAP, p190_fault);
    signal(SIGSEGV, p190_fault);
    signal(SIGBUS, p190_fault);
    signal(SIGILL, p190_fault);
}

static NSString *P190ErrnoName(int e) {
    switch (e) {
        case 0: return @"ok";
        case EPERM: return @"EPERM";
        case EACCES: return @"EACCES";
        case ENOENT: return @"ENOENT";
        case ENOTDIR: return @"ENOTDIR";
        case ELOOP: return @"ELOOP";
        default: return [NSString stringWithFormat:@"errno=%d", e];
    }
}

@implementation P190SandboxChollima

+ (NSString *)tap {
    NSMutableString *log = [NSMutableString string];
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *logPath = [docs stringByAppendingPathComponent:@"p190_chollima_log.txt"];
    int lfd = open(logPath.UTF8String, O_CREAT | O_WRONLY | O_TRUNC, 0644);

    void (^L)(NSString *) = ^(NSString *s) {
        [log appendString:s];
        [log appendString:@"\n"];
        if (lfd >= 0) {
            const char *c = s.UTF8String;
            if (write(lfd, c, strlen(c)) < 0 || write(lfd, "\n", 1) < 0) { /* log loss is fine */ }
        }
    };

    L([NSString stringWithFormat:@"=== %@ ===", P190_BUILD]);
    L([NSString stringWithFormat:@"time %@   machine %@   os %@   sku %@",
       LabLocalMilitaryNow() ?: @"?",
       [LabDeviceProfile machine] ?: @"?",
       [LabDeviceProfile osversion] ?: @"?",
       [LabDeviceProfile skuName] ?: @"?"]);
    L(@"five tools: Files (typed exact paths) + symlink (P116 swap) + X-sandbox "
      @"(deputy stage runs after this block) + Mind (laws + autopilot) + Terminal (log shape)");
    L(@"");

    /* ---------------- targets ---------------- */
    /* (path, isDir, label) — one control that must be world-readable, the
       CrashReporter lane, the NVRAM-adjacent panic store, and two cross-sandbox
       listing probes. Exact pasted paths: no path is built by walking. */
    NSArray<NSArray *> *targets = @[
        @[@"/System/Library/CoreServices/SystemVersion.plist", @"file", @"control: world-readable system file"],
        @[@"/usr/libexec/aned", @"file", @"control: system binary (the ANE deputy)"],
        @[@"/var/mobile/Library/Logs/CrashReporter", @"dir", @"panic reports (.ips) — the death oracle"],
        @[@"/private/var/db/Panics", @"dir", @"kernel panic-full store"],
        @[@"/var/mobile/Library/Preferences", @"dir", @"cross-app preferences listing"],
        @[@"/private/var/mobile/Library/TCC", @"dir", @"TCC db (cross-sandbox landmark)"],
    ];

    /* ---------------- STAGE A: typed-path census, four forms ---------------- */
    L(@"--- STAGE A: same path, four access forms, no early exits ---");
    L(@"direct = open(path, O_RDONLY). variants test path FORMS (the 12-13 trick).");
    L(@"FORM-VIOLATION = canonical form denied but a differently-formed path to the"
      @" same file opens: that is an OS finding, not our tool.");
    L(@"");

    NSMutableArray<NSString *> *readablePanicDirs = [NSMutableArray array];
    int formViolations = 0, swapEscapes = 0;

    for (NSArray *row in targets) {
        NSString *path = row[0];
        BOOL isDir = [row[1] isEqualToString:@"dir"];
        NSString *label = row[2];

        L([NSString stringWithFormat:@"[%@] %@ (%@)", path, label, row[1]]);

        /* form 1: direct open / opendir */
        int directErr = 0;
        if (isDir) {
            DIR *d = opendir(path.UTF8String);
            if (d) { closedir(d); }
            else directErr = errno;
        } else {
            int fd = open(path.UTF8String, O_RDONLY);
            if (fd >= 0) {
                close(fd);
            } else directErr = errno;
        }
        if (directErr == 0) L(@"  direct: OK");
        else L([NSString stringWithFormat:@"  direct: %@", P190ErrnoName(directErr)]);

        /* form 2..4: path-form variants, open only (no walking) */
        NSArray<NSString *> *forms = @[
            [path stringByAppendingString:@"/."],
            [path stringByAppendingString:@"//"],
            [path hasPrefix:@"/private/"]
                ? [path substringFromIndex:8]
                : [@"/private" stringByAppendingString:path],
        ];
        for (NSString *form in forms) {
            int fe = 0;
            if (isDir) { DIR *d = opendir(form.UTF8String); if (d) closedir(d); else fe = errno; }
            else { int fd = open(form.UTF8String, O_RDONLY); if (fd >= 0) close(fd); else fe = errno; }
            if (fe == 0 && directErr != 0) {
                formViolations++;
                L([NSString stringWithFormat:@"  FORM-VIOLATION: \"%@\" opens while canonical is %@",
                   form, P190ErrnoName(directErr)]);
            }
        }

        /* form 5: the P116 issue->swap->consume harness (deterministic).
           GUARDED: the tool's class-13 fallback aborts with SIGTRAP on this
           build (two identical crashes 2026-12-13 16:26/16:27) — a trap is
           recorded as SWAP-TRAP, the app survives, nothing is lost. */
        p190_install_guards();
        NSString *swap = nil;
        int swapSig = 0;
        if (sigsetjmp(p190_jmp, 1) == 0) {
            p190_in = 1;
            swap = [LabSandboxRead read:path maxBytes:65536];
            p190_in = 0;
        } else {
            p190_in = 0;
            swapSig = 1;
        }
        if (swapSig) {
            L(@"  SWAP-TRAP: the harness's class-13 fallback aborts on this build "
              @"(SIGTRAP in container_query_set_group_identifiers) — our tool, "
              @"not an OS finding");
        } else if (swap.length > 0) {
            if (directErr != 0) {
                swapEscapes++;
                L(@"  RACE-ESCAPE: P116 swap read returned bytes while direct open is denied");
                NSString *head = swap.length > 120 ? [swap substringToIndex:120] : swap;
                L([NSString stringWithFormat:@"  preview: %@", [head stringByReplacingOccurrencesOfString:@"\n" withString:@" | "]]);
            } else {
                L(@"  swap: reads (matches direct — no violation implied)");
            }
        }

        if (isDir && directErr == 0) [readablePanicDirs addObject:path];
        L(@"");
    }
    L([NSString stringWithFormat:@"stage A: formViolations=%d swapEscapes=%d",
       formViolations, swapEscapes]);
    L(@"");

    /* ---------------- STAGE B: panic harvest (the death oracle) ---------------- */
    L(@"--- STAGE B: panic .ips harvest ---");
    if (readablePanicDirs.count == 0) {
        L(@"no readable report dir this boot — the death oracle stays Mac-side");
    } else {
        for (NSString *dir in readablePanicDirs) {
            DIR *d = opendir(dir.UTF8String);
            if (!d) continue;
            NSMutableArray<NSString *> *ips = [NSMutableArray array];
            struct dirent *e;
            while ((e = readdir(d)) != nil) {
                NSString *n = [NSString stringWithUTF8String:e->d_name];
                if ([n hasSuffix:@".ips"] || [n hasSuffix:@".ips.partial"]) [ips addObject:n];
            }
            closedir(d);
            L([NSString stringWithFormat:@"[dir] %@ — %lu .ips", dir, (unsigned long)ips.count]);
            for (NSString *n in ips) {
                if (![[n lowercaseString] containsString:@"kernel"]) continue;   /* newest kernel panics only */
                NSString *full = [dir stringByAppendingPathComponent:n];
                int fd = open(full.UTF8String, O_RDONLY);
                if (fd < 0) { L([NSString stringWithFormat:@"  [open] %@ -> %@", n, P190ErrnoName(errno)]); continue; }
                NSMutableData *buf = [NSMutableData dataWithCapacity:262144];
                char rb[16384]; ssize_t r;
                while (buf.length < 262144 && (r = read(fd, rb, sizeof rb)) > 0) [buf appendBytes:rb length:(NSUInteger)r];
                close(fd);
                NSString *text = [[NSString alloc] initWithData:buf encoding:NSUTF8StringEncoding];
                if (!text) { L([NSString stringWithFormat:@"  [read] %@: not utf8 (%ld B filed as binary receipt)", n, (long)buf.length]); continue; }
                L([NSString stringWithFormat:@"  [read] %@: %ld B", n, (long)buf.length]);
                NSUInteger shown = 0;
                for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
                    NSString *low = line.lowercaseString;
                    BOOL keep = [low containsString:@"bug_type"] ||
                                ([low containsString:@"pc"] && [low containsString:@"0xfffffe0"]) ||
                                ([low containsString:@"lr"] && [low containsString:@"0xfffffe0"]) ||
                                [low containsString:@"slide"] ||
                                [low containsString:@"kernel_base"];
                    if (!keep) continue;
                    if (shown++ < 8) L([NSString stringWithFormat:@"    %@", line]);
                }
                /* file kernel-band values into the learn layer (candidates only) */
                NSString *filed = [LabLearn harvestReceipts:text probe:@"p190"];
                if (filed) L([NSString stringWithFormat:@"    %@", filed]);
            }
        }
    }
    L(@"");

    /* ---------------- STAGE C: verdict + the gate law ---------------- */
    L(@"--- VERDICT ---");
    if (formViolations > 0) {
        L([NSString stringWithFormat:@"sandbox: FORM-VIOLATION x%d — differently-formed paths reach what the"
           @" canonical form refuses. OS finding class: read-level sandbox profile violation.", formViolations]);
    } else if (swapEscapes > 0) {
        L([NSString stringWithFormat:@"sandbox: P116 deterministic TOCTOU fired x%d on this build —"
           @" out-of-container READ proven.", swapEscapes]);
    } else {
        L(@"sandbox: no violation this boot — the 12-13 'paste exact path' result was"
          @" most likely our own file tool bailing out at the first EPERM, not the kernel");
    }
    L(@"KRW GATE: hasKread stays NO. A file read never locates the kernel in the"
      @" CURRENT boot; the gate remains kread32(kbase)==0xfeedfacf. Panic .ips"
      @" receipts from stage B are the PREVIOUS boot's slide only — evidence, not KRW.");
    L(@"physRW: HOLD (the honesty law). chain so far: sandbox=read-level evidence,"
      @" leak=stage B receipts, race=P116 (deterministic), write=none.");

    /* ---------------- STAGE D: Mind ---------------- */
    L(@"");
    L(@"--- MIND ---");
    NSString *lawsPath = [[NSBundle mainBundle] pathForResource:@"MindLaws" ofType:@"json"];
    if (lawsPath) {
        NSData *d = [NSData dataWithContentsOfFile:lawsPath];
        id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
        if ([j isKindOfClass:[NSDictionary class]]) {
            id laws = j[@"laws"] ?: j[@"entries"];
            if ([laws isKindOfClass:[NSArray class]]) j = laws;
        }
        if ([j isKindOfClass:[NSArray class]]) {
            NSUInteger cited = 0;
            for (id law in (NSArray *)j) {
                if (cited >= 2) break;
                NSString *txt = [law isKindOfClass:[NSDictionary class]]
                    ? ([law[@"law"] isKindOfClass:[NSString class]] ? law[@"law"] : law[@"text"]) : law;
                if (![txt isKindOfClass:[NSString class]]) continue;
                NSString *low = txt.lowercaseString;
                if ([low containsString:@"sandbox"] || [low containsString:@"kread"]) {
                    L([NSString stringWithFormat:@"law: %@", txt]);
                    cited++;
                }
            }
            if (cited == 0) L(@"MindLaws.json: no sandbox/kread law line matched the filter");
        } else {
            L(@"MindLaws.json: parse shape unexpected (census continues)");
        }
    } else {
        L(@"MindLaws.json: not in the bundle");
    }
    NSString *ap = [LabLearn autopilotLine:@[@"p190", @"p160", @"cm.fdleak", @"sbx.toctou", @"t8", @"p159"]];
    if (ap.length) L(ap);

    if (lfd >= 0) { fcntl(lfd, F_FULLFSYNC); close(lfd); }
    return log;
}

@end
