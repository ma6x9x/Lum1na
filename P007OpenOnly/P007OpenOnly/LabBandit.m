//
//  LabBandit.m — shared UCB1 bandit harness (p099 v22 prototype extracted).
//  Lum1na-Debug (P007 rig). iOS kernel research (Lum1na).
//
//  One ledger: Documents/lab_bandit.json
//    { "reward_law": { "win":1.0, "crash":0.0, "miss":0.25, "mid":0.5,
//                      "classes": { "win":   ["door","claim-won","ok",
//                                   "fault-with-far"],
//                                   "crash": ["maf","family-b"],
//                                   "miss":  ["nofire","lost","window-lost",
//                                   "miss-adjacency","survived"],
//                                   "mid":   ["abort","fires"] } },
//      "domains": { "<probe>": { "seeded_from", "arms": {<arm>:{<outcome>:n}},
//                                "arm_order": [...], "history": [ last 24 ],
//                                "boot_id", "last_arm", "round_open",
//                                "last_outcome", "last_note" } }
//  Every mutation is written atomically then F_FULLFSYNC'd (the p099 ledger
//  law), so a post-panic reboot's ledger names the in-flight round.
//
//  UCB1 (Auer 2002) exactly as the p099 v22 prototype: arm score =
//  mean(reward) + sqrt(2 ln N / n_i); means come from the per-arm outcome
//  COUNTS x the shared reward table (history rows are the human-readable
//  ring, never the score source); an arm with n=0 explores first.
//

#import "LabBandit.h"
#import "lumina_core.h"

#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <math.h>
#import <os/lock.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/sysctl.h>
#import <time.h>

#import "LabLocalTime.h"

#pragma mark - shared reward law

double LabBanditReward(const char *outcome) {
    return lumina_bandit_reward(outcome);
}

#pragma mark - ledger state

static os_unfair_lock g_labbLock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary *g_labbDoc = nil;
static NSString *g_labbPath = nil;

static uint64_t labb_boot_id(void) {
    struct timeval tv; size_t sz = sizeof tv;
    if (sysctlbyname("kern.boottime", &tv, &sz, NULL, 0) == 0 && tv.tv_sec > 0)
        return (uint64_t)tv.tv_sec;
    return 0;
}

/* Deep, isolated JSON-safe snapshot taken while holding g_labbLock. Ensures
   NSJSONSerialization never enumerates a nested collection that another writer
   might touch and never passes a non-NSString key to _convertJSONString. */
static id labb_json_safe(id obj, int depth) {
    if (depth > 12 || !obj) return @[];
    if ([obj isKindOfClass:[NSString class]]) return [NSString stringWithString:(NSString *)obj];
    if ([obj isKindOfClass:[NSNumber class]]) {
        NSNumber *n = (NSNumber *)obj;
        /* guard NaN/Inf (not valid JSON) */
        double dv = [n doubleValue];
        if (isnan(dv) || isinf(dv)) return @0;
        return @([n doubleValue]) ?: @0;
    }
    if ([obj isKindOfClass:[NSNull class]]) return [NSNull null];
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:[(NSDictionary *)obj count]];
        [(NSDictionary *)obj enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            NSString *ks = [k isKindOfClass:[NSString class]] ? (NSString *)k : [k description];
            if (!ks) ks = @"?";
            id sv = labb_json_safe(v, depth + 1);
            out[ks] = sv ?: [NSNull null];
        }];
        return [NSDictionary dictionaryWithDictionary:out];
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:[(NSArray *)obj count]];
        for (id v in (NSArray *)obj) [out addObject:labb_json_safe(v, depth + 1) ?: [NSNull null]];
        return [NSArray arrayWithArray:out];
    }
    return [[obj description] ?: @"?" copy];
}

/* POSIX f_fullsync on the json after the atomic write — the p099 law. */
static BOOL labb_save_locked(NSMutableDictionary *doc) {
    if (!g_labbPath) return NO;
    id snap = labb_json_safe(doc, 0);
    NSData *out = [NSJSONSerialization dataWithJSONObject:snap
                                                  options:NSJSONWritingSortedKeys
                                                    error:nil];
    if (!out || ![out writeToFile:g_labbPath options:NSDataWritingAtomic error:nil])
        return NO;
    int fd = open(g_labbPath.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) { (void)fcntl(fd, F_FULLFSYNC); (void)close(fd); }
    return YES;
}

/* mutable-enforcement: a loaded json's nested collections are immutable —
   promote before every mutation (the p099 ledger law). */
static id labb_mut(id obj, Class cls, id makeNew) {
    if ([obj isKindOfClass:cls]) return obj;
    return obj ? [obj mutableCopy] : makeNew;
}

static NSMutableDictionary *labb_load(void) {
    if (g_labbDoc) return g_labbDoc;
    if (!g_labbPath) {
        NSString *docs = [NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        g_labbPath = [docs stringByAppendingPathComponent:@"lab_bandit.json"];
    }
    NSData *d = [NSData dataWithContentsOfFile:g_labbPath];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
    if ([j isKindOfClass:[NSDictionary class]]) {
        g_labbDoc = [j mutableCopy];
    } else {
        g_labbDoc = [NSMutableDictionary dictionary];
    }
    NSMutableDictionary *doc = g_labbDoc;
    if (!doc[@"reward_law"]) {
        doc[@"reward_law"] = @{
            @"win":   @1.0, @"crash": @0.0, @"miss": @0.25, @"mid": @0.5,
            @"classes": @{
                @"win":   @[ @"door", @"claim-won", @"ok", @"fault-with-far" ],
                @"crash": @[ @"maf", @"family-b" ],
                @"miss":  @[ @"nofire", @"lost", @"window-lost",
                             @"miss-adjacency", @"survived" ],
                @"mid":   @[ @"abort", @"fires" ],
            },
            /* v3 signals: progress dials, never a win (honesty note) */
            @"signals": @{
                @"sig-ptr-new":    @0.3,
                @"sig-ptr-stable": @0.4,
                @"sig-foreign":    @0.5,
                @"sig-shape":      @0.6,
                @"sig-panic-va":   @0.8,
            },
        };
    }
    if (!doc[@"domains"]) doc[@"domains"] = [NSMutableDictionary dictionary];
    doc[@"domains"] = labb_mut(doc[@"domains"], [NSMutableDictionary class],
                               [NSMutableDictionary dictionary]);
    return doc;
}

static NSMutableDictionary *labb_domain(NSMutableDictionary *doc,
                                        const char *domain) {
    NSMutableDictionary *doms = labb_mut(doc[@"domains"],
                                         [NSMutableDictionary class],
                                         [NSMutableDictionary dictionary]);
    doc[@"domains"] = doms;
    NSString *key = [NSString stringWithUTF8String:domain];
    NSMutableDictionary *dom = labb_mut(doms[key],
                                        [NSMutableDictionary class],
                                        [NSMutableDictionary dictionary]);
    doms[key] = dom;
    return dom;
}

/* bump an arm's outcome count + append to the domain's history ring */
static void labb_bump(NSMutableDictionary *dom, NSString *armName,
                      NSString *outcome) {
    if (armName.length == 0 || outcome.length == 0) return;
    NSMutableDictionary *arms = labb_mut(dom[@"arms"],
                                        [NSMutableDictionary class],
                                        [NSMutableDictionary dictionary]);
    dom[@"arms"] = arms;
    NSMutableDictionary *a = labb_mut(arms[armName],
                                      [NSMutableDictionary class],
                                      [NSMutableDictionary dictionary]);
    arms[armName] = a;
    uint32_t c = [a[outcome] isKindOfClass:[NSNumber class]]
               ? [a[outcome] unsignedIntValue] + 1u : 1u;
    a[outcome] = @(c);
    NSMutableArray *h = labb_mut(dom[@"history"],
                                 [NSMutableArray class],
                                 [NSMutableArray array]);
    dom[@"history"] = h;
    [h addObject:@{ @"t": LabLocalMilitaryNow() ?: @"?",
                    @"arm": armName, @"outcome": outcome }];
    while (h.count > LABB_HIST_RING) [h removeObjectAtIndex:0];
}

/* per-arm v2 EV numbers. Schema: arm dict holds flat keys
     "<class>:<outcome>" -> class-weighted count (device=1, emu=0.5,
     map=0.3 — the honest fractional evidence downweights), plus the
     legacy plain outcome keys (== device). n and mean come from those. */
static double labb_ev_weight(const char *cls) {
    if (!cls || !*cls)                                    return 1.0;
    if (strcmp(cls, LABB_E_EMU) == 0)                     return 0.5;
    if (strcmp(cls, LABB_E_MAP) == 0)                     return 0.3;
    return 1.0;                                             /* device/other */
}

/* v3 intermediate-signal layer ON TOP of the shared reward law. The board
   contract stays the only +1.0; these are progress dials (the 2026-11-15
   guide), and the crash-penalty math in labb_arm_stats only trips on the
   <=0.001 crash class, so signals never look like crashes. */
static double labb_reward(const char *outcome) {
    if (outcome && *outcome) {
        if (strcmp(outcome, LABB_SIG_PTR_NEW)    == 0) return 0.3;
        if (strcmp(outcome, LABB_SIG_PTR_STABLE) == 0) return 0.4;
        if (strcmp(outcome, LABB_SIG_FOREIGN)    == 0) return 0.5;
        if (strcmp(outcome, LABB_SIG_SHAPE)      == 0) return 0.6;
        if (strcmp(outcome, LABB_SIG_PANIC_VA)   == 0) return 0.8;
    }
    return LabBanditReward(outcome);
}

static void labb_arm_stats(NSDictionary *arms, NSString *armName,
                           double *nOut, double *meanOut) {
    NSDictionary *a = arms[armName];
    double n = 0, reward = 0;
    if ([a isKindOfClass:[NSDictionary class]]) {
        for (NSString *k in a) {
            if (![a[k] isKindOfClass:[NSNumber class]]) continue;
            double c = [a[k] doubleValue];
            if (c <= 0) continue;
            NSString *ok = k;
            NSRange colon = [ok rangeOfString:@":"];
            if (colon.location != NSNotFound && colon.location > 0)
                ok = [ok substringFromIndex:colon.location + 1];
            double r = labb_reward(ok.UTF8String);
            /* the crash cost = the reboot: only the crash/maf class goes
               negative (-0.25); MISS/MID keep their honest low rewards */
            double rEff = (r <= 0.001) ? -0.25 : r;
            n += c;
            reward += c * rEff;
        }
    }
    *nOut = n;
    *meanOut = n > 0 ? reward / n : 0.0;
}

static BOOL labb_is_manual(const char *arm) {
    return arm && strncmp(arm, "manual", 6) == 0;
}

#pragma mark - API

int LabBanditRegister(const char *domain,
                      const char *const *arms, int armCount,
                      const LabBanditSeedRow *seeds, int seedCount,
                      const char *seededFrom,
                      const char *bootChangeOpen, const char *sameBootOpen,
                      char *attrLineOut, int attrLineCap) {
    if (attrLineOut && attrLineCap > 0) attrLineOut[0] = '\0';
    if (!domain || !*domain || !arms || armCount <= 0
        || armCount > LABB_MAX_ARMS) return -1;

    int ret = 0;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);

    BOOL fresh = (dom[@"arms"] == nil);
    if (fresh) {
        /* order-preserving arm table + zeroed counts (honest: arms with no
           documented history seed at zero and UCB1 explores them first) */
        NSMutableDictionary *armOrder = [NSMutableDictionary dictionary];
        NSMutableArray *order = [NSMutableArray array];
        for (int i = 0; i < armCount; i++) {
            NSString *nm = [NSString stringWithUTF8String:arms[i] ?: ""];
            if (nm.length == 0) continue;
            armOrder[nm] = [NSMutableDictionary dictionary];
            [order addObject:nm];
        }
        dom[@"arm_order"] = order;
        dom[@"arms"] = armOrder;
        dom[@"seeded_from"] = (seededFrom && *seededFrom)
            ? [NSString stringWithUTF8String:seededFrom]
            : @"none documented (arms seeded at zero)";
        if (seeds && seedCount > 0) {
            /* documented-history priors ONLY (approximate counts, honestly
               labeled by seeded_from above) */
            for (int i = 0; i < seedCount; i++) {
                if (!seeds[i].arm || !seeds[i].outcome || seeds[i].count <= 0)
                    continue;
                NSMutableDictionary *a =
                    labb_mut(armOrder[[NSString stringWithUTF8String:seeds[i].arm]],
                             [NSMutableDictionary class],
                             [NSMutableDictionary dictionary]);
                armOrder[[NSString stringWithUTF8String:seeds[i].arm]] = a;
                a[[NSString stringWithUTF8String:seeds[i].outcome]] =
                    @((uint32_t)seeds[i].count);
            }
        }
        if (attrLineOut && attrLineCap > 0)
            snprintf(attrLineOut, (size_t)attrLineCap,
                     "ledger SEEDED (priors from documented history only): %s",
                     [(NSString *)dom[@"seeded_from"] UTF8String] ?: "(?)");
    } else {
        /* v1.1 arm-merge law: a probe may ADD arms in a later build (p110 v2
           added the leakgate-on/leakgate-off arm pair). The first-seen ledger
           keeps its arm_order, so newly registered arms are APPENDED with
           zeroed counts (UCB1 explores them first) instead of being silently
           lost to the fresh-only seed path. Order-preserving; capped at
           LABB_MAX_ARMS so Pick/Scores' fixed stat buffers stay in range.
           Existing order rows are also normalized so every order entry has a
           backing counts dict. */
        NSMutableArray *order = labb_mut(dom[@"arm_order"],
                                         [NSMutableArray class],
                                         [NSMutableArray array]);
        dom[@"arm_order"] = order;
        NSMutableDictionary *armsDict = labb_mut(dom[@"arms"],
                                                 [NSMutableDictionary class],
                                                 [NSMutableDictionary dictionary]);
        dom[@"arms"] = armsDict;
        for (int i = 0; i < armCount && order.count < LABB_MAX_ARMS; i++) {
            NSString *nm = [NSString stringWithUTF8String:arms[i] ?: ""];
            if (nm.length == 0) continue;
            if ([order indexOfObject:nm] != NSNotFound) continue;
            if ([armsDict objectForKey:nm] != nil) continue;
            armsDict[nm] = [NSMutableDictionary dictionary];
            [order addObject:nm];
        }
        for (int i = 0; i < armCount && i < (int)order.count; i++) {
            NSString *nm = [NSString stringWithUTF8String:arms[i] ?: ""];
            if (nm.length == 0 || [order indexOfObject:nm] == NSNotFound) continue;
            if ([armsDict objectForKey:nm] == nil) armsDict[nm] = [NSMutableDictionary dictionary];
        }
        while (order.count > LABB_MAX_ARMS) [order removeLastObject];
    }

    /* ---- dirty-boot attribution (the p099 v22 law, shared) ---- */
    uint64_t bootNow  = labb_boot_id();
    uint64_t bootPrev = [dom[@"boot_id"] isKindOfClass:[NSNumber class]]
                      ? [dom[@"boot_id"] unsignedLongLongValue] : 0;
    NSString *lastArm = [dom[@"last_arm"] isKindOfClass:[NSString class]]
                      ? dom[@"last_arm"] : nil;
    BOOL wasOpen = [dom[@"round_open"] boolValue];
    if (!fresh && lastArm.length > 0 && wasOpen) {
        BOOL bootChanged = (bootPrev != 0 && bootNow != 0 && bootPrev != bootNow);
        const char *oc = bootChanged ? (bootChangeOpen ?: "abort")
                                     : (sameBootOpen  ?: "abort");
        labb_bump(dom, lastArm, [NSString stringWithUTF8String:oc]);
        if (bootChanged) {
            ret = 1;
            if (attrLineOut && attrLineCap > 0)
                snprintf(attrLineOut, (size_t)attrLineCap,
                         "ATTRIBUTION: boot %llu -> %llu with the %s round "
                         "still open -> last session died mid-round -> %s "
                         "credited to %s",
                         (unsigned long long)bootPrev,
                         (unsigned long long)bootNow, lastArm.UTF8String, oc,
                         lastArm.UTF8String);
        } else {
            ret = 2;
            if (attrLineOut && attrLineCap > 0)
                snprintf(attrLineOut, (size_t)attrLineCap,
                         "ATTRIBUTION: %s round was open but the boot is "
                         "unchanged/unknown (%llu -> %llu) -> conservative %s "
                         "credited to %s",
                         lastArm.UTF8String,
                         (unsigned long long)bootPrev,
                         (unsigned long long)bootNow, oc, lastArm.UTF8String);
        }
    }
    dom[@"boot_id"] = @(bootNow);
    dom[@"round_open"] = @NO;

    labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);
    return ret;
}

static int labb_pick_impl(const char *domain, char *lineOut, int lineCap,
                          const char *label);

int LabBanditPick(const char *domain, char *lineOut, int lineCap) {
    return labb_pick_impl(domain, lineOut, lineCap, "bandit");
}

int LabBanditPick2(const char *domain, char *lineOut, int lineCap) {
    return labb_pick_impl(domain, lineOut, lineCap, "oracle");
}

/* v2 pick core: Thompson over the class-weighted Beta posterior (one
   draw per arm, crash-penalty inside rEff), with the boot-phase context:
   uptime < 10 min = flatten the posteriors (x0.35) = explore;
   uptime > 120 min = sharpen (x2.5) = exploit (the panic-cost law). */
static double labb_gamma_sample(double shape);
static double labb_beta_sample(double a, double b) {
    double g1 = labb_gamma_sample(a), g2 = labb_gamma_sample(b);
    return (g1 + g2) > 0 ? g1 / (g1 + g2) : 0.0;
}
/* Marsaglia-Tsang gamma (shape > 0); arc4random uniform [0,1) */
static double labb_gamma_sample(double shape) {
    double u = (double)arc4random() / 4294967296.0 + 1e-12;
    if (shape < 1.0)
        return labb_gamma_sample(shape + 1.0) * pow(u, 1.0 / shape);
    double d = shape - 1.0 / 3.0;
    double c = 1.0 / sqrt(9.0 * d);
    for (;;) {
        double u1 = (double)arc4random() / 4294967296.0 + 1e-12;
        double u2 = (double)arc4random() / 4294967296.0;
        double x = sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2);
        if (x <= -1.0 / c) continue;
        double v = pow(1.0 + c * x, 3.0);
        double u3 = (double)arc4random() / 4294967296.0;
        if (log(u3) < 0.5 * x * x + d * (1.0 - v + log(v)) && v > 0)
            return d * v;
    }
}

static int labb_pick_impl(const char *domain, char *lineOut, int lineCap,
                          const char *label) {
    if (lineOut && lineCap > 0) lineOut[0] = '\0';
    if (!domain || !*domain) return 0;

    int best = 0;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    NSArray *order = labb_mut(dom[@"arm_order"], [NSMutableArray class],
                              [NSMutableArray array]);
    dom[@"arm_order"] = order;
    NSMutableDictionary *arms = labb_mut(dom[@"arms"],
                                         [NSMutableDictionary class],
                                         [NSMutableDictionary dictionary]);
    dom[@"arms"] = arms;
    int n = (int)order.count;
    if (n > LABB_MAX_ARMS) n = LABB_MAX_ARMS;
    if (n == 0) {
        labb_save_locked(doc);
        os_unfair_lock_unlock(&g_labbLock);
        if (lineOut && lineCap > 0)
            snprintf(lineOut, (size_t)lineCap, "%s: (empty domain) (Thompson)", label);
        return 0;
    }

    struct timeval bt; size_t bl = sizeof bt;
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    double uptimeMin = -1.0;
    if (sysctl(mib, 2, &bt, &bl, NULL, 0) == 0)
        uptimeMin = difftime(time(NULL), bt.tv_sec) / 60.0;
    double ctxMul = 1.0;
    if (uptimeMin >= 0 && uptimeMin < 10.0)  ctxMul = 0.35;
    else if (uptimeMin > 120.0)              ctxMul = 2.5;

    double bestV = -1e300;
    for (int i = 0; i < n; i++) {
        if (labb_is_manual([(NSString *)order[i] UTF8String])) continue;
        double nn = 0, rr = 0;
        labb_arm_stats(arms, order[i], &nn, &rr);
        double pEff = rr < 0.0 ? 0.0 : (rr > 1.0 ? 1.0 : rr);
        double alpha = 1.0 + pEff * nn * ctxMul;
        double beta  = 1.0 + (1.0 - pEff) * nn * ctxMul;
        double d = labb_beta_sample(alpha, beta);
        if (d > bestV) { bestV = d; best = i; }
    }
    if (bestV == -1e300) best = 0;

    NSString *pick = order[best];
    dom[@"last_arm"] = pick;
    dom[@"round_open"] = @YES;
    dom[@"last_ctx_uptime_min"] = @(uptimeMin);
    NSMutableArray *h = labb_mut(dom[@"history"], [NSMutableArray class],
                                [NSMutableArray array]);
    dom[@"history"] = h;
    [h addObject:@{ @"t": LabLocalMilitaryNow() ?: @"?",
                    @"arm": pick, @"outcome": @"@pick" }];
    while (h.count > LABB_HIST_RING) [h removeObjectAtIndex:0];
    (void)labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);

    if (lineOut && lineCap > 0)
        snprintf(lineOut, (size_t)lineCap, "%s: %s (Thompson, boot=%dm)", label,
                 pick.UTF8String, uptimeMin >= 0 ? (int)uptimeMin : -1);
    return best;
}

const char *LabBanditArmName(const char *domain, int armIndex) {
    static __thread char nameBuf[64];
    nameBuf[0] = '\0';
    if (!domain || !*domain) return nameBuf;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSArray *order = labb_mut(labb_domain(doc, domain)[@"arm_order"],
                              [NSMutableArray class], [NSMutableArray array]);
    if (armIndex >= 0 && armIndex < (int)order.count) {
        NSString *nm = order[armIndex];
        strlcpy(nameBuf, nm.UTF8String ?: "", sizeof nameBuf);
    }
    os_unfair_lock_unlock(&g_labbLock);
    return nameBuf;
}

int LabBanditArmIndex(const char *domain, const char *armName) {
    if (!domain || !*domain || !armName || !*armName) return -1;
    int idx = -1;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSArray *order = labb_mut(labb_domain(doc, domain)[@"arm_order"],
                              [NSMutableArray class], [NSMutableArray array]);
    NSString *want = [NSString stringWithUTF8String:armName];
    for (int i = 0; i < (int)order.count; i++)
        if ([order[i] isKindOfClass:[NSString class]]
            && [order[i] isEqualToString:want]) { idx = i; break; }
    os_unfair_lock_unlock(&g_labbLock);
    return idx;
}

void LabBanditRecord(const char *domain, int armIndex, const char *outcome) {
    if (!domain || !*domain || !outcome || !*outcome) return;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    NSArray *order = labb_mut(dom[@"arm_order"], [NSMutableArray class],
                              [NSMutableArray array]);
    if (armIndex >= 0 && armIndex < (int)order.count) {
        labb_bump(dom, order[armIndex],
                  [NSString stringWithUTF8String:outcome]);
        dom[@"last_outcome"] = [NSString stringWithUTF8String:outcome];
    }
    (void)labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);
}

void LabBanditNote(const char *domain, const char *note) {
    if (!domain || !*domain) return;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    NSMutableArray *h = labb_mut(dom[@"history"], [NSMutableArray class],
                                 [NSMutableArray array]);
    dom[@"history"] = h;
    NSString *ns = (note && *note) ? ([NSString stringWithUTF8String:note] ?: @"") : nil;
    dom[@"last_note"] = ns ?: (id)[NSNull null];
    if (h.count && note && *note) {
        NSMutableDictionary *last =
            labb_mut(h.lastObject, [NSMutableDictionary class],
                     [NSMutableDictionary dictionary]);
        h[h.count - 1] = last;
        last[@"note"] = [NSString stringWithUTF8String:note] ?: @"";
    }
    (void)labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);
}

void LabBanditRoundClose(const char *domain, const char *summaryOutcome) {
    if (!domain || !*domain) return;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    dom[@"round_open"] = @NO;
    if (summaryOutcome && *summaryOutcome)
        dom[@"last_outcome"] = [NSString stringWithUTF8String:summaryOutcome];
    dom[@"boot_id"] = @(labb_boot_id());
    NSMutableArray *h = labb_mut(dom[@"history"], [NSMutableArray class],
                                 [NSMutableArray array]);
    dom[@"history"] = h;
    [h addObject:@{ @"t": LabLocalMilitaryNow() ?: @"?",
                    @"arm": dom[@"last_arm"] ?: @"?",
                    @"outcome": summaryOutcome && *summaryOutcome
                        ? [NSString stringWithUTF8String:summaryOutcome]
                        : @"@close" }];
    while (h.count > LABB_HIST_RING) [h removeObjectAtIndex:0];
    (void)labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);
}

int LabBanditScores(const char *domain, char *out, int cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!domain || !*domain || !out || cap <= 0) return -1;
    int used = 0;
    out[0] = '\0';
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    NSArray *order = labb_mut(dom[@"arm_order"], [NSMutableArray class],
                              [NSMutableArray array]);
    NSMutableDictionary *arms = labb_mut(dom[@"arms"],
                                         [NSMutableDictionary class],
                                         [NSMutableDictionary dictionary]);
    dom[@"arms"] = arms;
    double nArm[LABB_MAX_ARMS], mean[LABB_MAX_ARMS];
    double nTotal = 0;
    int n = (int)order.count;
    if (n > LABB_MAX_ARMS) n = LABB_MAX_ARMS;   /* fixed stat buffers (merge cap) */
    for (int i = 0; i < n; i++) {
        labb_arm_stats(arms, order[i], &nArm[i], &mean[i]);
        nTotal += nArm[i];
    }
    double N = nTotal > 1.0 ? nTotal : 2.0;
    for (int i = 0; i < n; i++) {
        double ucb = lumina_ucb1(mean[i], nArm[i], N);
        used += snprintf(out + used, (size_t)(cap - used), "%s%s n=%.0f mean=%.3f ucb=%.3f",
                         i ? " | " : "", [(NSString *)order[i] UTF8String] ?: "?",
                         nArm[i], mean[i], ucb);
        if (used >= cap) break;
    }
    os_unfair_lock_unlock(&g_labbLock);
    return used;
}
/* ---- v2 additions: class-weighted record + the cross-domain plan ---- */

void LabBanditRecordE(const char *domain, int armIndex,
                      const char *outcome, const char *evidenceClass) {
    if (!domain || !*domain || !outcome || !*outcome) return;
    const char *arm = LabBanditArmName(domain, armIndex);
    if (!arm) return;
    double w = labb_ev_weight(evidenceClass ? evidenceClass : LABB_E_DEVICE);

    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    if (doc) {
        NSMutableDictionary *doms = labb_mut(doc[@"domains"],
                                             [NSMutableDictionary class],
                                             [NSMutableDictionary dictionary]);
        doc[@"domains"] = doms;
        NSMutableDictionary *dom = labb_mut(doms[@(domain)],
                                            [NSMutableDictionary class],
                                            [NSMutableDictionary dictionary]);
        doms[@(domain)] = dom;
        if (dom) {
            NSString *key1 = [NSString stringWithFormat:@"%@:%@",
                @(evidenceClass ? evidenceClass : LABB_E_DEVICE), @(outcome)];
            NSMutableDictionary *arms = labb_mut(dom[@"arms"],
                                                 [NSMutableDictionary class],
                                                 [NSMutableDictionary dictionary]);
            dom[@"arms"] = arms;
            NSMutableDictionary *a = labb_mut(arms[@(arm)],
                                              [NSMutableDictionary class],
                                              [NSMutableDictionary dictionary]);
            arms[@(arm)] = a;
            double prev = [a[key1] isKindOfClass:[NSNumber class]]
                        ? [a[key1] doubleValue] : 0.0;
            a[key1] = @(prev + w);   /* the honest fractional evidence count */
            NSMutableArray *h = labb_mut(dom[@"history"],
                                         [NSMutableArray class],
                                         [NSMutableArray array]);
            dom[@"history"] = h;
            [h addObject:@{ @"t": LabLocalMilitaryNow() ?: @"?",
                            @"arm": @(arm), @"outcome": key1,
                            @"cls": @(evidenceClass ? evidenceClass : LABB_E_DEVICE) }];
            while (h.count > LABB_HIST_RING) [h removeObjectAtIndex:0];
            (void)labb_save_locked(doc);
        }
    }
    os_unfair_lock_unlock(&g_labbLock);
}

int LabBanditPlan(char *lineOut, int lineCap) {
    if (lineOut && lineCap > 0) lineOut[0] = '\0';
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSDictionary *doms = doc[@"domains"];
    int used = 0;
    if ([doms isKindOfClass:[NSDictionary class]]) {
        NSMutableArray *rows = [NSMutableArray array];
        for (NSString *d in doms) {
            NSDictionary *dom = doms[d];
            if (![dom isKindOfClass:[NSDictionary class]]) continue;
            NSArray *order = dom[@"arm_order"];
            NSDictionary *arms = dom[@"arms"];
            if (![order isKindOfClass:[NSArray class]] ||
                ![arms isKindOfClass:[NSDictionary class]]) continue;
            double bestV = -1e300; NSString *bestArm = nil; double bestN = 0;
            for (NSString *an in order) {
                if (labb_is_manual(an.UTF8String)) continue;
                double nn = 0, rr = 0;
                labb_arm_stats(arms, an, &nn, &rr);
                /* EV with exploration: the untried arm still ranks by mean
                   but the plan text carries n so the operator sees trust */
                double ev = rr;
                if (nn > 0 && 1.0 / sqrt(nn) > 0) ev = rr * (1.0 - 0.35 / sqrt(nn));
                else                           ev = rr;     /* untried = prior */
                if (ev > bestV) { bestV = ev; bestArm = an; bestN = nn; }
            }
            if (bestArm) {
                [rows addObject:@{ @"domain": d, @"arm": bestArm,
                                   @"ev": @(bestV), @"n": @(bestN) }];
            }
        }
        [rows sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            double ea = [a[@"ev"] doubleValue], eb = [b[@"ev"] doubleValue];
            return ea > eb ? NSOrderedAscending : (ea < eb ? NSOrderedDescending : NSOrderedSame);
        }];
        int cap = lineCap > 0 ? lineCap : 0;
        for (NSDictionary *r in rows) {
            char ln[192];
            int m = snprintf(ln, sizeof(ln), "plan: %-8s -> %-24s ev=%+.3f n=%.1f\n",
                             [r[@"domain"] UTF8String], [r[@"arm"] UTF8String],
                             [r[@"ev"] doubleValue], [r[@"n"] doubleValue]);
            if (m > 0 && used + m < cap - 1) {
                memcpy(lineOut + used, ln, (size_t)m);
                used += m;
            } else break;
        }
        if (lineOut && cap > 0) lineOut[used] = '\0';
    }
    os_unfair_lock_unlock(&g_labbLock);
    return used > 0;
}

int LabBanditRegister1(const char *domain, const char *arm,
                       const char *seededFrom,
                       const char *bootChangeOpen,
                       const char *sameBootOpen,
                       char *attrLineOut, int attrLineCap) {
    const char *a = arm ? arm : "main";
    const char *const arms[1] = { a };
    return LabBanditRegister(domain, arms, 1, NULL, 0, seededFrom,
                             bootChangeOpen, sameBootOpen,
                             attrLineOut, attrLineCap);
}

/* ---- v3 ("the Learner"): cold-start hint table, the deterministic
   individual-test advisor, and the feature-recorded history stream ---- */

/* Documented lab history ONLY (the logs' own next-step requests; the
   2026-11-15 guide's cold-start list). A hint is advisory text — it names
   the input the probe itself logged as its next experiment. */
static const char *labb_hint_locked(NSString *domain) {
    if ([domain isEqualToString:@"p109"] ||
        [domain isEqualToString:@"ane"])
        return "pid=1 (launchd) or the aned pid at structIn+0x8 (0x88 shape)";
    if ([domain isEqualToString:@"p114"])
        return "sel-8 input = the stable p159 pointer (not 0 / own-sid)";
    if ([domain isEqualToString:@"p159"])
        return "cross-feed the stable pointer into p114 sel-8 / p109 pid field";
    if ([domain isEqualToString:@"cscali"] ||
        [domain isEqualToString:@"lightsword"] ||
        [domain isEqualToString:@"lscalib"])
        return "untagged spray (drop the a11a marker); create sockets before other activity";
    if ([domain isEqualToString:@"p149"])
        return "capture panic PC + backtrace BEFORE force-quit; pair the p142 resolver";
    if ([domain isEqualToString:@"p143"] ||
        [domain isEqualToString:@"rocket"])
        return "kind=4 + 4-byte structIn (v6 law); Documents/p143_resid.txt knob";
    if ([domain isEqualToString:@"staleentry"] ||
        [domain isEqualToString:@"iogpu"])
        return "census sel-3 oracle is constant kr=0 on 0x750b — use the plant-new id only";
    if ([domain isEqualToString:@"p156"])
        return "blocked on kbase — needs a kernel-text pointer first";
    return NULL;
}

int LabBanditRecommendInput(const char *domain, char *out, int cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!domain || !*domain || !out || cap <= 0) return -1;

    int retIdx = -1;
    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    NSArray *order = labb_mut(dom[@"arm_order"], [NSMutableArray class],
                              [NSMutableArray array]);
    dom[@"arm_order"] = order;
    NSMutableDictionary *arms = labb_mut(dom[@"arms"],
                                         [NSMutableDictionary class],
                                         [NSMutableDictionary dictionary]);
    dom[@"arms"] = arms;

    NSString *line = nil;
    int n = (int)order.count;
    if (n > LABB_MAX_ARMS) n = LABB_MAX_ARMS;

    /* count scored, non-manual arms: 2+ = a real input choice to rank */
    int scored = 0;
    for (int i = 0; i < n; i++) {
        if (labb_is_manual([(NSString *)order[i] UTF8String])) continue;
        double nn = 0, rr = 0;
        labb_arm_stats(arms, order[i], &nn, &rr);
        if (nn > 0) scored++;
    }

    if (scored >= 2) {
        /* deterministic UCB1 rank over the feature arms — reproducible per
           the guide ("display Recommended input", never a dice roll) */
        double bestU = -1e300; int bestI = -1;
        double nTotal = 0;
        double nArm[LABB_MAX_ARMS], mean[LABB_MAX_ARMS];
        for (int i = 0; i < n; i++) {
            labb_arm_stats(arms, order[i], &nArm[i], &mean[i]);
            nTotal += nArm[i];
        }
        double N = nTotal > 1.0 ? nTotal : 2.0;
        for (int i = 0; i < n; i++) {
            if (labb_is_manual([(NSString *)order[i] UTF8String])) continue;
            if (nArm[i] <= 0) continue;
            double u = lumina_ucb1(mean[i], nArm[i], N);
            if (u > bestU) { bestU = u; bestI = i; }
        }
        if (bestI >= 0) {
            line = [NSString stringWithFormat:
                @"recommend: %@ (UCB1 n=%.1f mean=%.3f)",
                order[bestI], nArm[bestI], mean[bestI]];
            retIdx = bestI;
        }
    }

    if (!line) {
        /* cold start: single/unknown arm — the domain's documented hint
           (or the honest no-hint line). Single registered arm still
           returns its index 0 (there is nothing else to run). */
        NSString *dn = [NSString stringWithUTF8String:domain];
        const char *h = labb_hint_locked(dn);
        if (h) line = [NSString stringWithFormat:
            @"recommend: %s (cold-start)", h];
        else    line = @"recommend: main (cold-start — no documented hint yet)";
        retIdx = n >= 1 ? 0 : -1;
    }

    dom[@"last_recommend"] = line;   /* fsync'd with the next save */
    (void)labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);

    int used = snprintf(out, (size_t)cap, "%s", line.UTF8String ?: "");
    (void)used;
    return retIdx;
}

void LabBanditRecordFeat(const char *domain, int armIndex,
                         const char *outcome, const char *evidenceClass,
                         const LabBanditFeat *fe, int featCount) {
    if (!domain || !*domain || !outcome || !*outcome) return;
    const char *arm = LabBanditArmName(domain, armIndex);
    if (!arm || !*arm) return;
    const char *cls = (evidenceClass && *evidenceClass)
                    ? evidenceClass : LABB_E_DEVICE;
    double w = labb_ev_weight(cls);

    os_unfair_lock_lock(&g_labbLock);
    NSMutableDictionary *doc = labb_load();
    NSMutableDictionary *dom = labb_domain(doc, domain);
    NSString *key1 = [NSString stringWithFormat:@"%@:%@", @(cls), @(outcome)];
    NSMutableDictionary *arms = labb_mut(dom[@"arms"],
                                         [NSMutableDictionary class],
                                         [NSMutableDictionary dictionary]);
    dom[@"arms"] = arms;
    NSMutableDictionary *a = labb_mut(arms[@(arm)],
                                      [NSMutableDictionary class],
                                      [NSMutableDictionary dictionary]);
    arms[@(arm)] = a;
    double prev = [a[key1] isKindOfClass:[NSNumber class]]
                ? [a[key1] doubleValue] : 0.0;
    a[key1] = @(prev + w);              /* the honest fractional count */

    /* the correlation stream: feature pairs on the history row + the
       domain's last_feats mirror (bounded; verbatim values) */
    NSMutableDictionary *row = [NSMutableDictionary dictionary];
    row[@"t"]    = LabLocalMilitaryNow() ?: @"?";
    row[@"arm"]  = @(arm);
    row[@"outcome"] = key1;
    row[@"cls"]  = @(cls);
    if (fe && featCount > 0) {
        NSMutableDictionary *lf = [NSMutableDictionary dictionary];
        for (int i = 0; i < featCount && i < 16; i++) {
            if (!fe[i].k || !fe[i].v) continue;
            NSString *k = [NSString stringWithFormat:@"feat:%s", fe[i].k];
            row[k] = [NSString stringWithUTF8String:fe[i].v] ?: @"?";
            lf[[NSString stringWithUTF8String:fe[i].k] ?: @"?"] = row[k];
        }
        dom[@"last_feats"] = lf;
    }
    NSMutableArray *h = labb_mut(dom[@"history"], [NSMutableArray class],
                                 [NSMutableArray array]);
    dom[@"history"] = h;
    [h addObject:row];
    while (h.count > LABB_HIST_RING) [h removeObjectAtIndex:0];
    (void)labb_save_locked(doc);
    os_unfair_lock_unlock(&g_labbLock);
}
