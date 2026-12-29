// P221M2PitchProbe.m — p221: 17PM (iPhone18,2 / 24C65 ONLY) AppleM2ScalerCSCDriver B2 unarmed probe.
//
// Static ground truth on 24C65 (notes 322 B.2 + 329 B2 + IOSurfaceAccelerator dylib disasm):
//   - Service "AppleM2ScalerCSCDriver" IOServiceOpen types 0/1 kr=0 DEVICE-PROVEN on 17PM.
//   - Table 48B rows at 0x8117648: sel 1 user_transform_surface (VAR structIn -> wrapper 0x910fec4 clamps
//     min(size, 0x1b0) into zeroed 432B stack buf, calls inner 0x910f8c0; stack_in+8 == 0 takes 0x910f938 path
//     to 0x9152b64). Requires [UC+0x164]==0. structOut = NULL / 0.
//   - stack_in minimal grammar from userspace _prepareTransformBuffersAndOptions (IOSurfaceAccelerator):
//       +0x00 u32 = IOSurfaceGetID(src), +0x04 u32 = IOSurfaceGetID(dst)
//       +0x48 u32 = srcWidth, +0x4c u32 = srcHeight, +0x70 u32 = dstWidth, +0x74 u32 = dstHeight
//       +0x20 u64 flags (Apple default sets 0x1000 when option flags absent), +0x08 u64 = 0.
//   - Note 329 pitch source (VERIFIED STATIC): desc pitches come from IOSurface bytesPerRow
//     (luma desc+0x18 <- 0x9138f08 from plane0 bytesPerRow getter, chroma desc+0x1c, alpha desc+0x2b0).
//     24C65 validateDimensions (0x913dee0) & validateAddressingFormat (0x90f5b34) lack 27.4b1 DMA stride cap.
//
// CRASH-SAFE DESIGN: pitches come from IOSurfaceBytesPerRow on OUR OWN destination surfaces whose
// allocation spans bpr*height with SMALL height (16) — every row at ANY offset up to bpr*height lies
// inside fully IOSurface-mapped pages owned by us. We NEVER request unmapped pitches or free surfaces.
// Observable = kr acceptance AND which byte offsets inside dst changed (row-landing stride vs bpr mismatch).
// Timeout-guarded per call (15s) leaving conn open on timeout. Kill p221_noarm.txt before once-latch/log open.
// Strict SKU iPhone18,2/24C65. hasKread=NO.

#import "P221M2PitchProbe.h"
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

typedef CFMutableDictionaryRef (*fn_match)(const char *);
typedef uint32_t (*fn_get_svc)(mach_port_t, CFMutableDictionaryRef);
typedef int (*fn_open)(uint32_t, mach_port_t, uint32_t, uint32_t *);
typedef int (*fn_close)(uint32_t);
typedef int (*fn_rel)(uint32_t);
typedef int (*fn_call_method)(uint32_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
                              uint64_t *, uint32_t *, void *, size_t *);
typedef void *(*fn_surf_create)(CFDictionaryRef);
typedef uint32_t (*fn_surf_id)(void *);
typedef void *(*fn_surf_base)(void *);
typedef size_t (*fn_surf_bpr)(void *);
typedef int (*fn_surf_lock)(void *, uint32_t, uint32_t *);

static fn_open p221_open;
static fn_close p221_close;
static fn_rel p221_rel;
static fn_call_method p221_call_m;
static fn_surf_create p221_sc;
static fn_surf_id p221_sid;
static fn_surf_base p221_base;
static fn_surf_bpr p221_bpr;
static fn_surf_lock p221_lock, p221_unlock;

static int p221_fd = -1;
static int p221_abort = 0;

static void p221_log(NSString *fmt, ...) {
    if (p221_fd < 0) return;
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSData *d = [[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (!d.length) return;
    ssize_t w = write(p221_fd, d.bytes, d.length);
    (void)w;
    (void)fcntl(p221_fd, F_FULLFSYNC);
}

@interface P221CallBox : NSObject
@property (nonatomic, assign) uint32_t conn;
@property (nonatomic, strong) NSData *inD;
@property (nonatomic, assign) int kr;
@end
@implementation P221CallBox
@end

static int p221_raw_sel1_timed(uint32_t conn, NSData *inD) {
    if (!conn || p221_abort) return 0xdead0000;
    P221CallBox *box = [P221CallBox new];
    box.conn = conn; box.inD = inD;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        uint32_t scIn = 0, scOut = 0; uint64_t sIn[2] = {0,0}, sOut[2] = {0,0};
        box.kr = p221_call_m(box.conn, 1, sIn, scIn, box.inD.bytes, box.inD.length, sOut, &scOut, NULL, NULL);
        dispatch_semaphore_signal(sem);
    });
    long t = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15LL * NSEC_PER_SEC));
    if (t != 0) {
        p221_abort = 1;
        p221_log(@"  [sel1] TIMEOUT after 15s — setting abort flag and leaving connection open for safety");
        return (int)0xffffffffu;
    }
    return box.kr;
}

static void *p221_make_surf(int w, int h, int bpr) {
    if (!p221_sc) return NULL;
    NSDictionary *d = @{@"IOSurfaceWidth": @(w), @"IOSurfaceHeight": @(h),
                        @"IOSurfacePixelFormat": @(0x42475241u), @"IOSurfaceBytesPerRow": @(bpr)}; // 'BGRA'
    return p221_sc((__bridge CFDictionaryRef)d);
}

static void p221_fill_pattern(void *s, int h, uint8_t seed) {
    if (!s || !p221_lock || !p221_unlock || !p221_base) return;
    uint32_t sd = 0;
    if (p221_lock(s, 0, &sd) == 0) {
        uint8_t *b = (uint8_t *)p221_base(s);
        size_t bpr = p221_bpr ? p221_bpr(s) : 256;
        if (b) {
            for (int y = 0; y < h; y++) {
                uint8_t *row = b + (size_t)y * bpr;
                for (int x = 0; x < 256; x++) row[x] = (uint8_t)(seed + y*7 + (x & 0x3f));
            }
        }
        p221_unlock(s, 0, &sd);
    }
}

static void p221_fill_sentinel(void *s, int h) {
    if (!s || !p221_lock || !p221_unlock || !p221_base) return;
    uint32_t sd = 0;
    if (p221_lock(s, 0, &sd) == 0) {
        uint8_t *b = (uint8_t *)p221_base(s);
        size_t bpr = p221_bpr ? p221_bpr(s) : 256;
        if (b) for (int y = 0; y < h; y++) memset(b + (size_t)y*bpr, 0xEE, bpr);
        p221_unlock(s, 0, &sd);
    }
}

static NSData *p221_make_stack(uint32_t srcID, uint32_t dstID, uint32_t sw, uint32_t sh, uint32_t dw, uint32_t dh, uint64_t flags) {
    NSMutableData *d = [NSMutableData dataWithLength:0x1b0];
    uint8_t *p = (uint8_t *)d.mutableBytes;
    memcpy(p + 0x00, &srcID, 4);
    memcpy(p + 0x04, &dstID, 4);
    memcpy(p + 0x48, &sw, 4);
    memcpy(p + 0x4c, &sh, 4);
    memcpy(p + 0x70, &dw, 4);
    memcpy(p + 0x74, &dh, 4);
    memcpy(p + 0x20, &flags, 8);   // stack_in+8 stays 0 -> 0x910f938 path
    return d;
}

static void p221_run_raw_case(uint32_t conn, NSString *label, void *src, void *dst, int h) {
    if (!src || !dst) { p221_log(@"  case %@ SKIP null surface", label); return; }
    uint32_t sidSrc = p221_sid(src), sidDst = p221_sid(dst);
    size_t sbpr = p221_bpr ? p221_bpr(src) : 256;
    size_t dbpr = p221_bpr ? p221_bpr(dst) : 256;
    p221_fill_pattern(src, h, 0x21);
    p221_fill_sentinel(dst, h);

    NSData *st = p221_make_stack(sidSrc, sidDst, 64, (uint32_t)h, 64, (uint32_t)h, 0x1000);
    int kr = p221_raw_sel1_timed(conn, st);

    // Scan destination plane bytes across bpr*h (all inside mapped IOSurface alloc)
    size_t span = dbpr * (size_t)h;
    int nonSent = 0;
    long minOff = -1, maxOff = -1;
    NSMutableArray<NSString *> *segStarts = [NSMutableArray array];
    BOOL prevChanged = NO;
    if (p221_lock && p221_unlock && p221_base) {
        uint32_t sd = 0;
        if (p221_lock(dst, 0, &sd) == 0) {
            uint8_t *b = (uint8_t *)p221_base(dst);
            if (b) {
                for (size_t i = 0; i < span; i++) {
                    BOOL ch = (b[i] != 0xEE);
                    if (ch) {
                        nonSent++;
                        if (minOff < 0) minOff = (long)i;
                        maxOff = (long)i;
                        if (!prevChanged && segStarts.count < 10) [segStarts addObject:[NSString stringWithFormat:@"0x%zx(ratio %.2f)", i, (double)i/(double)dbpr]];
                    }
                    prevChanged = ch;
                }
            }
            p221_unlock(dst, 0, &sd);
        }
    }
    p221_log(@"  sel1 %-42s conn=0x%x srcID=%u dstID=%u srcBPR=%zu dstBPR=%zu -> kr=0x%08x | dst nonEE=%d minChOff=%ld maxChOff=%ld segStarts=%@",
             label.UTF8String, conn, sidSrc, sidDst, sbpr, dbpr, (unsigned)kr, nonSent, minOff, maxOff, segStarts);
}

@implementation P221M2PitchProbe

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSFileManager *fm = NSFileManager.defaultManager;
    if ([fm fileExistsAtPath:[docs stringByAppendingPathComponent:@"p221_noarm.txt"]]) {
        return @"p221 KILLED by Documents/p221_noarm.txt (before log open). hasKread=NO";
    }
    static int s_p221_once = 0;
    if (s_p221_once) return @"p221 already ran in this process — force-quit before re-run (log NOT wiped). hasKread=NO";
    s_p221_once = 1;

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);

    p221_fd = open([[docs stringByAppendingPathComponent:@"p221_m2_pitch_log.txt"] UTF8String],
                   O_CREAT | O_APPEND | O_WRONLY, 0644);
    p221_log(@"=== P221 AppleM2ScalerCSCDriver B2 mapped-pitch probe (24C65 only, unarmed, footprints fully mapped) ===");
    p221_log(@"IDENT device=%s os=%s hasKread=NO", machn, osv);
    if (strcmp(machn, "iPhone18,2") != 0 || strcmp(osv, "24C65") != 0) {
        p221_log(@"SKU gate: only iPhone18,2/24C65 (got %s/%s) — skipped. hasKread=NO", machn, osv);
        close(p221_fd); p221_fd = -1;
        return [NSString stringWithFormat:@"p221 skipped SKU %s/%s. hasKread=NO", machn, osv];
    }

    void *hI = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW | RTLD_LOCAL);
    p221_open = (fn_open)dlsym(hI, "IOServiceOpen");
    p221_close = (fn_close)dlsym(hI, "IOServiceClose");
    p221_rel = (fn_rel)dlsym(hI, "IOObjectRelease");
    p221_call_m = (fn_call_method)dlsym(hI, "IOConnectCallMethod");
    fn_match p_match = (fn_match)dlsym(hI, "IOServiceMatching");
    fn_get_svc p_get = (fn_get_svc)dlsym(hI, "IOServiceGetMatchingService");
    void *hS = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_NOW | RTLD_LOCAL);
    p221_sc = (fn_surf_create)dlsym(hS, "IOSurfaceCreate");
    p221_sid = (fn_surf_id)dlsym(hS, "IOSurfaceGetID");
    p221_base = (fn_surf_base)dlsym(hS, "IOSurfaceGetBaseAddress");
    p221_bpr = (fn_surf_bpr)dlsym(hS, "IOSurfaceGetBytesPerRow");
    p221_lock = (fn_surf_lock)dlsym(hS, "IOSurfaceLock");
    p221_unlock = (fn_surf_lock)dlsym(hS, "IOSurfaceUnlock");

    uint32_t svc = p_get ? p_get(0, p_match("AppleM2ScalerCSCDriver")) : 0;
    if (!svc && p_get) svc = p_get(mach_task_self(), p_match("AppleM2ScalerCSCDriver"));
    p221_log(@"AppleM2ScalerCSCDriver svc=0x%x", (unsigned)svc);
    uint32_t c0 = 0, c1 = 0;
    int kr0 = svc ? p221_open(svc, mach_task_self(), 0, &c0) : -1;
    int kr1 = svc ? p221_open(svc, mach_task_self(), 1, &c1) : -1;
    p221_log(@"IOServiceOpen type0 kr=0x%08x c=0x%x | type1 kr=0x%08x c=0x%x", (unsigned)kr0, (unsigned)c0, (unsigned)kr1, (unsigned)c1);

    // Source surface 64x16 normal bpr=256 (src height 16; cases pass dst height h <= 16 — use matching src height per case? Keep src surface height 16 and pass dst h — for small h use src full dims 16x? Better: build dedicated src per h bucket)
    // Simpler & exact: create src per distinct height h used so stack dims match both src and dst surfaces exactly.
    NSMutableArray *pitchNums = [NSMutableArray arrayWithObjects:@256, @1024, @4096, @8192, @16384, @32768, @65536, @131072, @262144, nil];
    NSString *pfPath = [docs stringByAppendingPathComponent:@"p221_pitches.plist"];
    if ([fm fileExistsAtPath:pfPath]) {
        id pl = [NSPropertyListSerialization propertyListWithData:[NSData dataWithContentsOfFile:pfPath] options:0 format:nil error:nil];
        if ([pl isKindOfClass:[NSArray class]] && [(NSArray *)pl count] > 0) {
            NSMutableArray *tmp = [NSMutableArray array];
            for (id e in (NSArray *)pl) {
                int p = [e isKindOfClass:[NSString class]] ? (int)strtol([(NSString *)e UTF8String], NULL, 0) : [e intValue];
                if (p >= 256 && p <= 1048576) [tmp addObject:@(p)];
            }
            if (tmp.count) pitchNums = tmp;
        }
        p221_log(@"Loaded AFC p221_pitches.plist -> %lu pitch values", (unsigned long)pitchNums.count);
    }

    // Run extended pitch matrix on t0 (and first 3 on t1 for cross-type parity)
    uint32_t conns[2] = { c0, c1 };
    const char *cn[2] = { "t0", "t1" };
    NSUInteger maxN = MIN(pitchNums.count, (NSUInteger)24);
    for (int t = 0; t < 2; t++) {
        uint32_t c = conns[t];
        if (!c) continue;
        NSUInteger limit = (t == 0) ? maxN : MIN(maxN, (NSUInteger)3);
        p221_log(@"-- raw sel1 matrix on conn %s (0x%x), cases=%lu --", cn[t], c, (unsigned long)limit);
        for (NSUInteger pi = 0; pi < limit && !p221_abort; pi++) {
            int bpr = [pitchNums[pi] intValue];
            // adaptive height so mapped span bpr*h <= ~512KB (min h=4)
            int h = 16;
            if (bpr * h > 524288) h = 8;
            if (bpr * h > 524288) h = 4;
            void *srcH = p221_make_surf(64, h, 256);
            void *dst = p221_make_surf(64, h, bpr);
            size_t actualBpr = (dst && p221_bpr) ? p221_bpr(dst) : 0;
            p221_log(@"  created dst bpr=%d h=%d surface=%p actualBPR=%zu (mapped span=%zu) src=%p", bpr, h, dst, actualBpr, actualBpr*h, srcH);
            NSString *lbl = [NSString stringWithFormat:@"%s dstBPR=%d w64 h%d", cn[t], bpr, h];
            p221_run_raw_case(c, lbl, srcH, dst, h);
            if (dst) CFRelease(dst);
            if (srcH) CFRelease(srcH);
        }
        // flags=0 baseline on small control surface 64x16 bpr=256
        if (!p221_abort) {
            void *srcB = p221_make_surf(64, 16, 256);
            void *dstN = p221_make_surf(64, 16, 256);
            if (dstN && srcB) {
                uint8_t stBuf[0x1b0]; memset(stBuf, 0, sizeof(stBuf));
                uint32_t sID = p221_sid(srcB), dID = p221_sid(dstN), w = 64, hh = 16;
                memcpy(stBuf+0, &sID, 4); memcpy(stBuf+4, &dID, 4);
                memcpy(stBuf+0x48, &w, 4); memcpy(stBuf+0x4c, &hh, 4);
                memcpy(stBuf+0x70, &w, 4); memcpy(stBuf+0x74, &hh, 4);
                p221_fill_pattern(srcB, 16, 0x33); p221_fill_sentinel(dstN, 16);
                int kr = p221_raw_sel1_timed(c, [NSData dataWithBytes:stBuf length:sizeof(stBuf)]);
                p221_log(@"  sel1 %s flags=0 baseline dstBPR=256 -> kr=0x%08x", cn[t], (unsigned)kr);
            }
            if (dstN) CFRelease(dstN);
            if (srcB) CFRelease(srcB);
        }
    }

    // Framework reference path: IOSurfaceAcceleratorCreate + IOSurfaceAcceleratorTransformSurface (benign 64x16)
    typedef int (*fn_acc_create)(void *, void *, void **);
    typedef int (*fn_acc_trans)(void *, void *, void *, void *, void *, void *);
    fn_acc_create pAccCreate = hS ? (fn_acc_create)dlsym(hS, "IOSurfaceAcceleratorCreate") : NULL;
    fn_acc_trans pAccTrans = hS ? (fn_acc_trans)dlsym(hS, "IOSurfaceAcceleratorTransformSurface") : NULL;
    p221_log(@"Framework dlsym IOSurfaceAcceleratorCreate=%p TransformSurface=%p", pAccCreate, pAccTrans);
    if (pAccCreate && pAccTrans) {
        void *src = p221_make_surf(64, 16, 256);
        void *acc = NULL;
        int krc = pAccCreate(NULL, NULL, &acc);
        void *dstF = p221_make_surf(64, 16, 256);
        p221_fill_pattern(src, 16, 0x55);
        p221_fill_sentinel(dstF, 16);
        int krt = -1;
        if (krc == 0 && acc && dstF) {
            krt = pAccTrans(acc, src, dstF, (__bridge void *)@{}, NULL, NULL);
        }
        int nonEE = 0;
        if (dstF && p221_base) {
            size_t bpr = p221_bpr(dstF);
            uint8_t *b = (uint8_t *)p221_base(dstF);
            for (int y = 0; y < 16; y++) for (size_t x = 0; x < 256; x++) if (b[y*bpr + x] != 0xEE) nonEE++;
        }
        p221_log(@"Framework baseline Create kr=0x%x acc=%p TransformSurface kr=0x%x dst nonEE=%d (note: framework may use queue/alt selector path; raw sel1 above is the direct user_transform_surface call)", krc, acc, krt, nonEE);
        if (dstF) CFRelease(dstF);
        if (src) CFRelease(src);
    }
    if (c0 && !p221_abort) p221_close(c0);
    if (c1 && !p221_abort) p221_close(c1);
    if (svc && p221_rel) p221_rel(svc);
    p221_log(@"DONE p221 unarmed (all pitches from real IOSurface bytesPerRow inside mapped own dst allocations; no unmapped DART footprints). hasKread=NO. Log p221_m2_pitch_log.txt");
    close(p221_fd); p221_fd = -1;
    return [NSString stringWithFormat:@"p221 done (17PM M2Scaler mapped-pitch oracle). hasKread=NO. Log p221_m2_pitch_log.txt"];
}

@end
