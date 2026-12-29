// P219JpegA2Bridge.m — p219: 17PM (iPhone18,2 / 24C65 ONLY) AppleJPEGDriver A2 exact-table bridge.
// Connects old P008 (dest 0x2cc wall on sel4/sel5) and p106 (0x50 struct -> size-gate 0x2c2 on sel5)
// to the 24C65 table 0x8105288 verified in note 322 A2:
//   sel0 stub sin=0/sout=0 (kr=0), sel1 startDecoder sin=88/sout=88, sel2 stub sin=0/sout=0,
//   sel3 startEncoder sin=88/sout=88, sel4 startEncoderExt sin=4096/sout=4096,
//   sel5 startDecoderExt sin=4096/sout=4096, sel6/7 2024 sin=3488/sout=3488, sel8/9 gated (UC+0x108).
// Static trace on 24C65 (startDecoder 0x9080524 + setup 0x907f86c + validation 0x90a2f10):
//   - user in+0x00 (u32) -> JpegRequest+0x2ac = IOSurface ID #1 (looked up via driver IOSurfaceRoot+0x148 into req+0x2b8; its width/height bound in+0x14/in+0x18)
//   - user in+0x08 (u32) -> JpegRequest+0x2b0 = IOSurface ID #2 (looked up into req+0x2c0)
//   - user in+0x14 (u32) -> req+0x428 (dim A: >=4 and <65536, <= surfaceWidth), in+0x18 (u32) -> req+0x42c (dim B: >=2 and <65536, <= surfaceHeight)
//   - user in+0x24 / in+0x28 (u32) -> req+0x450 / req+0x454 (offsets added to dim A/B, must be <8192 and sum <= plane dim) -> set BOTH 0!
//   - user in+0x20 (byte flags: bit0/1/2 -> req+0x310/0x312/0x314) -> set 0 (skips special '420f'/'420v' branch at 0x907f9b0)
//   - user in+0x2c (u32 subsample enum 0..4) -> set 0
//   - user in+0x30 (qword async token; [in+0x30]==0 -> SYNCHRONOUS path, JpegRequest freed cleanly on completion) -> set 0
// IOSurfaces created fresh in OUR task and left UNLOCKED in userland before startDecoder so kernel can lock them cleanly.
// AFC-overridable Documents/p219_cases.plist (array of {label, sel, sinSize, soutSize, fields:{offStr:val}, s0At, s1At}) runs instead of defaults when present — iterate fields without IPA rebuild!
// Kill p219_noarm.txt before O_TRUNC; s_p219_once once-latch before O_TRUNC. Strict SKU gate iPhone18,2/24C65. hasKread=NO.

#import "P219JpegA2Bridge.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int p219_fd = -1;
static void p219_log(NSString *fmt, ...) {
    if (p219_fd < 0) return;
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSData *d = [[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (d.length) { ssize_t w = write(p219_fd, d.bytes, d.length); (void)w; fcntl(p219_fd, F_FULLFSYNC); }
}

typedef CFMutableDictionaryRef (*fn_match)(const char *);
typedef uint32_t (*fn_get_svc)(mach_port_t, CFMutableDictionaryRef);
typedef int (*fn_open)(uint32_t, mach_port_t, uint32_t, uint32_t *);
typedef int (*fn_close)(uint32_t);
typedef int (*fn_rel)(uint32_t);
typedef int (*fn_call_method)(uint32_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
                              uint64_t *, uint32_t *, void *, size_t *);
static fn_open p_open; static fn_close p_close; static fn_rel p_rel; static fn_call_method p_call_m;

typedef void *(*fn_surf_create)(CFDictionaryRef);
typedef uint32_t (*fn_surf_id)(void *);
typedef void *(*fn_surf_base)(void *);
typedef int (*fn_surf_lock)(void *, uint32_t, uint32_t *);

static fn_surf_create p_sc; static fn_surf_id p_sid; static fn_surf_base p_sbase;
static fn_surf_lock p_slock, p_sunlock;

static NSString *p219_hexbytes(const uint8_t *b, size_t n, size_t cap) {
    if (n > cap) n = cap;
    NSMutableString *ms = [NSMutableString string];
    for (size_t i = 0; i < n; i++) [ms appendFormat:@"%02x", b[i]];
    return ms;
}

static void p219_run_case(uint32_t conn, NSString *label, uint32_t sel, NSMutableData *inD, NSMutableData *outD) {
    if (!conn) { p219_log(@"  case %@ SKIP no conn", label); return; }
    size_t isz = inD.length, osz = outD.length;
    uint8_t *ib = isz ? (uint8_t *)inD.mutableBytes : NULL;
    uint8_t *ob = osz ? (uint8_t *)outD.mutableBytes : NULL;
    uint32_t scIn = 0, scOut = 0; uint64_t sIn[2] = {0,0}, sOut[2] = {0,0};
    int kr = p_call_m(conn, sel, sIn, scIn, ib, isz, sOut, &scOut, ob, &osz);
    int changed = 0, nonzero = 0;
    if (outD.length) {
        // compare against sentinel 0xAA stored before call: count bytes != 0xAA
        const uint8_t *cur = (const uint8_t *)outD.bytes;
        size_t lim = (size_t)outD.length < 512 ? (size_t)outD.length : 512;
        for (size_t i = 0; i < lim; i++) { if (cur[i] != 0xAA) changed++; if (cur[i]) nonzero++; }
    }
    NSString *h = osz > 0 ? p219_hexbytes((const uint8_t *)outD.bytes, MIN(osz, (size_t)48), 48) : @"";
    p219_log(@"  case %@ sel=%u sin=%lu sout(cap)=%lu -> kr=0x%08x retOsz=%lu changed(~AA in first512)=%d nonZero=%d outFirst48=%@",
             label, (unsigned)sel, (unsigned long)isz, (unsigned long)outD.length, (unsigned)kr, (unsigned long)osz, changed, nonzero, h);
}

static NSMutableData *p219_base88(uint32_t id0, uint32_t id1) {
    NSMutableData *d = [NSMutableData dataWithLength:88];
    uint8_t *p = (uint8_t *)d.mutableBytes;
    uint32_t v;
    v = id0; memcpy(p + 0x00, &v, 4);  // surface ID #1 -> req+0x2ac
    v = 0;    memcpy(p + 0x04, &v, 4);
    v = id1;  memcpy(p + 0x08, &v, 4); // surface ID #2 -> req+0x2b0
    v = 0;    memcpy(p + 0x0c, &v, 4);
    v = 64;   memcpy(p + 0x14, &v, 4); // dim A -> req+0x428
    v = 64;   memcpy(p + 0x18, &v, 4); // dim B -> req+0x42c
    p[0x20] = 0;                       // flags byte
    v = 0;    memcpy(p + 0x24, &v, 4); // crop/offset A = 0
    v = 0;    memcpy(p + 0x28, &v, 4); // crop/offset B = 0
    v = 0;    memcpy(p + 0x2c, &v, 4); // subsample enum 0
    uint64_t z = 0; memcpy(p + 0x30, &z, 8); // sync token = 0 (sync path)
    memcpy(p + 0x38, &z, 8); memcpy(p + 0x40, &z, 8);
    v = 0x100; memcpy(p + 0x48, &v, 4); // modest field (req+0x538)
    return d;
}

static void *p219_make_surface(int w, int h, uint32_t fourcc, int bpr) {
    NSNumber *wn = @(w), *hn = @(h), *pn = @(fourcc), *bn = @(bpr);
    NSDictionary *d = @{@"IOSurfaceWidth": wn, @"IOSurfaceHeight": hn,
                        @"IOSurfacePixelFormat": pn, @"IOSurfaceBytesPerRow": bn};
    void *s = p_sc((__bridge CFDictionaryRef)d);
    return s;
}

@implementation P219JpegA2Bridge

+ (NSString *)tap {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if ([NSFileManager.defaultManager fileExistsAtPath:[docs stringByAppendingPathComponent:@"p219_noarm.txt"]]) {
        return @"p219 KILLED by p219_noarm.txt before log open. hasKread=NO";
    }
    static int s_p219_once = 0;
    if (s_p219_once) return @"p219 already ran in this process — force-quit before re-run (log NOT wiped). hasKread=NO";
    s_p219_once = 1;

    char osv[32] = "?", machn[64] = "?";
    size_t lo = sizeof(osv), lm = sizeof(machn);
    sysctlbyname("kern.osversion", osv, &lo, NULL, 0);
    sysctlbyname("hw.machine", machn, &lm, NULL, 0);
    p219_fd = open([[docs stringByAppendingPathComponent:@"p219_jpeg_a2_log.txt"] UTF8String],
                   O_CREAT | O_TRUNC | O_WRONLY, 0644);
    p219_log(@"=== P219 AppleJPEGDriver A2 bridge (exact 24C65 table sizes + own unlocked IOSurfaces) ===");
    p219_log(@"IDENT device=%s os=%s hasKread=NO", machn, osv);
    if (strcmp(machn, "iPhone18,2") != 0 || strcmp(osv, "24C65") != 0) {
        p219_log(@"SKU gate: iPhone18,2/24C65 only (got %s/%s) — skipped. hasKread=NO", machn, osv);
        close(p219_fd); p219_fd = -1;
        return [NSString stringWithFormat:@"p219 skipped SKU %s/%s. hasKread=NO", machn, osv];
    }

    void *hI = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW | RTLD_LOCAL);
    fn_match p_match = (fn_match)dlsym(hI, "IOServiceMatching");
    fn_get_svc p_get = (fn_get_svc)dlsym(hI, "IOServiceGetMatchingService");
    p_open = (fn_open)dlsym(hI, "IOServiceOpen");
    p_close = (fn_close)dlsym(hI, "IOServiceClose");
    p_rel = (fn_rel)dlsym(hI, "IOObjectRelease");
    p_call_m = (fn_call_method)dlsym(hI, "IOConnectCallMethod");
    void *hS = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_NOW | RTLD_LOCAL);
    p_sc = (fn_surf_create)dlsym(hS, "IOSurfaceCreate");
    p_sid = (fn_surf_id)dlsym(hS, "IOSurfaceGetID");
    p_sbase = (fn_surf_base)dlsym(hS, "IOSurfaceGetBaseAddress");
    p_slock = (fn_surf_lock)dlsym(hS, "IOSurfaceLock");
    p_sunlock = (fn_surf_lock)dlsym(hS, "IOSurfaceUnlock");

    uint32_t svc = p_get(0, p_match("AppleJPEGDriver"));
    if (!svc) svc = p_get(mach_task_self(), p_match("AppleJPEGDriver"));
    uint32_t c0 = 0, c1 = 0, c2 = 0;
    int kr0 = p_open(svc, mach_task_self(), 0, &c0);
    int kr1 = p_open(svc, mach_task_self(), 1, &c1);
    int kr2 = p_open(svc, mach_task_self(), 2, &c2);
    p219_log(@"AppleJPEGDriver svc=0x%x opens: t0 kr=0x%08x c=0x%x | t1 kr=0x%08x c=0x%x | t2 kr=0x%08x c=0x%x",
             (unsigned)svc, (unsigned)kr0, (unsigned)c0, (unsigned)kr1, (unsigned)c1, (unsigned)kr2, (unsigned)c2);
    if (c1) p_close(c1);
    if (c2) p_close(c2);
    uint32_t conn = c0 ? c0 : 0;

    // Create 3 own 64x64 BGRA surfaces (unlocked in userland for kernel startDecoder)
    void *s0 = p_sc ? p219_make_surface(64, 64, 0x42475241u, 256) : NULL; // 'BGRA'
    void *s1 = p_sc ? p219_make_surface(64, 64, 0x42475241u, 256) : NULL;
    void *sSrc = p_sc ? p219_make_surface(64, 64, 0x42475241u, 256) : NULL;
    uint32_t id0 = s0 ? p_sid(s0) : 0, id1 = s1 ? p_sid(s1) : 0, idSrc = sSrc ? p_sid(sSrc) : 0;
    p219_log(@"Own IOSurfaces created: s0=%p id=%u | s1=%p id=%u | sSrc=%p id=%u", s0, id0, s1, id1, sSrc, idSrc);

    // Write valid 64x64 JPEG into sSrc and s0 (both) so whichever surface startDecoder reads JPEG from has valid JPEG bytes
    NSData *jpg = [[NSData alloc] initWithBase64EncodedString:@"/9j/4AAQSkZJRgABAQAASABIAAD/4QBMRXhpZgAATU0AKgAAAAgAAYdpAAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAQKADAAQAAAABAAAAQAAAAAD/7QA4UGhvdG9zaG9wIDMuMAA4QklNBAQAAAAAAAA4QklNBCUAAAAAABDUHYzZjwCyBOmACZjs+EJ+/8AAEQgAQABAAwEiAAIRAQMRAf/EAB8AAAEFAQEBAQEBAAAAAAAAAAABAgMEBQYHCAkKC//EALUQAAIBAwMCBAMFBQQEAAABfQECAwAEEQUSITFBBhNRYQcicRQygZGhCCNCscEVUtHwJDNicoIJChYXGBkaJSYnKCkqNDU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6g4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2drh4uPk5ebn6Onq8fLz9PX29/j5+v/EAB8BAAMBAQEBAQEBAQEAAAAAAAABAgMEBQYHCAkKC//EALURAAIBAgQEAwQHBQQEAAECdwABAgMRBAUhMQYSQVEHYXETIjKBCBRCkaGxwQkjM1LwFWJy0QoWJDThJfEXGBkaJicoKSo1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoKDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uLj5OXm5+jp6vLz9PX29/j5+v/bAEMAAgICAgICAwICAwUDAwMFBgUFBQUGCAYGBgYGCAoICAgICAgKCgoKCgoKCgwMDAwMDA4ODg4ODw8PDw8PDw8PD//bAEMBAgICBAQEBwQEBxALCQsQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEP/dAAQABP/aAAwDAQACEQMRAD8A/Gu00rpxXTWmldPlrpbTSunFdNaaT0+Wv7Exmc+Z4HDef7anN2mldPlrprTSuny10tppXT5a6a00np8tfKYzOPM/oDhvP9tTmrTSuny101ppXT5a6W00rpxXT2mldPlr5PGZx5n9AcN5/tqc1aaV0+WumtNK6cV0tppXTiumtNK6fLXyuMznzP6A4bz/AG1P/9D4BtNK6fLXT2mldPlrpLTSeny109ppXT5a/b8ZnHmfzrw3n22pzVppXT5a6a00rp8tdLaaT0+WumtNK6cV8pjM58z+gOG8+21OatNK6fLXT2mldPlrpbTSuny101ppXTivlMZnHmf0Bw3n22pzVppXTiumtNJ6fLXS2mldPlrprTSuny18njM48z+gOG8+21P/0fGLTSuny101ppXT5a6W00rp8tdNaaT0+WvbxmceZ/BXDefbanNWmldPlrprTSuny10tppXTiuntNK6fLXyeMzjzP6A4bz7bU5q00rp8tdNaaV04rpbTSunFdNaaV0+WvlMZnPmf0Bw3n22pzVppPT5a6a00rp8tdLaaV0+WuntNK6fLXymMzjzP6A4bz7bU/9Lr7TSuny101ppXT5a6W00rp8tdNaaV04r4TGZz5n+T3Def7anNWmldPlrp7TSuny10tppXT5a6a00rpxXyuMzjzP6A4bz/AG1OatNK6cV01ppPT5a6W00rp8tdNaaV0+Wvk8ZnHmf0Bw3n+2pzVppXT5a6e00rp8tdLaaV0+WumtNJ6fLXymMznzP6A4bz/bU//9k=" options:0];
    void *sfArr[3] = { sSrc, s0, s1 };
    for (int i = 0; i < 3; i++) {
        if (sfArr[i] && p_slock && p_sunlock && p_sbase) {
            uint32_t seed = 0;
            int lk = p_slock(sfArr[i], 0, &seed);
            if (lk == 0) {
                void *base = p_sbase(sfArr[i]);
                if (base) memcpy(base, jpg.bytes, MIN((size_t)jpg.length, (size_t)(256*64)));
                p_sunlock(sfArr[i], 0, &seed);
            }
            p219_log(@"Surface[%d] user-lock seed write kr=%d (now UNLOCKED for kernel)", i, lk);
        }
    }

    // AFC-overridable cases if pushed
    NSString *afcP = [docs stringByAppendingPathComponent:@"p219_cases.plist"];
    NSArray *afcCases = nil;
    if ([NSFileManager.defaultManager fileExistsAtPath:afcP]) {
        id pl = [NSPropertyListSerialization propertyListWithData:[NSData dataWithContentsOfFile:afcP] options:0 format:nil error:nil];
        if ([pl isKindOfClass:[NSArray class]]) afcCases = pl;
        p219_log(@"Loaded AFC p219_cases.plist count=%lu", (unsigned long)afcCases.count);
    }

    if (afcCases.count) {
        NSUInteger n = MIN(afcCases.count, (NSUInteger)24);
        for (NSUInteger i = 0; i < n; i++) {
            NSDictionary *cd = afcCases[i];
            if (![cd isKindOfClass:[NSDictionary class]]) continue;
            uint32_t sel = [cd[@"sel"] unsignedIntValue];
            int szIn = cd[@"sinSize"] ? [cd[@"sinSize"] intValue] : 88;
            int szOut = cd[@"soutSize"] ? [cd[@"soutSize"] intValue] : szIn;
            if (szIn < 0 || szIn > 65536 || szOut < 0 || szOut > 65536) continue;
            NSMutableData *inD = [NSMutableData dataWithLength:(NSUInteger)szIn];
            NSMutableData *outD = [NSMutableData dataWithLength:(NSUInteger)szOut];
            if (szOut > 0) memset(outD.mutableBytes, 0xAA, (size_t)szOut);
            // default surface fill if requested
            uint8_t *p = (uint8_t *)inD.mutableBytes;
            if ([cd[@"fillBase88"] boolValue] && szIn >= 88) {
                NSMutableData *b = p219_base88(id0, idSrc);
                memcpy(p, b.bytes, 88);
            }
            if (cd[@"s0At"] && szIn >= [cd[@"s0At"] intValue] + 4) { uint32_t v = id0; memcpy(p + [cd[@"s0At"] intValue], &v, 4); }
            if (cd[@"s1At"] && szIn >= [cd[@"s1At"] intValue] + 4) { uint32_t v = idSrc; memcpy(p + [cd[@"s1At"] intValue], &v, 4); }
            NSDictionary *fields = [cd[@"fields"] isKindOfClass:[NSDictionary class]] ? cd[@"fields"] : nil;
            for (NSString *k in fields) {
                int off = (int)strtol(k.UTF8String, NULL, 0);
                if (off >= 0 && off + 4 <= szIn) { uint32_t v = [fields[k] unsignedIntValue]; memcpy(p + off, &v, 4); }
            }
            NSDictionary *fields64 = [cd[@"fields64"] isKindOfClass:[NSDictionary class]] ? cd[@"fields64"] : nil;
            for (NSString *k in fields64) {
                int off = (int)strtol(k.UTF8String, NULL, 0);
                if (off >= 0 && off + 8 <= szIn) { uint64_t v = [fields64[k] unsignedLongLongValue]; memcpy(p + off, &v, 8); }
            }
            NSString *lb = [cd[@"label"] isKindOfClass:[NSString class]] ? cd[@"label"] : [NSString stringWithFormat:@"afc%lu", (unsigned long)i];
            p219_run_case(conn, lb, sel, inD, outD);
        }
    } else {
        // Stage 1: stub & zero baselines at exact 24C65 table sizes
        p219_run_case(conn, @"sel0 stub (sin0/sout0)", 0, [NSMutableData data], [NSMutableData data]);
        p219_run_case(conn, @"sel2 stub (sin0/sout0)", 2, [NSMutableData data], [NSMutableData data]);
        p219_run_case(conn, @"sel1 zero88 baseline", 1, [NSMutableData dataWithLength:88], [NSMutableData dataWithLength:88]);

        // Stage 2: exact 88B startDecoder templates on our own unlocked surfaces
        NSMutableData *outD = [NSMutableData dataWithLength:88];
        NSMutableData *t1 = p219_base88(id0, idSrc);
        memset(outD.mutableBytes, 0xAA, 88); p219_run_case(conn, @"sel1 dec template A in+0=s0 in+8=sSrc", 1, t1, outD);

        outD = [NSMutableData dataWithLength:88]; memset(outD.mutableBytes, 0xAA, 88);
        p219_run_case(conn, @"sel1 dec template B swapped in+0=sSrc in+8=s0", 1, p219_base88(idSrc, id0), outD);

        outD = [NSMutableData dataWithLength:88]; memset(outD.mutableBytes, 0xAA, 88);
        p219_run_case(conn, @"sel1 negative in+0 invalid ID (0xffffffff)", 1, p219_base88(0xffffffffu, idSrc), outD);

        outD = [NSMutableData dataWithLength:88]; memset(outD.mutableBytes, 0xAA, 88);
        p219_run_case(conn, @"sel1 negative in+8 invalid ID (0xffffffff)", 1, p219_base88(id0, 0xffffffffu), outD);

        outD = [NSMutableData dataWithLength:88]; memset(outD.mutableBytes, 0xAA, 88);
        p219_run_case(conn, @"sel1 s0/s1 pair (no JPEG src, dims check)", 1, p219_base88(id0, id1), outD);

        // Compare P008-style sel5 at CORRECT 4096B size (zero struct)
        NSMutableData *z4k = [NSMutableData dataWithLength:4096];
        NSMutableData *o4k = [NSMutableData dataWithLength:4096]; memset(o4k.mutableBytes, 0xAA, 4096);
        p219_run_case(conn, @"sel5 startDecoderExt zero4096 (exact table size)", 5, z4k, o4k);
    }

    // Release surfaces & close connections cleanly
    if (s0) CFRelease(s0);
    if (s1) CFRelease(s1);
    if (sSrc) CFRelease(sSrc);
    if (c0) p_close(c0);
    if (svc && p_rel) p_rel(svc);
    p219_log(@"DONE p219 unarmed (no arm file used, no OOB lengths, clean cleanup). hasKread=NO. Log p219_jpeg_a2_log.txt");
    close(p219_fd); p219_fd = -1;
    return @"p219 done (17PM 24C65 JPEG A2 bridge). hasKread=NO. Log p219_jpeg_a2_log.txt";
}

@end
