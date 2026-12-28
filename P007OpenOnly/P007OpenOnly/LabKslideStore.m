#import "LabKslideStore.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"
#import <sys/sysctl.h>

@implementation LabKslideStore

+ (NSString *)bootId {
    struct timeval t; size_t l = sizeof t;
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    if (sysctl(mib, 2, &t, &l, NULL, 0) == 0)
        return [NSString stringWithFormat:@"%lld%03d", (long long)t.tv_sec, (int)(t.tv_usec / 1000)];
    return @"unknown-boot";
}

static NSString *p205_storeDir(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: @"/tmp";
    return [docs stringByAppendingPathComponent:@"boot_learning"];
}

static void p205_writeJSON(NSDictionary *d, NSString *path) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:d options:NSJSONWritingPrettyPrinted error:nil];
    if (data) [data writeToFile:path options:NSDataWritingAtomic error:nil];
}

static NSDictionary *p205_fields(uint64_t slide, int best, int second, int distinct, NSString *src) {
    /* Unslid per-SKU layout (verified from outer LC_FILESET_ENTRY + __TEXT Mach header magic on each KC):
     * 23F77 (A14 26.5): fileset base 0xfffffff007004000, Mach header (__TEXT) 0xfffffff00700c000
     * 23H30 (A12X 26.7.1): fileset base 0xfffffff007004000, Mach header 0xfffffff00700c000
     * 24C65 (A19 27.3): fileset base 0xfffffe0007004000, Mach header (__TEXT) 0xfffffe000700c000 */
    NSString *osv = [LabDeviceProfile osversion] ?: @"";
    uint64_t unslidCache = [osv isEqualToString:@"24C65"] ? 0xfffffe000700c000ULL : 0xfffffff007004000ULL;   /* 24C65 fileset vmaddr == __TEXT Mach header (verified) */
    uint64_t unslidText  = [osv isEqualToString:@"24C65"] ? 0xfffffe000700c000ULL : 0xfffffff00700c000ULL;
    uint64_t kcacheBase = unslidCache + slide;
    uint64_t ktextBase  = unslidText + slide;
    return @{
        @"kslide": [NSString stringWithFormat:@"0x%llx", (unsigned long long)slide],
        @"kernelCacheBase": [NSString stringWithFormat:@"0x%llx", (unsigned long long)kcacheBase],
        @"kernelTextBase": [NSString stringWithFormat:@"0x%llx", (unsigned long long)ktextBase],
        @"kslideSource": src ?: @"unknown",
        @"kslideVotes": @(best),
        @"kslideRunnerUp": @(second),
        @"kslideDistinctWords": @(distinct),
        @"kslideLockedAt": LabLocalMilitaryNow() ?: @"?",
        @"hasKread": @NO
    };
}

+ (void)mergeIntoOffsetsForCurrentBoot {
    uint64_t slide = 0; NSDictionary *meta = nil;
    if (![self loadCurrentBootKslide:&slide meta:&meta]) return;
    NSString *dir = p205_storeDir();
    NSArray<NSString *> *files = @[
        [[dir stringByAppendingPathComponent:[self bootId]] stringByAppendingPathComponent:@"offsets.json"],
        [dir stringByAppendingPathComponent:@"latest.json"]
    ];
    for (NSString *p in files) {
        NSData *data = [NSData dataWithContentsOfFile:p];
        if (!data) continue;
        id obj = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
        if (![obj isKindOfClass:[NSMutableDictionary class]]) continue;
        NSMutableDictionary *d = (NSMutableDictionary *)obj;
        if (![d[@"bootId"] isEqualToString:[self bootId]]) continue;   /* cross-boot guard */
        d[@"kslide"] = meta[@"kslide"];
        d[@"kernelTextBase"] = meta[@"kernelTextBase"];
        d[@"kslideSource"] = meta[@"kslideSource"];
        d[@"kslideVotes"] = meta[@"kslideVotes"];
        d[@"kslideRunnerUp"] = meta[@"kslideRunnerUp"];
        d[@"hasKread"] = @NO;
        p205_writeJSON(d, p);
    }
}

+ (void)recordKslide:(uint64_t)slide votes:(int)best runner:(int)second words:(int)distinct source:(NSString *)source docs:(NSString *)docs {
    (void)docs;
    if (!slide || (slide & 0x3fffULL) != 0) return;   /* slides are 16 KiB aligned */
    NSString *dir = p205_storeDir();
    NSString *bdir = [dir stringByAppendingPathComponent:[self bootId]];
    [[NSFileManager defaultManager] createDirectoryAtPath:bdir withIntermediateDirectories:YES attributes:nil error:nil];

    NSMutableDictionary *m = [p205_fields(slide, best, second, distinct, source) mutableCopy];
    m[@"bootId"] = [self bootId];
    m[@"machine"] = [LabDeviceProfile machine] ?: @"?";
    m[@"osversion"] = [LabDeviceProfile osversion] ?: @"?";
    m[@"gate"] = @"LEAK-RECOVERED SLIDE ONLY: not kernel read/write; hasKread stays NO until kread32(MachHeader)==0xfeedfacf";
    p205_writeJSON(m, [bdir stringByAppendingPathComponent:@"kslide.json"]);
    p205_writeJSON(m, [dir stringByAppendingPathComponent:@"latest_kslide.json"]);
    [self mergeIntoOffsetsForCurrentBoot];
}

+ (BOOL)loadCurrentBootKslide:(uint64_t *)outSlide meta:(NSDictionary **)outMeta {
    NSString *bdir = [p205_storeDir() stringByAppendingPathComponent:[self bootId]];
    NSString *p = [bdir stringByAppendingPathComponent:@"kslide.json"];
    NSData *data = [NSData dataWithContentsOfFile:p];
    if (!data) return NO;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return NO;
    NSDictionary *d = (NSDictionary *)obj;
    if (![d[@"bootId"] isKindOfClass:[NSString class]] || ![d[@"bootId"] isEqualToString:[self bootId]]) return NO;
    NSString *hx = d[@"kslide"];
    if (![hx isKindOfClass:[NSString class]]) return NO;
    uint64_t s = strtoull(hx.UTF8String, NULL, 16);
    if (!s || (s & 0x3fffULL) != 0) return NO;
    if (outSlide) *outSlide = s;
    if (outMeta) *outMeta = d;
    return YES;
}

@end
