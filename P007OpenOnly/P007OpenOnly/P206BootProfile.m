//
//  P206BootProfile.m — ONE read-only composite boot-profile tap combining p100 + p118 + p139 + locked kslide.
//  Replaces tapping the four learners separately: runs them in a fixed safe order, bundles their outputs
//  under Documents/boot_learning/<bootId>/, merges the p201-locked kslide for THIS boot only, and writes
//  profile.json. Read-only: p100's door census stays off unless p100_census.txt exists; never sets hasKread.
//

#import "P206BootProfile.h"
#import "P100AutoLearn.h"
#import "P118BootLearn.h"
#import "P139BootIntel.h"
#import "LabKslideStore.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"

@implementation P206BootProfile

+ (NSString *)tap {
    NSString *bootId = [LabKslideStore bootId];
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject ?: @"/tmp";
    NSString *bdir = [[docs stringByAppendingPathComponent:@"boot_learning"] stringByAppendingPathComponent:bootId];
    [[NSFileManager defaultManager] createDirectoryAtPath:bdir withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *p100 = [P100AutoLearn tap] ?: @"";
    NSString *p118 = [P118BootLearn tap] ?: @"";
    NSString *p139 = [P139BootIntel tap] ?: @"";

    [p100 writeToFile:[bdir stringByAppendingPathComponent:@"p100_autolearn.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [p118 writeToFile:[bdir stringByAppendingPathComponent:@"p118_bootlearn.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [p139 writeToFile:[bdir stringByAppendingPathComponent:@"p139_bootintel.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];

    [LabKslideStore mergeIntoOffsetsForCurrentBoot];
    uint64_t slide = 0; NSDictionary *meta = nil;
    BOOL hasSlide = [LabKslideStore loadCurrentBootKslide:&slide meta:&meta];

    NSMutableDictionary *prof = [@{
        @"bootId": bootId,
        @"machine": [LabDeviceProfile machine] ?: @"?",
        @"osversion": [LabDeviceProfile osversion] ?: @"?",
        @"timestamp": LabLocalMilitaryNow() ?: @"?",
        @"hasKslide": @(hasSlide),
        @"hasKread": @NO,
        @"subLogs": @{
            @"p100": @"p100_autolearn.txt",
            @"p118": @"p118_bootlearn.txt",
            @"p139": @"p139_bootintel.txt",
            @"offsets": @"offsets.json"
        }
    } mutableCopy];
    if (hasSlide) {
        prof[@"kslide"] = meta[@"kslide"];
        prof[@"kernelTextBase"] = meta[@"kernelTextBase"];
        prof[@"kernelCacheBase"] = meta[@"kernelCacheBase"];
        prof[@"kslideSource"] = meta[@"kslideSource"];
        prof[@"kslideVotes"] = meta[@"kslideVotes"];
    }
    NSData *jd = [NSJSONSerialization dataWithJSONObject:prof options:NSJSONWritingPrettyPrinted error:nil];
    if (jd) [jd writeToFile:[bdir stringByAppendingPathComponent:@"profile.json"] options:NSDataWritingAtomic error:nil];

    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"=== bootprofile (p100 + p118 + p139 + kslide lock) %@ ===\n", LabLocalMilitaryNow()];
    [out appendFormat:@"machine=%@ os=%@ bootId=%@\n", [LabDeviceProfile machine], [LabDeviceProfile osversion], bootId];
    if (hasSlide) {
        [out appendFormat:@"KSLIDE LOCKED THIS BOOT: %@ (source %@, votes %@ vs runner %@, %@ words)\n",
         meta[@"kslide"], meta[@"kslideSource"], meta[@"kslideVotes"], meta[@"kslideRunnerUp"], meta[@"kslideDistinctWords"]];
        [out appendFormat:@"  kernelTextBase (Mach header 0xfeedfacf expected) = %@\n", meta[@"kernelTextBase"]];
        [out appendFormat:@"  kernelCacheBase (LabStaticBase + slide)         = %@\n", meta[@"kernelCacheBase"]];
    } else {
        [out appendString:@"KSLIDE NOT LOCKED YET FOR THIS BOOT — run `p201` (works unarmed too; armed p201_arm.txt finds stack pages) to leak+vote+lock it on-device, then re-tap `bootprofile` to combine.\n"];
    }
    [out appendFormat:@"Bundle dir: boot_learning/%@/ (profile.json, offsets.json, p100_autolearn.txt, p118_bootlearn.txt, p139_bootintel.txt)\n", bootId];
    [out appendString:@"All read-only; hasKread=NO (slide is a leak-derived input for a future kread32(kbase)==0xfeedfacf self-test, never a gate pass).\n"];
    return out;
}

@end
