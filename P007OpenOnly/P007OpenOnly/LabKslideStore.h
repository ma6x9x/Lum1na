//
//  LabKslideStore.h — per-boot KASLR slide store shared by p201 / p118 / p139 / p100 / bootprofile.
//  Keyed by bootId = KERN_BOOTTIME (sec*1000 + ms/1000), identical format to P118BootLearn.
//  Readers NEVER return a kslide from an earlier boot. Recording NEVER touches commitSlide or hasKread.
//

#import <Foundation/Foundation.h>

@interface LabKslideStore : NSObject
+ (NSString *)bootId;
/// Merge this boot's kslide fields into any existing p118 offsets.json/latest.json (bootId-matched only).
+ (void)mergeIntoOffsetsForCurrentBoot;
/// Record an accepted slide. Writes boot_learning/<bootId>/kslide.json + latest_kslide.json and merges into offsets.json.
+ (void)recordKslide:(uint64_t)slide votes:(int)best runner:(int)second words:(int)distinct source:(NSString *)source docs:(NSString *)docs;
/// Load kslide ONLY if the stored bootId equals the CURRENT bootId. Returns NO on missing/stale.
+ (BOOL)loadCurrentBootKslide:(uint64_t *)outSlide meta:(NSDictionary **)outMeta;
@end
