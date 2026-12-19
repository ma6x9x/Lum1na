//
//  P194ZombieHunt.h — hold one zombie IOSurface and hunt kernel content (note 296 §57).
//

#import <Foundation/Foundation.h>

@interface P194ZombieHunt : NSObject
+ (NSString *)tap;
/// v2.5: called first in app init — if argv has --p194-guest this runs the
/// child-guest churn loop and _exit()s before any UI (SpawnAttrsProbe pattern).
+ (void)runChildIfNeeded;
@end
