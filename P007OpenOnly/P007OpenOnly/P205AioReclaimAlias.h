//
//  P205AioReclaimAlias.h — AIO double-release in-type reclaim + kqext_sdata slot oracle.
//

#import <Foundation/Foundation.h>

@interface P205AioReclaimAlias : NSObject
+ (NSString *)tap;
+ (NSString *)tapStage2;
+ (NSString *)tapVnodeLink;
@end
