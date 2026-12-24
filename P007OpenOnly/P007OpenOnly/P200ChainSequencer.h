//  P200ChainSequencer.h — the honest chain sequencer (12/24, 24C65).
//  One tap = the proven non-destructive lanes in order, gated receipts,
//  exact stop-reasons, no KRW claims. hasKread flips ONLY on
//  kread32(kbase)==MH_MAGIC_64 (the p007/pathtest gate — not this probe).

#import <Foundation/Foundation.h>

@interface P200ChainSequencer : NSObject
+ (NSString *)tap;
@end
