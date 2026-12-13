//
//  P189PrewireCapacityFire.m — CLOSED on the 27.3 RC (kept as a notice).
//
//  Why it was built: ANE_ProgramCheckAndPrewireBuffers (0xfffffe0008c6799c on
//  24C65) fills 24-byte records into a fixed request object that holds 256 and
//  does not bound the record index itself.
//
//  Why it is closed (read in the same RC kext, 2026-12-12): the send-request
//  handler that calls the prewire (0xfffffe0008c652d0) checks the counts
//  first and returns 0xe00002c2 ("Invalid number of i/o buffers") whenever
//  in + out exceeds 255 or either count is 0. 255 is exactly what the object
//  holds, so no request that passes the check can overflow it. The map-request
//  entry is bounded by its own input size (0xc10 bytes / 24 = 129 entries).
//  On the device the framework additionally refuses the 300-input request
//  before the kernel is called ("request failed validation").
//
//  This tap no longer fires anything. NEVER sets hasKread.
//

#import "P189PrewireCapacityFire.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"

#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <string.h>
#import <unistd.h>

#define P189_BUILD @"p189-prewire-capacity-v2-closed"

@implementation P189PrewireCapacityFire

+ (NSString *)tap {
    NSMutableString *log = [NSMutableString string];
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    int fd = open([[docs stringByAppendingPathComponent:
                    @"p189_prewire_capacity_log.txt"] UTF8String],
                  O_CREAT | O_WRONLY | O_TRUNC, 0644);
    void (^L)(NSString *) = ^(NSString *s) {
        NSString *out = [s hasSuffix:@"\n"] ? s : [s stringByAppendingString:@"\n"];
        [log appendString:out];
        if (fd >= 0) { const char *p = out.UTF8String; if (p) write(fd, p, strlen(p)); }
    };

    L([NSString stringWithFormat:@"=== p189 session %@ BUILD %@ ===",
       LabLocalMilitaryNow() ?: @"?", P189_BUILD]);
    L(@"CLOSED on the 27.3 RC. The ANE prewire does not bound its record index,");
    L(@"but the send-request handler that calls it rejects any request with");
    L(@"in + out above 255 before the prewire runs, and 255 records fit the");
    L(@"request object. No fire is made from this tap.");
    L(@"NEVER sets hasKread.");
    L([LabDeviceProfile identBlock] ?: @"ident=?");
    L(@"[=] lane closed by a kernel-side count check (0xfffffe0008c652d0 on 24C65).");

    if (fd >= 0) { fcntl(fd, F_FULLFSYNC); close(fd); }
    return log;
}

@end
