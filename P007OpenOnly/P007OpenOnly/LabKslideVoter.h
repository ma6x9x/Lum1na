//
//  LabKslideVoter.h — pure-C on-device KASLR slide vote (same math as tools/p201_slide_vote.py).
//

#import <stdint.h>
#import <stddef.h>

typedef struct {
    uint64_t slide;
    int ok;
    int distinctWords;
    int bestVotes;
    int secondVotes;
    uint64_t topSlides[5];
    int topVotes[5];
} LabKslideVoteResult;

/* ra_offs: 16385 uint32_t bucket start/end indices into ras (bucket = low14 of LR word). */
LabKslideVoteResult LabKslideVoteRun(const uint32_t *words, size_t count,
                                    const uint32_t *ra_offs, const uint32_t *ras);
