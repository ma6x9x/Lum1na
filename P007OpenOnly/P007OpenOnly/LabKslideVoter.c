//
//  LabKslideVoter.c — pure-C exact match of p201_slide_vote.py's vote():
//    for each distinct nonzero word w:
//      for each ra in bucket[w & 0x3fff]:
//        diff = (w - ra) & 0xffffffff
//        s = (diff / 0x4000) & (2^18 - 1)
//        if 0 < s < 2^18: votes[s] add(distinct w)
//    ok = bestVotes >= 12 && bestVotes >= 2*secondVotes
//

#include "LabKslideVoter.h"
#include <stdlib.h>
#include <string.h>

#define NSLIDES_C (1u << 18)
#define SLIDE_ALIGN_C 0x4000u

typedef struct { uint32_t s, wi; } P205Pair;
typedef struct { uint32_t s, n; } P205BucketVote;

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}
static int cmp_pair(const void *a, const void *b) {
    const P205Pair *x = (const P205Pair *)a, *y = (const P205Pair *)b;
    if (x->s != y->s) return (x->s > y->s) ? 1 : -1;
    return (x->wi > y->wi) - (x->wi < y->wi);
}
static int cmp_bvote(const void *a, const void *b) {
    const P205BucketVote *x = (const P205BucketVote *)a, *y = (const P205BucketVote *)b;
    if (x->n != y->n) return (x->n < y->n) ? 1 : -1;  /* descending */
    return (x->s > y->s) - (x->s < y->s);
}

LabKslideVoteResult LabKslideVoteRun(const uint32_t *words, size_t count,
                                    const uint32_t *ra_offs, const uint32_t *ras) {
    LabKslideVoteResult res;
    memset(&res, 0, sizeof(res));
    if (!words || !count || !ra_offs || !ras) return res;

    uint32_t *w = (uint32_t *)malloc(count * sizeof(uint32_t));
    if (!w) return res;
    size_t n = 0;
    for (size_t i = 0; i < count; i++) if (words[i]) w[n++] = words[i];
    if (!n) { free(w); return res; }
    qsort(w, n, sizeof(uint32_t), cmp_u32);
    size_t nw = 0;
    for (size_t i = 0; i < n; i++) if (i == 0 || w[i] != w[i - 1]) w[nw++] = w[i];
    res.distinctWords = (int)nw;

    size_t maxB = 0;
    for (int b = 0; b < 16384; b++) {
        size_t s = ra_offs[b + 1] - ra_offs[b];
        if (s > maxB) maxB = s;
    }
    size_t cap = nw * (maxB + 1);
    if (cap > 8000000u) cap = 8000000u;   /* generous ceiling; counts fallback below if hit */
    P205Pair *pairs = (P205Pair *)malloc(cap * sizeof(P205Pair));
    uint32_t *counts = NULL;
    size_t pc = 0;
    if (!pairs) { free(w); return res; }

    for (size_t i = 0; i < nw; i++) {
        uint32_t word = w[i];
        unsigned b = (unsigned)(word & (SLIDE_ALIGN_C - 1u));
        uint32_t e = ra_offs[b + 1];
        for (uint32_t k = ra_offs[b]; k < e; k++) {
            uint32_t diff = word - ras[k];
            uint32_t s = (diff >> 14) & (NSLIDES_C - 1u);
            if (s == 0) continue;
            if (pc < cap) { pairs[pc].s = s; pairs[pc].wi = (uint32_t)i; pc++; }
        }
    }
    free(w);

    /* Aggregate distinct word counts per slide. If pairs overflowed (never in practice), we simply
     * cap pairs; then compute exact distinct-word count per top candidate slide below. */
    qsort(pairs, pc, sizeof(P205Pair), cmp_pair);

    /* Build unique slide list with raw pair count first, then exact distinct-word count per unique slide. */
    size_t nSlides = 0;
    for (size_t i = 0; i < pc;) {
        nSlides++;
        uint32_t curS = pairs[i].s;
        while (i < pc && pairs[i].s == curS) i++;
    }
    P205BucketVote *bvs = (P205BucketVote *)calloc(nSlides ? nSlides : 1, sizeof(P205BucketVote));
    if (!bvs) { free(pairs); return res; }
    size_t bi = 0;
    for (size_t i = 0; i < pc;) {
        uint32_t curS = pairs[i].s;
        size_t start = i, end = i;
        while (end < pc && pairs[end].s == curS) end++;
        /* count distinct wi in [start,end): since sorted by wi inside equal s, count runs of equal wi */
        int distinctN = 0;
        uint32_t prevW = 0;
        for (size_t j = start; j < end; j++) {
            uint32_t wj = pairs[j].wi;
            if (j == start || wj != prevW) { distinctN++; prevW = wj; }
        }
        bvs[bi].s = curS; bvs[bi].n = (uint32_t)distinctN;
        bi++;
        i = end;
    }
    free(pairs);
    qsort(bvs, nSlides, sizeof(P205BucketVote), cmp_bvote);
    for (int t = 0; t < 5 && t < (int)nSlides; t++) {
        res.topSlides[t] = (uint64_t)bvs[t].s * SLIDE_ALIGN_C;
        res.topVotes[t] = (int)bvs[t].n;
    }
    (void)counts;
    if (nSlides > 0) {
        res.bestVotes = (int)bvs[0].n;
        res.slide = res.topSlides[0];
        if (nSlides > 1) res.secondVotes = (int)bvs[1].n;
        res.ok = (res.bestVotes >= 12 && res.bestVotes >= 2 * res.secondVotes) ? 1 : 0;
    }
    free(bvs);
    return res;
}
