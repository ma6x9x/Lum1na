//
//  T8150_24C65_LabOffsets.h
//  iPhone18,2 / T8150 / 17 Pro Max / iOS 27.3 RC 24C65 (xnu-13432.62.1~10)
//
//  Unslid pins from the 24C65 kernelcache. PROVEN = located in the 24C65
//  image (Ghidra programs kernel-24C65 and ane-24C65-27.3RC, 2026-12-12).
//  Anything not re-derived on 24C65 is 0 — never a 24B156 / 24C5049d paste.
//
//  ANE layout on this build (read in ANE_ProgramCheckAndPrewireBuffers):
//    records are 24 bytes at request+0xa0; the request object is 0x18a8 bytes
//    -> 256 records. 255 inputs + 1 output is exactly full (24B156: 255 at
//    16 bytes). The prewire itself does not bound the record index, but its
//    caller does: the send-request handler 0xfffffe0008c652d0 rejects the
//    request with 0xe00002c2 ("Invalid number of i/o buffers") when
//    in + out > 255 or either count is 0, before the prewire runs. The
//    overflow is therefore unreachable through that entry on this build.
//
#ifndef T8150_24C65_LabOffsets_h
#define T8150_24C65_LabOffsets_h

#define T8150_24C65_STATIC_BASE            0xFFFFFE0007004000ULL  /* PROVEN (fileset __TEXT vmaddr) */

/* XNU core */
#define T8150_24C65_KERNPROC               0xFFFFFE0007F19758ULL  /* PROVEN (skywalk_kill_process p==kernproc) */
#define T8150_24C65_ALLPROC                0x0ULL                 /* UNDERIVED */

/* ANE (AppleH16ANEInterface 24C65) */
#define T8150_24C65_ANE_CHECKANDPREWIRE    0xFFFFFE0008C6799CULL  /* PROVEN (Ghidra decompile) */
#define T8150_24C65_ANE_MAPLOCKED          0xFFFFFE0008C680A0ULL  /* PROVEN */
#define T8150_24C65_ANE_MAPREQUEST         0xFFFFFE0008C6A868ULL  /* PROVEN (core) */
#define T8150_24C65_ANE_MAPREQUEST_WRAPPER 0xFFFFFE0008D1C980ULL  /* PROVEN (IOExternalMethod) */
#define T8150_24C65_ANE_GETPROGRAMOUTPUT   0xFFFFFE0008C628C4ULL  /* PROVEN */
#define T8150_24C65_ANE_MAPALLOC           0x0ULL                 /* UNDERIVED (kalloc_type view not pinned) */
#define T8150_24C65_ANE_ALLOC_SIZE         0x18A8u                /* PROVEN (size word x3 in __kalloc_type) */
#define T8150_24C65_ANE_RECORD_OFF         0xA0u                  /* PROVEN (prewire: lVar12 + 0xa0 + i*0x18) */
#define T8150_24C65_ANE_COUNT_OFF          0x1898u                /* PROVEN (prewire stores the record count) */
#define T8150_24C65_ANE_TABLE_STRIDE       24u                    /* PROVEN */
#define T8150_24C65_ANE_TABLE_ENTRIES      256u                   /* (0x18a8-0xa0)/0x18 */

/* IOGPU / IOSurface — no absolute VA re-derived on 24C65. Field offsets and
   selectors are the T8150 IOKit ABI values carried from the 24B156 row
   (CARRIED, not re-verified on 24C65). */
#define T8150_24C65_IOGPU_QUEUECREATE_SEL  0x6u
#define T8150_24C65_IOGPU_SUBMIT_SEL       0x19u
#define T8150_24C65_IOGPU_QUEUE_LEAK       0x520u
#define T8150_24C65_IOGPU_SYSMEM_MD        0x90u

#endif /* T8150_24C65_LabOffsets_h */
