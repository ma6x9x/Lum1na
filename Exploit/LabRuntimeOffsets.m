//
//  LabRuntimeOffsets.m
//  Lum1na
//

#define LAB_OFFSETS_NO_REDIRECT 1

#import "A14_23F77_LabOffsets.h"
#import "A12X_23G71_LabOffsets.h"
#import "A12X_23H30_LabOffsets.h"
#import "T8150_24A435_LabOffsets.h"
#import "T8150_24B156_LabOffsets.h"
#import "T8150_24C65_LabOffsets.h"
#import "LabRuntimeOffsets.h"
#import "LabDeviceProfile.h"

// MARK: - Global Offset Tables

static LabOffTab gA14_23F77 = {
    .tag = "A14_23F77",
    .sel36 = A14_23F77_IOGPU_SEL36,
    .sel36_scin = A14_23F77_IOGPU_SEL36_SCIN,
    .sel36_scout = A14_23F77_IOGPU_SEL36_SCOUT,
    .sel36_len = A14_23F77_IOGPU_SEL36_LEN,
    .res_type = A14_23F77_IOGPU_RES_TYPE_BYTES,
    .res_size = A14_23F77_IOGPU_RES_SIZE,
    .res_id_off = A14_23F77_IOGPU_RES_ID_OFF,
    .res_devw_off = A14_23F77_IOGPU_RES_DEVW_OFF,
    .devw_conn_off = A14_23F77_IOGPU_DEVW_CONN_OFF,
    .mag_cap = A14_23F77_ZONE_MAGAZINE_CAP,
    .sysmem_md = A14_23F77_SYSMEM_MD_OFF,
    .iosurface_md = A14_23F77_IOSURFACE_MD_SLOT,
    .gmd_elemsz = A14_23F77_GMD_ELEMSZ,
    .queue_create_sel = A14_23F77_IOGPU_QUEUE_CREATE_SEL,
    .queue_create_size = A14_23F77_IOGPU_QUEUE_CREATE_SIZE,
    .queue_destroy_sel = A14_23F77_IOGPU_QUEUE_DESTROY_SEL,
    .submit_sel = A14_23F77_IOGPU_SUBMIT_SEL,
    .new_resource_sel = A14_23F77_IOGPU_NEW_RESOURCE_SEL,
    .sel7_min_in = A14_23F77_IOGPU_SEL7_MIN_IN,
    .queue_leak = A14_23F77_IOGPU_QUEUE_LEAK,
    .socket_usecount = A14_23F77_SOCKET_USECOUNT,
    .so_necp = A14_23F77_SO_NECP_ATTRIBUTES,
    .sol_socket = A14_23F77_SOL_SOCKET,
    .necp_tlv = A14_23F77_NECP_TLV_TYPE,
    .necp_str_len = A14_23F77_NECP_STR_LEN,
    .panic_cc8 = A14_23F77_PANIC_CC8,
    .panic_cd8 = A14_23F77_PANIC_RETAIN_BLRAA,
    .panic_d00 = A14_23F77_PANIC_RELEASE_BLRAA,
    .fn4 = A14_23F77_FN4,
    .getter = A14_23F77_RAW_MD_GETTER,
    .replace_bytes = A14_23F77_REPLACE_BACKING_BYTES,
    .assign_shared = A14_23F77_ASSIGN_SHARED_PTR,
    .cluster_w = A14_23F77_CLUSTER_WRITE_CONTIG,
    .cluster_r = A14_23F77_CLUSTER_READ_CONTIG,
    .ave_close = A14_23F77_AVE_CLIENTCLOSE,
    .ave_stop = A14_23F77_AVE_STOPASYNC,
    .ave_async = A14_23F77_AVE_SENDASYNC,
    .aks_wvek_overflow = A14_23F77_AKS_WVEK_OVERFLOW,
    .static_base = A14_23F77_STATIC_BASE,
    .amfi_external = A14_23F77_AMFI_EXTERNALMETHOD,
    .amfi_loadtc = A14_23F77_AMFI_LOADTRUSTCACHE,
    .pmap_cs_allow = A14_23F77_PMAP_CS_ALLOW_INVALID,
    .pmap_load_tc = A14_23F77_PMAP_LOAD_TRUST_CACHE,
    .pmap_cs_allow_off = A14_23F77_PMAP_CS_ALLOW_OFF,
    .amfi_sel_copy = A14_23F77_AMFI_LOADTC_SEL_COPY,
    .amfi_sel_manifest = A14_23F77_AMFI_LOADTC_SEL_MANIFEST,
    .owns_replaceable = 0,
    
    // ANE 43748 fields
    .ane_checkandprewire = A14_23F77_ANE_CHECKANDPREWIRE,
    .ane_memorymap = A14_23F77_ANE_MEMORYMAP,
    .ane_alloc_type_desc = A14_23F77_ANE_ALLOC_TYPE_DESC,
    .ane_table_size = A14_23F77_ANE_TABLE_SIZE,
    .ane_table_entries = A14_23F77_ANE_TABLE_ENTRIES,
    .ane_trigger_inputs = A14_23F77_ANE_POC_INPUTS,
    .ane_next_chunk_index = A14_23F77_ANE_NEXT_CHUNK_INDEX,
    .ane_fill_cap = A14_23F77_ANE_FILL_HAS_COUNT_CAP,
    
    // NOW const char * - preserves "23F77" exactly!
    .build_number = BUILD_23F77,    // "23F77"
    .build_string = "23F77"
};

static LabOffTab gA12X_23G71 = {
    .tag = "A12X_23G71",
    .sel36 = A12X_23G71_IOGPU_SEL36,
    .sel36_scin = A12X_23G71_IOGPU_SEL36_SCIN,
    .sel36_scout = A12X_23G71_IOGPU_SEL36_SCOUT,
    .sel36_len = A12X_23G71_IOGPU_SEL36_LEN,
    .res_type = A12X_23G71_IOGPU_RES_TYPE_BYTES,
    .res_size = A12X_23G71_IOGPU_RES_SIZE,
    .res_id_off = A14_23F77_IOGPU_RES_ID_OFF,
    .res_devw_off = A14_23F77_IOGPU_RES_DEVW_OFF,
    .devw_conn_off = A14_23F77_IOGPU_DEVW_CONN_OFF,
    .mag_cap = 8,
    .sysmem_md = A12X_23G71_SYSMEM_MD_OFF,
    .iosurface_md = 0x30u,
    .gmd_elemsz = A12X_23G71_GMD_ELEMSZ,
    .queue_create_sel = A12X_23G71_IOGPU_QUEUE_CREATE_SEL,
    .queue_create_size = A12X_23G71_IOGPU_QUEUE_CREATE_SIZE,
    .queue_destroy_sel = A12X_23G71_IOGPU_QUEUE_DESTROY_SEL,
    .submit_sel = A12X_23G71_IOGPU_QUEUE_SUBMIT_SEL,
    .new_resource_sel = 8,
    .sel7_min_in = 0x408u,
    .queue_leak = A12X_23G71_IOGPU_QUEUE_LEAK,
    .socket_usecount = A12X_23G71_SOCKET_USECOUNT,
    .so_necp = A12X_23G71_SO_NECP_ATTRIBUTES,
    .sol_socket = 0xffff,
    .necp_tlv = 0x07,
    .necp_str_len = 255,
    .panic_cc8 = 0,
    .panic_cd8 = A12X_23G71_PANIC_RETAIN_FREED_PC,
    .panic_d00 = 0,
    .fn4 = A12X_23G71_FN4,
    .getter = A12X_23G71_RAW_MD_GETTER,
    .replace_bytes = A12X_23G71_REPLACE_BACKING_BYTES,
    .assign_shared = 0, /* not insn-pinned this pass; panic 0x9e38a6c is NOT assign */
    .cluster_w = A12X_23G71_CLUSTER_WRITE_CONTIG,
    .cluster_r = A12X_23G71_CLUSTER_READ_CONTIG,
    .ave_close = A12X_23G71_AVE_CLIENTCLOSE,
    .ave_stop = A12X_23G71_AVE_STOPASYNC,
    .ave_async = A12X_23G71_AVE_SENDASYNC,
    .aks_wvek_overflow = A12X_23G71_AKS_WVEK_OVERFLOW,
    .static_base = A12X_23G71_STATIC_BASE,
    .amfi_external = A12X_23G71_AMFI_EXTERNALMETHOD,
    .amfi_loadtc = A12X_23G71_AMFI_LOADTRUSTCACHE,
    .pmap_cs_allow = A12X_23G71_PMAP_CS_ALLOW_INVALID,
    .pmap_load_tc = 0, /* cstring absent on T8020 23G71 */
    .pmap_cs_allow_off = A12X_23G71_PMAP_CS_ALLOW_OFF,
    .amfi_sel_copy = 2,
    .amfi_sel_manifest = 7,
    .owns_replaceable = 1,
    
    // ANE 43748 fields
    .ane_checkandprewire = A12X_23G71_ANE_CHECKANDPREWIRE,
    .ane_memorymap = A12X_23G71_ANE_MEMORYMAP,
    .ane_alloc_type_desc = A12X_23G71_ANE_ALLOC_TYPE_DESC,
    .ane_table_size = A12X_23G71_ANE_TABLE_SIZE,
    .ane_table_entries = A12X_23G71_ANE_TABLE_ENTRIES,
    .ane_trigger_inputs = A12X_23G71_ANE_POC_INPUTS,
    .ane_next_chunk_index = A12X_23G71_ANE_NEXT_CHUNK_INDEX,
    .ane_fill_cap = A12X_23G71_ANE_FILL_HAS_COUNT_CAP,
    
    // NOW const char * - preserves "23G71" with the G!
    .build_number = BUILD_23G71,    // "23G71"
    .build_string = "23G71"
};

/* A12X FIELD# row — iPad8,* on any build that is not the 23G71 Ghidra pin.
   Queue 0x408 / leak +0x550 / MD +0x90 / static_base / icmp6filt 0x148 /
   socket_usecount 0x23c are xnu/IOGPU class and may transfer. Unslid VAs
   (CheckandPrewire, AMFI, fn4, AVE, AKS, panic PCs) stay 0 so probes HOLD
   instead of smashing T8020 23G71 text onto 23H30/23H24/23G82.
   43748 patched in iOS 26.6; 64788 Facet A live until 23G82 / 26.6.1.
   fill_cap=1: A12X CheckandPrewire count gate. ane_table_size=0: do not
   claim 0x820 geometry after the 26.6 patch. PPL-only AfterKread. */
#define LAB_A12X_FIELD_BODY \
    .sel36 = A12X_23G71_IOGPU_SEL36, \
    .sel36_scin = A12X_23G71_IOGPU_SEL36_SCIN, \
    .sel36_scout = A12X_23G71_IOGPU_SEL36_SCOUT, \
    .sel36_len = A12X_23G71_IOGPU_SEL36_LEN, \
    .res_type = A12X_23G71_IOGPU_RES_TYPE_BYTES, \
    .res_size = A12X_23G71_IOGPU_RES_SIZE, \
    .res_id_off = A14_23F77_IOGPU_RES_ID_OFF, \
    .res_devw_off = A14_23F77_IOGPU_RES_DEVW_OFF, \
    .devw_conn_off = A14_23F77_IOGPU_DEVW_CONN_OFF, \
    .mag_cap = 8, \
    .sysmem_md = A12X_23G71_SYSMEM_MD_OFF, \
    .iosurface_md = 0x30u, \
    .gmd_elemsz = A12X_23G71_GMD_ELEMSZ, \
    .queue_create_sel = A12X_23G71_IOGPU_QUEUE_CREATE_SEL, \
    .queue_create_size = A12X_23G71_IOGPU_QUEUE_CREATE_SIZE, \
    .queue_destroy_sel = A12X_23G71_IOGPU_QUEUE_DESTROY_SEL, \
    .submit_sel = A12X_23G71_IOGPU_QUEUE_SUBMIT_SEL, \
    .new_resource_sel = 8, \
    .sel7_min_in = 0x408u, \
    .queue_leak = A12X_23G71_IOGPU_QUEUE_LEAK, \
    .socket_usecount = A12X_23G71_SOCKET_USECOUNT, \
    .so_necp = A12X_23G71_SO_NECP_ATTRIBUTES, \
    .sol_socket = 0xffff, \
    .necp_tlv = 0x07, \
    .necp_str_len = 255, \
    .static_base = A12X_23G71_STATIC_BASE, \
    .pmap_cs_allow_off = A12X_23G71_PMAP_CS_ALLOW_OFF, \
    .amfi_sel_copy = 0, \
    .amfi_sel_manifest = 0, \
    .owns_replaceable = 0, \
    .ane_fill_cap = 1, \
    .ane_table_size = 0, \
    .ane_table_entries = 0, \
    .ane_trigger_inputs = 0, \
    .ane_next_chunk_index = 0, \
    .ane_checkandprewire = 0, \
    .ane_memorymap = 0, \
    .ane_alloc_type_desc = 0, \
    .fn4 = 0, \
    .getter = 0, \
    .replace_bytes = 0, \
    .cluster_w = 0, \
    .cluster_r = 0, \
    .ave_close = 0, \
    .ave_stop = 0, \
    .ave_async = 0, \
    .aks_wvek_overflow = 0, \
    .amfi_external = 0, \
    .amfi_loadtc = 0, \
    .pmap_cs_allow = 0, \
    .pmap_load_tc = 0, \
    .panic_cc8 = 0, \
    .panic_cd8 = 0, \
    .panic_d00 = 0

static LabOffTab gA12X_other = {
    .tag = "A12X_other",
    LAB_A12X_FIELD_BODY,
    .build_number = "23H",
    .build_string = "iPad8,* not 23G71/23H30"
};

static LabOffTab gA12X_23H30 = {
    .tag = "A12X_23H30",
    LAB_A12X_FIELD_BODY,
    /* 2026-11-20 PROVEN pins (PINS-23H30-iPad8_5.md): the symbol layer for
       the iPad full-jailbreak port. static_base re-sourced from the 23H30
       decode (same classic A12-era value, now honestly sourced); the ANE
       H11 gated entry VAs recorded for RE — ane_fill_cap/table_size stay
       1/0 (43748 patched in the 26.6+ trains), so the ANE lanes HOLD.
       The cs2-chain struct pins + the momentarius anchor row land with the
       companion decode; cs2/copy27 HOLDs on this SKU until then. */
    .static_base = A12X_23H30_STATIC_BASE,
    .socket_proto_off = A12X_23H30_SO_PROTO,
    .socket_usecount = A12X_23H30_SOCKET_USECOUNT,
    .ane_checkandprewire = A12X_23H30_ANE_CHECKANDPREWIRE_GATED,
    .ane_memorymap = A12X_23H30_ANE_MEMORYMAP_GATED,
    .build_number = BUILD_23H30,
    .build_string = "23H30 — FULL pin table (cs2 FIELD#s re-proved == 23F77; kernproc 0xfffffff007b6ece0 both decodes; momentarius anchors in the header; copy27 lane auto-selected: 23H >= 23B)"
};

/* XR_22H311 — iPhone11,8 XR A12 on iOS 18.7.5, build 22H311. The tag now
   matches the device exactly (it was originally a 18.7.5 placeholder).
   22H311 >= 22H124, so CVE-2025-43520 is patched and ClearSword SKIPs.
   Dopamine 3.0.12's initial-KRW exploits stop at 18.7.1 (ClearSword /
   DarkSword) and momentarius is a PPL bypass that needs kread first, so
   18.7.5 has no provider lane here. Same honesty shape as the rig row:
   link base only (0xfffffff007004000) + info.c socket_usecount (18.7.x =
   darwin 24.x -> 0x254). Every VA 0 = unproven; T8010 needs its own Ghidra
   pass. Read/write on a supported 18.7.1 XR would come from libkrw; not
   on 22H311. */
static LabOffTab gXR_22H = {
    .tag = "XR_22H311",
    .static_base = 0xFFFFFFF007004000ULL,   /* link base; verify slide on device */
    .socket_usecount = 0x254,               /* info.c ladder darwin>=23.4,<25 (18.7.x) */
    .amfi_sel_copy = 0,                     /* unproven — pokes skipped */
    .amfi_sel_manifest = 0,                 /* unproven — pokes skipped */
    .pmap_cs_allow_off = 0,                 /* unproven — pokes skipped */
    .owns_replaceable = 0,
    .build_number = BUILD_22H311,
    .build_string = "22H311"
};

/* A14_21D50 — iPhone13,* on iOS 17.3.x (21D50/21D51): the 12 mini running
   Dopamine rootless (libkrw provider). Same honesty rules as the rig row:
   ONLY the link base is set (0xfffffff007004000 — standard arm64 fileset
   static base, proven live on 22G100 + 23F77; 21D50 on-device confirmation
   = first libkrw kbase read: kbase - static_base must be page-aligned and
   kread32(kbase) magic still gates everything). socket_usecount 0x24c and
   iosurface_md 0x40 are libjailbreak info.c LADDER values (darwin>=23.1
   <23.4 branch; 17.3 = osrelease 23.3.0). Every VA field is 0 = unproven
   on 21D50: no T8101-26.5 VAs pasted, no AMFI selector guesses, no pmap
   guesses — the 17.3 kernelcache needs its own Ghidra pass. Read/write on
   this device comes from the libkrw provider, not the T1/43748 chains. */
static LabOffTab gA14_21D50 = {
    .tag = "A14_21D50",
    .static_base = 0xFFFFFFF007004000ULL,   /* link base; verify slide on device */
    .socket_usecount = 0x24c,               /* info.c ladder darwin>=23.1,<23.4 (17.3 = 23.3.0) */
    .socket_proto_off = 0x18,               /* info.c default through 17.3; 0x20 only at 23.4+ */
    .iosurface_md = 0x40,                   /* ladder: pre-23.4 layout (23.4+ is 0x30) */
    /* AMFI UC 2/7 is proven on 23F77 only. On 17.3 the selector table may
       differ; calling the wrong method after elevate is a Full-Chain-only
       panic risk. Keep 0 (honest skip) until a 21D50 receipt exists. */
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,                 /* unproven — pokes skipped */
    .owns_replaceable = 0,
    .build_number = BUILD_21D50,
    .build_string = "21D50"
};

/* A13_22G100 — the RIG (iPhone12,1, Dopamine). HONESTY: this is the Beta 1
   development-harness table, NOT a shipped-target table. ONLY the link base
   is verified (fileset static base 0xfffffff007004000 — same value as the
   LabStaticBase() fallback, proven for both 22G100 and 23F77). Every probe
   field is 0 = unproven on this SKU: no T8101 VAs pasted onto T8030, no
   AMFI selector guesses, no pmap offset guesses. Exceptions:
   socket_usecount + static_base are libjailbreak info.c LADDER values
   (not SKU guesses). 2026-10-14 live proof: the verbatim ClearSword core
   confirmed on 22G100 with exactly these two values (first-mapping PCB
   hit, kbase 0xfffffff01c448000, slide 0x15444000, magic self-test PASS).
   Effects:
     - AfterKread stops HOLDing on LabOff()==NULL on the rig (B1 pipeline).
     - AMFI trustcache + pmap pokes are SKIPPED honestly (sel 0 = unproven;
       the rig is already AMFI/pmap-relaxed by Dopamine).
     - Stock A13 18.x support needs the real table via Ghidra/rig census. */

/* A13_19F77 — the usbliter8 TETHERED RIG (iPhone12,5, iOS 15.5 stock).
   HONESTY: link base verified cross-train; socket_usecount = darwin-21
   branch of the info.c LADDER (0x228 — NOT the rig's 0x254 darwin>=23.4).
   Everything else 0 until a 19F77 Ghidra pass; no cross-train VA pastes. */
static LabOffTab gA13_19F77 = {
    .tag = "A13_19F77",
    .static_base = 0xFFFFFFF007004000ULL,
    .socket_usecount = 0x228,
    .socket_proto_off = 0x18,               /* darwin-21 branch (iOS 15.x) */
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,
    .owns_replaceable = 0,
    .build_number = BUILD_19F77,
    .build_string = "19F77"
};
static LabOffTab gA13_22G100 = {
    .tag = "A13_22G100",
    .static_base = 0xFFFFFFF007004000ULL,   /* verified link base only */
    .socket_usecount = 0x254,               /* info.c ladder darwin>=23.4 (rig 24.6.0); iOS 26+ would be 0x23c */
    /* Same caution as 21D50: 2/7 is proven on 23F77 only. Keep 0 until a
       22G100 A13 receipt exists; wrong selectors are a Full-Chain panic. */
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,                  /* unproven — poke skipped */
    .owns_replaceable = 0,
    .build_number = BUILD_22G100,
    .build_string = "22G100"
};

/* T8150 iPhone18,2 24A435 — 17 Pro Max iOS 27.0. ANE pins only.
   static_base is 0xfffffe0007004000 (T8150 map). IOGPU/NECP/AMFI/AVE = 0.
   Table is kalloc 0x10b8 / clear 0x10a0 / records at +0x90 — not A14 0x820. */
static LabOffTab gT8150_24A435 = {
    .tag = "T8150_24A435",
    .static_base = T8150_24A435_STATIC_BASE,
    .ane_checkandprewire = T8150_24A435_ANE_CHECKANDPREWIRE,
    .ane_memorymap = T8150_24A435_ANE_MAPREQUEST,
    .ane_memorymap_locked = T8150_24A435_ANE_MAPLOCKED,
    .ane_alloc_type_desc = T8150_24A435_ANE_MAPALLOC,
    .ane_table_size = T8150_24A435_ANE_ALLOC_SIZE,
    .ane_table_entries = T8150_24A435_ANE_TABLE_ENTRIES,
    .ane_record_off = T8150_24A435_ANE_RECORD_OFF,
    .ane_fill_cap = 0,
    .res_size = 0x4000,                     /* the same IOGPU res class as A14 0x4000 —
                                               P017's replace-page vm_allocate got size 0
                                               on the 17 (CALIB FAILED, 16:00 log); this
                                               unblocks the 64788/43805-class race tests */
    .socket_usecount = 0x23c,               /* info.c: darwin>=25.0 = 0x23c; the iOS-27.0
                                               branch does NOT touch struct socket — no
                                               later adjustments. The sibling rows
                                               (icmp6filt 0x148 / chksum 0x150) were
                                               LIVE-CONFIRMED on this SKU by the 15:46
                                               ClearSword scan (PCB id-strings hit).
                                               Clears the offsets_init PENDING gate. */
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,
    .owns_replaceable = 0,
    .build_number = BUILD_24A435,
    .build_string = "24A435"
};

/* T8150 iPhone18,2 24B156 — 17 Pro Max iOS 27.2.1. PROVEN pins from
   laboff-hunt-24B156-pass4/5 + kernproc pass6. static_base same T8150 map.
   ANE table 0x10b0 / records at +0xa0 / 255 LAYOUT_SEALED. IOGPU queue_leak
   +0x520 and SysMemory MD +0x90 filled. kernproc PROVEN. allproc UNDERIVED. */
static LabOffTab gT8150_24B156 = {
    .tag = "T8150_24B156",
    .static_base = T8150_24B156_STATIC_BASE,
    .sysmem_md = T8150_24B156_IOGPU_SYSMEM_MD,
    .queue_create_sel = T8150_24B156_IOGPU_QUEUECREATE_SEL,
    .submit_sel = T8150_24B156_IOGPU_SUBMIT_SEL,
    .queue_leak = T8150_24B156_IOGPU_QUEUE_LEAK,
    .ane_checkandprewire = T8150_24B156_ANE_CHECKANDPREWIRE,
    .ane_memorymap = T8150_24B156_ANE_MAPREQUEST,
    .ane_memorymap_locked = T8150_24B156_ANE_MAPLOCKED,
    .ane_alloc_type_desc = T8150_24B156_ANE_MAPALLOC,
    .ane_table_size = T8150_24B156_ANE_ALLOC_SIZE,
    .ane_table_entries = T8150_24B156_ANE_TABLE_ENTRIES,
    .ane_record_off = T8150_24B156_ANE_RECORD_OFF,
    .ane_fill_cap = 0,
    .res_size = 0x4000,
    .socket_usecount = 0x23c,               /* same darwin>=25.0 law as 24A435 row */
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,
    .owns_replaceable = 0,
    .build_number = BUILD_24B156,
    .build_string = "24B156"
};

/* T8150 iPhone18,2 24C65 — 17 Pro Max iOS 27.3 RC. PROVEN on 24C65 only:
   static_base, kernproc, the ANE prewire/map family, the 0x18a8 request
   object (24-byte records at +0xa0, 256 of them). IOGPU/IOSurface absolute VAs
   are 0 until re-derived; the field offsets and selectors are carried. */
static LabOffTab gT8150_24C65 = {
    .tag = "T8150_24C65",
    .static_base = T8150_24C65_STATIC_BASE,
    .sysmem_md = T8150_24C65_IOGPU_SYSMEM_MD,
    .queue_create_sel = T8150_24C65_IOGPU_QUEUECREATE_SEL,
    .submit_sel = T8150_24C65_IOGPU_SUBMIT_SEL,
    .queue_leak = T8150_24C65_IOGPU_QUEUE_LEAK,
    .ane_checkandprewire = T8150_24C65_ANE_CHECKANDPREWIRE,
    .ane_memorymap = T8150_24C65_ANE_MAPREQUEST,
    .ane_memorymap_locked = T8150_24C65_ANE_MAPLOCKED,
    .ane_alloc_type_desc = T8150_24C65_ANE_MAPALLOC,
    .ane_table_size = T8150_24C65_ANE_ALLOC_SIZE,
    .ane_table_entries = T8150_24C65_ANE_TABLE_ENTRIES,
    .ane_record_off = T8150_24C65_ANE_RECORD_OFF,
    .ane_fill_cap = 0,
    .res_size = 0x4000,
    .socket_usecount = 0x23c,
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,
    .owns_replaceable = 0,
    .build_number = BUILD_24C65,
    .build_string = "24C65"
};

/* iPhone18,2 sibling 24A/24B builds - static_base only. ANE VAs stay 0. */
static LabOffTab gT8150_other = {
    .tag = "T8150_other",
    .static_base = T8150_24A435_STATIC_BASE,
    .amfi_sel_copy = 0,
    .amfi_sel_manifest = 0,
    .pmap_cs_allow_off = 0,
    .owns_replaceable = 0,
    .build_number = "24A",
    .build_string = "24A/24B*"
};

// MARK: - Runtime Slide Storage
static uint64_t gCurrentKernSlide = 0;

// MARK: - Public API
const LabOffTab *LabOffForSku(LabSku sku) {
    switch (sku) {
        case LabSkuA12X_23G71:
            return &gA12X_23G71;
        case LabSkuA12X_23H30:
            return &gA12X_23H30;
        case LabSkuA12X_other:
            /* FIELD# only — do not paste T8020 23G71 unslid VAs onto 23H24/23G82/etc. */
            return &gA12X_other;
        case LabSkuA14_23F77:
        case LabSkuA14_other:
            return &gA14_23F77;
        case LabSkuA14_21D50:
            /* 12 mini (iPhone13,1) iOS 17.3.x on Dopamine rootless:
               harness table — verified link base + info.c ladder only. */
            return &gA14_21D50;
        case LabSkuXR_22H311:
            /* XR (iPhone11,*) iOS 18.7.x — Dopamine momentarius-capable;
               harness table: verified link base + info.c ladder only. */
            return &gXR_22H;
        case LabSkuA13_22G100:
            /* Beta 1 rig harness table (verified link base only — see
               gA13_22G100 honesty note above). */
            return &gA13_22G100;
        case LabSkuA13_19F77:
            /* usbliter8 tethered rig table — see gA13_19F77 honesty note. */
            return &gA13_19F77;
        case LabSkuT8150_24A435:
            return &gT8150_24A435;
        case LabSkuT8150_24B156:
            return &gT8150_24B156;
        case LabSkuT8150_24C65:
            return &gT8150_24C65;
        case LabSkuT8150_other:
            return &gT8150_other;
        case LabSkuA13_other:
            /* A13 non-rig: no verified offsets — runtime discovery only (HOLD).
               .iosurface_md=0x40 / .static_base come from the rig's K-Dump,
               not from this repo. */
        default:
            return NULL;
    }
}

const LabOffTab *LabOff(void) {
    return LabOffForSku([LabDeviceProfile detectedSku]);
}

uint64_t LabKernSlide(void) {
    return gCurrentKernSlide;
}

void LabSetKernSlide(uint64_t slide) {
    gCurrentKernSlide = slide;
}

uint64_t LabStaticBase(void) {
    const LabOffTab *off = LabOff();
    if (off && off->static_base) return off->static_base;
    if (off && off->tag && strncmp(off->tag, "T8150", 5) == 0)
        return T8150_24A435_STATIC_BASE;
    return 0xFFFFFFF007004000ULL;
}

uint32_t LabPmapCsAllowOff(void) {
    const LabOffTab *off = LabOff();
    if (off && off->tag && strncmp(off->tag, "T8150", 5) == 0)
        return 0; /* SPTM — no A14 pmap_cs +0xca paste */
    if (off && off->pmap_cs_allow_off) return off->pmap_cs_allow_off;
    return 0xcau;
}

uint32_t LabAneInBoundsRecords(const LabOffTab *off) {
    if (!off) return 0;
    if (off->ane_table_size == 0x820u)
        return off->ane_next_chunk_index ? off->ane_next_chunk_index : 192u;
    if (off->ane_table_size == 0x10b8u && off->ane_record_off == 0x90u)
        return off->ane_table_entries ? off->ane_table_entries : 255u; /* 24A435 */
    if (off->ane_table_size == 0x10b0u && off->ane_record_off == 0xa0u)
        return off->ane_table_entries ? off->ane_table_entries : 255u; /* 24B156 */
    return off->ane_table_entries;
}

/* v3 panic-PC ingest pins: only VA-valued rows of the active table (sizes,
   counts and record offsets are NOT addresses — excluded by construction). */
int LabOffPins(const LabOffPin **pinsOut) {
    static LabOffPin pins[8];
    static int pinsN = 0;
    static int built = 0;
    if (!built) {
        built = 1;
        const LabOffTab *off = LabOff();
        if (off) {
            pinsN = 0;
            pins[pinsN++] = (LabOffPin){ "static_base", off->static_base };
            if (off->ane_checkandprewire)
                pins[pinsN++] = (LabOffPin){ "ane-checkandprewire",
                                             off->ane_checkandprewire };
            if (off->ane_memorymap)
                pins[pinsN++] = (LabOffPin){ "ane-memorymap",
                                             off->ane_memorymap };
            if (off->ane_memorymap_locked)
                pins[pinsN++] = (LabOffPin){ "ane-memorymap-locked",
                                             off->ane_memorymap_locked };
            if (off->ane_alloc_type_desc)
                pins[pinsN++] = (LabOffPin){ "ane-alloc-type-desc",
                                             off->ane_alloc_type_desc };
        }
    }
    if (pinsOut) *pinsOut = pins;
    return pinsN;
}
